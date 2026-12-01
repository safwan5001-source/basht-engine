// B7 outgoing files (lab L7, CONTRACT §2.2 "المخرجات الصادرة"): Basht saves a deliverable under <workspace>/outbox/<yyyy-mm>/ and
// announces it with ONE marker line in its reply:
//   [[file: outbox/<yyyy-mm>/<name>.<ext>]]
// The engine leaves that line alone (lab: verbatim in chat.history). The bridge (ENG-1, src/app-bridge-files.js `outboxOf` /
// `outboxMediaHandler`, src/app-bridge.js mapRows + the thread media route) calls extractOutboxFiles(text) on assistant rows: the
// marker lines are removed from the shown text and each accepted file is listed as {ref, name, mime, size}; the download calls
// openOutboxFile(ref), which re-checks everything at open time and returns an open FileHandle (the caller streams it with
// `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`,
// `Cache-Control: no-store`, and closes it).
// Why not MEDIA:/engine delivery: lab L7 — making `outbox/` deliverable by the engine needs `read` for the gateway-client sender, which
// opens EVERY workspace file (MEMORY.md included) to MEDIA: exfiltration. The marker keeps MEDIA: failing (the L4 protection).
//
// Rules (a file failing any of them is refused with a code; nothing throws; no name, path or content is logged):
//   marker: a whole line (<= 3 leading spaces), outside fenced code (``` / ~~~), path relative, starting with exactly "outbox/";
//   segments ASCII [A-Za-z0-9][A-Za-z0-9._-]{0,99} (no ".", "..", hidden, unicode, backslash, NUL), 1–3 levels below outbox;
//   extension (case-insensitive) on the closed list OUTBOX_TYPES; at most OUTBOX_MAX_FILES accepted per message;
//   <workspace>/outbox is a real directory (not a symlink) directly in the real workspace; NO symlink anywhere below it on the way
//   (the real parent must equal the lexical one); the leaf opened O_NOFOLLOW|O_NONBLOCK; a regular file (no FIFO, device, socket,
//   directory); nlink == 1 (no hard link to MEMORY.md & co.); size <= maxBytes (default 20 MiB); magic bytes match the extension
//   (text kinds: no NUL in the first 4 KiB).
// Refs: 32 hex = HMAC-SHA256(key, messageId | relative path | dev:ino:size:mtime)[:32]. Deterministic for the same file and message
// within a process (the key is random per process unless given), opaque (no path), and BOUND to the file it was made for: a file
// replaced, grown or re-linked after listing gets a different identity and the old ref answers not_found.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const OUTBOX_DIR = "outbox";
export const OUTBOX_TYPES = Object.freeze({
  pdf: "application/pdf", docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", pptx: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
  csv: "text/csv", txt: "text/plain", md: "text/markdown", json: "application/json",
  png: "image/png", jpg: "image/jpeg" });
export const OUTBOX_MAX_BYTES = 20 * 1024 * 1024;
export const OUTBOX_MAX_FILES = 8;
export const OUTBOX_ERRORS = Object.freeze(["bad_path", "type_not_allowed", "unavailable", "not_found", "outside_outbox", "symlink", "not_a_file",
  "hard_link", "too_large", "content_mismatch", "too_many"]);
const FENCE_RE = /^ {0,3}(```|~~~)/;
const MARKER_RE = /^ {0,3}\[\[file: ?([^\]\r\n]{1,300})\]\]\s*$/;
const SEG_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const REF_RE = /^[0-9a-f]{32}$/;
const HEAD = 4096;
const TEXT_EXT = new Set(["csv", "txt", "md", "json"]);

/** Do the first bytes match the extension? */
export function magicOk(ext, b) {
  const at = (s, off = 0) => b.length >= off + s.length && b.subarray(off, off + s.length).equals(Buffer.from(s, "latin1"));
  if (ext === "pdf") return at("%PDF-");
  if (ext === "docx" || ext === "xlsx" || ext === "pptx") return at("PK\x03\x04");
  if (ext === "png") return at("\x89PNG\r\n\x1a\n");
  if (ext === "jpg") return b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff;
  return !b.includes(0);
}

/** The real outbox dir of a workspace, or null when absent, a symlink, or not directly in the real workspace. */
function outboxRealOf(workspaceRoot) {
  try {
    if (typeof workspaceRoot !== "string" || !path.isAbsolute(workspaceRoot)) return null;
    const lex = path.join(workspaceRoot, OUTBOX_DIR);
    if (!fs.lstatSync(lex).isDirectory()) return null;
    const real = fs.realpathSync(lex);
    return real === path.join(fs.realpathSync(workspaceRoot), OUTBOX_DIR) ? real : null;
  } catch { return null; }
}

/** The relative path's verdict before touching the disk: {segs, name, ext} or {error}. */
export function parseOutboxPath(rel) {
  if (typeof rel !== "string" || path.isAbsolute(rel) || rel.includes("\\") || rel.includes("\0")) return { error: "bad_path" };
  const segs = rel.split("/");
  if (segs[0] !== OUTBOX_DIR || segs.length < 2 || segs.length > 4) return { error: "bad_path" };
  if (!segs.slice(1).every((s) => SEG_RE.test(s) && s !== "." && s !== "..")) return { error: "bad_path" };
  const name = segs.at(-1);
  const ext = name.includes(".") ? name.slice(name.lastIndexOf(".") + 1).toLowerCase() : "";
  if (!Object.hasOwn(OUTBOX_TYPES, ext)) return { error: "type_not_allowed" };
  return { segs, name, ext };
}

/** Check one opened fd: {st} or {error}. */
function checkFd(fd, ext, maxBytes) {
  const st = fs.fstatSync(fd);
  if (!st.isFile()) return { error: "not_a_file" };
  if (st.nlink !== 1) return { error: "hard_link" };
  if (st.size > maxBytes) return { error: "too_large" };
  const head = Buffer.alloc(Math.min(HEAD, st.size));
  let got = 0;
  while (got < head.length) { const n = fs.readSync(fd, head, got, head.length - got, got); if (n <= 0) break; got += n; }
  if (!magicOk(ext, head.subarray(0, got))) return { error: "content_mismatch" };
  return { st };
}

/** Judge one relative path on disk: {name, ext, mime, size, id:{dev,ino,size,mtimeMs}} or {error}. Never throws. */
export function judgeOutboxFile(rel, { workspaceRoot, maxBytes = OUTBOX_MAX_BYTES } = {}) {
  const p = parseOutboxPath(rel);
  if (p.error) return p;
  const outboxReal = outboxRealOf(workspaceRoot);
  if (!outboxReal) return { error: "unavailable" };
  const parentLex = path.join(outboxReal, ...p.segs.slice(1, -1));
  let parentReal;
  try { parentReal = fs.realpathSync(parentLex); } catch { return { error: "not_found" }; }
  // any symlinked directory on the way is refused (even one that stays inside the outbox)
  if (parentReal !== parentLex) return { error: parentReal === outboxReal || parentReal.startsWith(outboxReal + path.sep) ? "symlink" : "outside_outbox" };
  let fd;
  try { fd = fs.openSync(path.join(parentReal, p.name), fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK); } catch (e) {
    return { error: e?.code === "ELOOP" ? "symlink" : "not_found" };
  }
  try {
    const r = checkFd(fd, p.ext, Math.min(maxBytes, OUTBOX_MAX_BYTES));
    if (r.error) return r;
    return { name: p.name, ext: p.ext, mime: OUTBOX_TYPES[p.ext], size: r.st.size, id: { dev: r.st.dev, ino: r.st.ino, size: r.st.size, mtimeMs: r.st.mtimeMs } };
  } catch { return { error: "not_found" }; } finally { try { fs.closeSync(fd); } catch { /* closed */ } }
}

/**
 * An outbox bound to one workspace. Returns { extractOutboxFiles(text, {messageId}?), openOutboxFile(ref) } — the shape ENG-1's
 * `filesDeps.outbox` expects. `refKey` (Buffer/string) makes refs stable across processes; default: random per process.
 */
export function createOutbox({ workspaceRoot, maxBytes = OUTBOX_MAX_BYTES, refKey = crypto.randomBytes(32), maxRefs = 4096 } = {}) {
  const refs = new Map(); // ref -> {rel, ext, name, mime, id}
  const refOf = (messageId, rel, id) => crypto.createHmac("sha256", refKey)
    .update(`${messageId ?? ""}\0${rel}\0${id.dev}:${id.ino}:${id.size}:${id.mtimeMs}`).digest("hex").slice(0, 32);
  /**
   * {text, files:[{ref, name, mime, size}], rejected:[{name, error}]}: `text` without the marker lines (accepted or not) and with
   * runs of blank lines collapsed; `files` the accepted ones in marker order. Never throws.
   */
  function extractOutboxFiles(text, { messageId } = {}) {
    const src = String(text ?? "");
    if (!src.includes("[[file:")) return { text: src, files: [], rejected: [] };
    const keep = [], files = [], rejected = [];
    let fence = null;
    for (const line of src.split("\n")) {
      const f = FENCE_RE.exec(line);
      if (f) { fence = fence === null ? f[1] : fence === f[1] ? null : fence; keep.push(line); continue; }
      const m = fence === null ? MARKER_RE.exec(line) : null;
      if (!m) { keep.push(line); continue; }
      const rel = m[1].trim().replace(/^\.\//, "");
      const shown = parseOutboxPath(rel).name ?? null;
      if (files.length >= OUTBOX_MAX_FILES) { rejected.push({ name: shown, error: "too_many" }); continue; }
      const j = judgeOutboxFile(rel, { workspaceRoot, maxBytes });
      if (j.error) { rejected.push({ name: shown, error: j.error }); continue; }
      const ref = refOf(messageId, rel, j.id);
      refs.delete(ref); refs.set(ref, { rel, name: j.name, ext: j.ext, mime: j.mime, id: j.id });
      while (refs.size > maxRefs) refs.delete(refs.keys().next().value);
      if (!files.some((x) => x.ref === ref)) files.push({ ref, name: j.name, mime: j.mime, size: j.size });
    }
    return { text: keep.join("\n").replace(/\n{3,}/g, "\n\n").trim(), files, rejected };
  }
  /**
   * Open a listed file for download: Promise<{fh, size, mime, name} | {error}>. Every check of judgeOutboxFile is repeated on the
   * OPEN handle, and its identity (dev, ino, size, mtime) must still be the one the ref was made for. The caller closes `fh`.
   */
  async function openOutboxFile(ref) {
    if (typeof ref !== "string" || !REF_RE.test(ref)) return { error: "not_found" };
    const e = refs.get(ref);
    if (!e) return { error: "not_found" };
    const p = parseOutboxPath(e.rel);
    if (p.error) return { error: "not_found" };
    const outboxReal = outboxRealOf(workspaceRoot);
    if (!outboxReal) return { error: "unavailable" };
    const parentLex = path.join(outboxReal, ...p.segs.slice(1, -1));
    let parentReal;
    try { parentReal = fs.realpathSync(parentLex); } catch { return { error: "not_found" }; }
    if (parentReal !== parentLex) return { error: "not_found" };
    let fh;
    try { fh = await fs.promises.open(path.join(parentReal, p.name), fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK); } catch { return { error: "not_found" }; }
    try {
      const r = checkFd(fh.fd, p.ext, Math.min(maxBytes, OUTBOX_MAX_BYTES));
      const st = r.st;
      if (r.error || st.dev !== e.id.dev || st.ino !== e.id.ino || st.size !== e.id.size || st.mtimeMs !== e.id.mtimeMs) { await fh.close().catch(() => {}); return { error: "not_found" }; }
      // the served Content-Type: text kinds carry charset=utf-8 (CONTRACT §2.2)
      return { fh, size: st.size, mime: TEXT_EXT.has(e.ext) ? `${e.mime}; charset=utf-8` : e.mime, name: e.name };
    } catch { await fh.close().catch(() => {}); return { error: "not_found" }; }
  }
  return { extractOutboxFiles, openOutboxFile };
}

// The standalone forms named in the work package: one outbox per workspace root, shared by both calls.
const outboxes = new Map();
const outboxFor = (workspaceRoot, maxBytes) => {
  const k = `${workspaceRoot}\0${maxBytes}`;
  if (!outboxes.has(k)) outboxes.set(k, createOutbox({ workspaceRoot, maxBytes }));
  return outboxes.get(k);
};
/** extractOutboxFiles(text, {workspaceRoot, maxBytes?, messageId?}) — see createOutbox. */
export const extractOutboxFiles = (text, { workspaceRoot, maxBytes = OUTBOX_MAX_BYTES, messageId } = {}) =>
  outboxFor(workspaceRoot, maxBytes).extractOutboxFiles(text, { messageId });
/** openOutboxFile(ref, {workspaceRoot, maxBytes?}) — see createOutbox. */
export const openOutboxFile = (ref, { workspaceRoot, maxBytes = OUTBOX_MAX_BYTES } = {}) => outboxFor(workspaceRoot, maxBytes).openOutboxFile(ref);
