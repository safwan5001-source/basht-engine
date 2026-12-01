// B7 (CONTRACT §7, lab L9): the attachment TAINT mark the bridge writes and the resume guard reads (docs/BASHT_FILES_SECURITY.md).
// A conversation that received a message with files is untrusted for a while: the guard (src/plugins/basht-resume-guard.mjs) turns
// every acting tool call in it into an owner approval. The mark is one small file per session:
//   <stateDir>/app-taint/<sha256(qualified sessionKey)>.json   {"v":1,"until":<epoch ms>,"reason":"<code>","at":<epoch ms>}   0600, dir 0700
// No session key, file name, path or content is ever written to it or logged. The READER is the guard's readTaint (one implementation,
// re-exported here); this module adds the writer, a cached reader for wrapper code and the garbage collector.
//
// Window (agreed with ENG-1, src/app-bridge-threads.js): markSessionTainted(key, {untilMs: now + 2 h}) is awaited BEFORE chat.send of a
// message with files (a failure refuses the send: 503 not_written/taint_failed), then refreshed to run end + 15 min at the run's terminal
// event. The value written is exactly untilMs (last writer wins): the refresh SHORTENS the 2 h mark to end + 15 min on purpose. The guard
// also keeps any run that saw its session tainted tainted to its end, so a shortened or expired mark never opens the gate mid-run.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { TAINT_DIR_NAME, TAINT_FILE_MAX, TAINT_KEY_MAX, TAINT_WINDOW_MS, appTaintKey, readTaint, taintFileOf } from "./plugins/basht-resume-guard.mjs";

export { TAINT_DIR_NAME, TAINT_WINDOW_MS, appTaintKey, readTaint, taintFileOf };
export const TAINT_REASON_RE = /^[a-z0-9_.-]{1,40}$/;
/** an orphaned temp file of a writer that died is removed after this long */
export const TAINT_TMP_MAX_AGE_MS = 60 * 60_000;
/** GC runs at most this often per state dir (from markSessionTainted) */
export const TAINT_GC_EVERY_MS = 10 * 60_000;
const TAINT_NAME_RE = /^[0-9a-f]{64}\.json$/;
const TMP_NAME_RE = /^[0-9a-f]{64}\.json\.[0-9a-f]{16}\.tmp$/;
const lastGc = new Map(); // dir -> ms

/**
 * <stateDir>/app-taint, created 0700 when absent; refused (throws) when it is a symlink or not a directory. The wrapper calls it at
 * start while BASHT_FILES=on (src/files-wiring.js, review F8): the guard then reads a missing dir as tainted for the app's sessions.
 */
export function ensureTaintDir(stateDir) { return ensureDir(stateDir); }
function ensureDir(stateDir) {
  if (typeof stateDir !== "string" || !path.isAbsolute(stateDir)) throw new Error("taint: state dir must be an absolute path");
  const dir = path.join(stateDir, TAINT_DIR_NAME);
  try { fs.mkdirSync(dir, { mode: 0o700 }); } catch (e) { if (e?.code !== "EEXIST") throw e; }
  const st = fs.lstatSync(dir);
  if (!st.isDirectory()) throw new Error("taint: the taint dir is not a directory");
  if ((st.mode & 0o077) !== 0) fs.chmodSync(dir, 0o700);
  return dir;
}

/**
 * Mark one session tainted until `untilMs` (atomic: O_EXCL|O_NOFOLLOW temp file 0600, fsync, rename over the mark). Throws on any
 * failure (the caller refuses the send). A symlink or directory planted at the mark's name is replaced by rename, never followed.
 * @param {string} stateDir  absolute engine state dir
 * @param {string} sessionKey the QUALIFIED key, e.g. "agent:main:app:owner:<32 hex>" (what before_tool_call sees as ctx.sessionKey)
 * @param {{untilMs:number, reason?:string, now?:number}} opts
 * @returns {{until:number}}
 */
export function markSessionTainted(stateDir, sessionKey, { untilMs, reason = "files", sticky = false, now = Date.now() } = {}) {
  if (typeof sessionKey !== "string" || !sessionKey || sessionKey.length > TAINT_KEY_MAX) throw new Error("taint: bad session key");
  sessionKey = appTaintKey(sessionKey) ?? sessionKey; // an app key in its canonical form (what the guard reads)
  if (typeof untilMs !== "number" || !Number.isFinite(untilMs) || untilMs <= 0) throw new Error("taint: bad untilMs");
  if (typeof reason !== "string" || !TAINT_REASON_RE.test(reason)) throw new Error("taint: bad reason");
  const dir = ensureDir(stateDir);
  const name = taintFileOf(sessionKey);
  // review P1: sticky is never cleared by a later write (a refresh keeps it); an unreadable existing mark counts as sticky
  const prev = readTaint(stateDir, sessionKey, now);
  const keepSticky = sticky === true || (prev.why !== "no_file" && prev.sticky === true);
  const body = JSON.stringify({ v: 1, until: Math.floor(untilMs), reason, at: Math.floor(now), ...(keepSticky ? { sticky: true } : {}) });
  if (Buffer.byteLength(body) > TAINT_FILE_MAX) throw new Error("taint: mark too large");
  const tmp = path.join(dir, `${name}.${crypto.randomBytes(8).toString("hex")}.tmp`);
  let fd;
  try {
    fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
    fs.writeSync(fd, body);
    fs.fsyncSync(fd);
    fs.closeSync(fd); fd = undefined;
    fs.renameSync(tmp, path.join(dir, name));
  } catch (e) {
    if (fd !== undefined) { try { fs.closeSync(fd); } catch { /* closed */ } }
    try { fs.unlinkSync(tmp); } catch { /* not created */ }
    throw e;
  }
  try { const dfd = fs.openSync(dir, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY); try { fs.fsyncSync(dfd); } finally { fs.closeSync(dfd); } } catch { /* best effort */ }
  if (now - (lastGc.get(dir) ?? 0) >= TAINT_GC_EVERY_MS) { lastGc.set(dir, now); try { gcTaint(stateDir, now); } catch { /* never fails a mark */ } }
  return { until: Math.floor(untilMs) };
}

/**
 * Remove expired marks (their `until` is in the past) and orphaned temp files older than TAINT_TMP_MAX_AGE_MS. Only names of its own
 * shape, only regular files (lstat; a symlink is never followed). A mark that cannot be parsed is KEPT (it reads as tainted, fail
 * closed) and counted. Returns counts only.
 */
export function gcTaint(stateDir, now = Date.now()) {
  const out = { removed: 0, kept: 0, garbled: 0, sticky: 0, tmpRemoved: 0 };
  const dir = path.join(stateDir, TAINT_DIR_NAME);
  let st;
  try { st = fs.lstatSync(dir); } catch { return out; }
  if (!st.isDirectory()) return out;
  for (const name of fs.readdirSync(dir)) {
    const p = path.join(dir, name);
    let s;
    try { s = fs.lstatSync(p); } catch { continue; }
    if (!s.isFile()) continue;
    if (TMP_NAME_RE.test(name)) {
      if (now - s.mtimeMs > TAINT_TMP_MAX_AGE_MS) { try { fs.unlinkSync(p); out.tmpRemoved += 1; } catch { /* raced */ } }
      continue;
    }
    if (!TAINT_NAME_RE.test(name)) continue;
    const r = readMarkFile(p, now);
    if (r === "garbled") { out.garbled += 1; continue; }
    if (r === "sticky") { out.sticky += 1; continue; } // review P1: a sticky mark is never collected
    if (r === "expired") { try { fs.unlinkSync(p); out.removed += 1; } catch { /* raced */ } } else out.kept += 1;
  }
  return out;
}
function readMarkFile(p, now) {
  try {
    const fd = fs.openSync(p, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    try {
      const st = fs.fstatSync(fd);
      if (!st.isFile() || st.size > TAINT_FILE_MAX) return "garbled";
      const j = JSON.parse(fs.readFileSync(fd, "utf8"));
      if (typeof j?.until !== "number" || !Number.isFinite(j.until)) return "garbled";
      if (j.sticky === true) return "sticky";
      return j.until > now ? "live" : "expired";
    } finally { fs.closeSync(fd); }
  } catch { return "garbled"; }
}

const cache = new Map(); // `${stateDir}\0${key}` -> at (a TAINTED answer only)
/**
 * Is the session tainted (bridge mark only; the guard adds its own message_received signal)? Same fail-closed rules as readTaint. A
 * tainted answer is cached for at most 1 s; a clean one is never cached (a fresh mark counts at once).
 */
export function isSessionTainted(stateDir, sessionKey, now = Date.now()) {
  sessionKey = appTaintKey(sessionKey) ?? sessionKey;
  const k = `${stateDir}\0${sessionKey}`;
  const at = cache.get(k);
  if (at !== undefined && now - at >= 0 && now - at < 1000) return true;
  const r = readTaint(stateDir, sessionKey, now);
  if (r.tainted) { cache.delete(k); cache.set(k, now); while (cache.size > 2000) cache.delete(cache.keys().next().value); } else cache.delete(k);
  return r.tainted;
}

/**
 * The ENG-1 dependency: `filesDeps.markTainted(qualifiedKey, {reason, untilMs})` bound to one state dir (async, throws on failure).
 * Review P1: a mark for reason "files" is STICKY (`sticky:true`): the window still ends at untilMs, but the session keeps the guard's
 * after-window rule (non-owner runs blocked) for good; the mark is never garbage-collected.
 */
export function createTaintMarker(stateDir) {
  return async (sessionKey, opts = {}) => markSessionTainted(stateDir, sessionKey, { ...opts, sticky: opts?.sticky === true || (opts?.reason ?? "files") === "files" });
}
