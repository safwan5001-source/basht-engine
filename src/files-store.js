// BASHT app files (B7, CONTRACT §2.1): the store of documents the owner uploads from the app, and its staging area.
//
//   <stateDir>/app-staging/<id>.part        an upload being received (0600, O_EXCL|O_NOFOLLOW)              swept after 1 h
//   <stateDir>/app-staging/<id>.ready       a complete, validated upload not sent yet ("staged")             swept after 24 h
//   <stateDir>/app-staging/<id>.ready.json  its metadata                                                     (with its .ready)
//   <stateDir>/app-staging/<id>.ready.md    the text derivative of an Office (or OCR'd) document             (with its .ready)
//   <stateDir>/app-files/<id>.<ext>         a document that was sent ("sent"): permanent, never swept
//   <stateDir>/app-files/<id>.meta.json     its metadata (never <id>.json: that is a JSON document's own name)
//   <stateDir>/app-files/<id>.derived.md    its text derivative (what the model got), when there is one
//   <stateDir>/app-staging/<id>.ready.sheets/sheetNNN.csv   a spreadsheet's per-sheet CSVs from the extractor  (with its .ready)
//   <stateDir>/app-files/<id>.sheets/sheetNNN.csv           the same once sent (B7 integration; CONTRACT §2.1 "<id>.csv/", renamed
//                                                           so it can never be mistaken for a CSV document's own <id>.csv)
//
// Both directories are OUTSIDE <stateDir>/media, so no engine media cleanup (attachments.ttlHours, outbound pruning) ever reaches
// them, and the sweeper here deletes ONLY its own names in app-staging (never <stateDir>/media, never app-files, never anything else).
// Directories 0700, files 0600, every open O_NOFOLLOW, every publish an atomic rename. No path ever comes from a client: an id is
// 32 lowercase hex generated here, and an extension comes from the closed KINDS table. Nothing here logs a name, content or id.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const ID_RE = /^[0-9a-f]{32}$/;
export const STAGED_TTL_MS = 24 * 60 * 60_000; // a staged upload not sent within this is swept (CONTRACT §1)
export const PART_TTL_MS = 60 * 60_000; // an incomplete upload older than this is swept
export const SWEEP_EVERY_MS = 10 * 60_000;
export const MAX_STAGED_BYTES = 1024 * 1024 * 1024; // staged (not sent) bytes held at once; above it: quota
export const MIN_FREE_BYTES = 512 * 1024 * 1024; // the volume keeps this much free after an upload; else: storage
export const MAX_DERIVED_BYTES = 8 * 1024 * 1024; // a text derivative larger than this is refused (an extractor bug, not a document)
export const MAX_SHEET_FILES = 64; // per-sheet CSVs kept for one spreadsheet (more: none are kept; the derivative is what counts)
export const MAX_SHEET_BYTES = 64 * 1024 * 1024; // their total
export const SHEET_NAME_RE = /^sheet\d{3}\.csv$/;

/** The closed list of kinds: kind -> [extension, MIME, native (sent to the engine as it is) | derived (its text derivative is sent)]. */
export const KINDS = Object.freeze({
  pdf: Object.freeze({ ext: "pdf", mime: "application/pdf", native: true }),
  txt: Object.freeze({ ext: "txt", mime: "text/plain", native: true }),
  md: Object.freeze({ ext: "md", mime: "text/markdown", native: true }),
  csv: Object.freeze({ ext: "csv", mime: "text/csv", native: true }),
  json: Object.freeze({ ext: "json", mime: "application/json", native: true }),
  docx: Object.freeze({ ext: "docx", mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document", native: false }),
  xlsx: Object.freeze({ ext: "xlsx", mime: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", native: false }),
  pptx: Object.freeze({ ext: "pptx", mime: "application/vnd.openxmlformats-officedocument.presentationml.presentation", native: false }),
  xls: Object.freeze({ ext: "xls", mime: "application/vnd.ms-excel", native: false }),
});
export const NATIVE_KINDS = Object.freeze(Object.keys(KINDS).filter((k) => KINDS[k].native));
export const OFFICE_KINDS = Object.freeze(Object.keys(KINDS).filter((k) => !KINDS[k].native));

const O = fs.constants;
const NOFOLLOW = O.O_NOFOLLOW ?? 0;
const WRITE_NEW = O.O_WRONLY | O.O_CREAT | O.O_EXCL | NOFOLLOW;
const READ = O.O_RDONLY | NOFOLLOW | (O.O_NONBLOCK ?? 0);
const STAGING_NAME_RE = /^([0-9a-f]{32})\.(part|ready|ready\.json|ready\.md|ready\.sheets)$/;
const FILES_NAME_RE = /^([0-9a-f]{32})\.(pdf|txt|md|csv|json|docx|xlsx|pptx|xls|derived\.md)$/;
const SHA_RE = /^[0-9a-f]{64}$/;

export const newId = () => crypto.randomBytes(16).toString("hex");
const sha256 = (s) => crypto.createHash("sha256").update(String(s)).digest("hex");
const fail = (code, extra = {}) => Object.assign(new Error(code), { code, ...extra });

/** A directory we own: created 0700 if missing; must be a real directory (not a symlink); its mode is forced to 0700. */
function ownDir(dir) {
  try { fs.mkdirSync(dir, { mode: 0o700 }); } catch (err) { if (err?.code !== "EEXIST") throw err; }
  const st = fs.lstatSync(dir);
  if (!st.isDirectory() || st.isSymbolicLink()) throw fail("storage", { why: "not_a_directory" });
  if ((st.mode & 0o777) !== 0o700) fs.chmodSync(dir, 0o700);
}

/** Write `data` to `file` atomically: a fresh temp name (O_EXCL, 0600), fsync, then rename over the target. */
function writeAtomic(file, data) {
  const tmp = `${file}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  const fd = fs.openSync(tmp, WRITE_NEW, 0o600);
  try { fs.writeSync(fd, data); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  try { fs.renameSync(tmp, file); } catch (err) { try { fs.unlinkSync(tmp); } catch { /* gone */ } throw err; }
}

/** A regular file (never a symlink) at `p`, or null. */
function regular(p) {
  try { const st = fs.lstatSync(p); return st.isFile() ? st : null; } catch { return null; }
}
const readJson = (p) => {
  if (!regular(p)) return null;
  let fd;
  try { fd = fs.openSync(p, READ); return JSON.parse(fs.readFileSync(fd, "utf8")); } catch { return null; } finally { if (fd !== undefined) fs.closeSync(fd); }
};
const unlinkQuiet = (p) => { try { fs.unlinkSync(p); return true; } catch { return false; } };
/**
 * Remove a per-sheet CSV directory this store made: only a real directory (lstat, never a symlink), only names sheetNNN.csv that are
 * regular files, then rmdir (which fails, and the directory stays, if anything else is in it). True when the directory is gone.
 */
function removeSheetsDir(dir) {
  let st;
  try { st = fs.lstatSync(dir); } catch { return false; }
  if (!st.isDirectory()) return false;
  let names = [];
  try { names = fs.readdirSync(dir); } catch { return false; }
  for (const n of names) if (SHEET_NAME_RE.test(n) && regular(path.join(dir, n))) unlinkQuiet(path.join(dir, n));
  try { fs.rmdirSync(dir); return true; } catch { return false; }
}

/** The metadata a caller may see (never a path, never the idempotency key or the client message id). */
export function publicMeta(meta, now = Date.now()) {
  const expired = meta.state === "staged" && Number.isFinite(meta.expiresAt) && now > meta.expiresAt;
  return { id: meta.id, kind: meta.kind, mime: meta.mime, size: meta.size, sha256: meta.sha256, state: expired ? "expired" : meta.state,
    createdAt: meta.createdAt, expiresAt: meta.state === "staged" ? meta.expiresAt : null, derived: !!meta.derived, sendBytes: sendBytesOf(meta) };
}

/**
 * B7 alignment: the bytes this file puts into a chat.send frame (before base64), what the API's frame budget reads as `file.sendBytes`:
 *   a file sent as its derived text (Office, OCR-read PDF): the UTF-8 byte length of that doc-<n>.md (after the 60,000-unit cut, its
 *   TRUNCATED line included); a native file: its original size, or the byte length of its UTF-8 copy when it is `transcoded`;
 *   a file that cannot be sent: 0. Persisted at commit; a record written before the field existed falls back to the same rule's
 *   stored facts (derived size, else the original size for a native kind).
 */
export function sendBytesOf(meta) {
  if (Number.isSafeInteger(meta?.sendBytes) && meta.sendBytes >= 0) return meta.sendBytes;
  if (Number.isSafeInteger(meta?.derived?.size)) return meta.derived.size;
  return Object.hasOwn(KINDS, meta?.kind) && KINDS[meta.kind].native && Number.isSafeInteger(meta.size) ? meta.size : 0;
}

/**
 * @param {{ stateDir: string, now?: () => number, log?: any, maxStagedBytes?: number, minFreeBytes?: number, statfs?: (dir: string) => {bavail:number,bsize:number} }} o
 */
export function createFilesStore({ stateDir, now = Date.now, log, maxStagedBytes = MAX_STAGED_BYTES, minFreeBytes = MIN_FREE_BYTES, statfs } = {}) {
  if (typeof stateDir !== "string" || !path.isAbsolute(stateDir)) throw fail("storage", { why: "no_state_dir" });
  const filesDir = path.join(stateDir, "app-files");
  const stagingDir = path.join(stateDir, "app-staging");
  const inFlight = new Set(); // ids of uploads being received or committed right now: the sweeper never touches them
  // Review fix 8: ids a thread send is carrying (from its prepare until its answer): the sweeper never removes them, so a file checked
  // (expiry included, once, at prepare) cannot vanish before it is marked sent. Counted: two holders of one id are possible.
  const sending = new Map();
  const idemIndex = new Map(); // sha256(idem) -> id (staged or sent files that still exist)
  let usage = { count: 0, bytes: 0, staged: { count: 0, bytes: 0 } };
  let ready = false;
  let sweepTimer = null;

  const p = {
    part: (id) => path.join(stagingDir, `${id}.part`),
    ready: (id) => path.join(stagingDir, `${id}.ready`),
    readyMeta: (id) => path.join(stagingDir, `${id}.ready.json`),
    readyMd: (id) => path.join(stagingDir, `${id}.ready.md`),
    file: (id, ext) => path.join(filesDir, `${id}.${ext}`),
    meta: (id) => path.join(filesDir, `${id}.meta.json`),
    derived: (id) => path.join(filesDir, `${id}.derived.md`),
    readySheets: (id) => path.join(stagingDir, `${id}.ready.sheets`),
    sheets: (id) => path.join(filesDir, `${id}.sheets`),
  };

  function rescan() {
    const u = { count: 0, bytes: 0, staged: { count: 0, bytes: 0 } };
    idemIndex.clear();
    for (const name of safeList(filesDir)) {
      const m = /^([0-9a-f]{32})\.meta\.json$/.exec(name);
      if (!m) continue;
      const meta = readJson(path.join(filesDir, name));
      if (!meta || meta.id !== m[1] || !Object.hasOwn(KINDS, meta.kind)) continue;
      const st = regular(p.file(meta.id, KINDS[meta.kind].ext));
      if (!st) continue;
      u.count += 1; u.bytes += st.size + (regular(p.derived(meta.id))?.size ?? 0) + (Number.isSafeInteger(meta.sheets?.bytes) ? meta.sheets.bytes : 0);
      if (meta.idemSha) idemIndex.set(meta.idemSha, meta.id);
    }
    for (const name of safeList(stagingDir)) {
      const m = /^([0-9a-f]{32})\.ready$/.exec(name);
      if (!m) continue;
      const st = regular(p.ready(m[1]));
      const meta = readJson(p.readyMeta(m[1]));
      if (!st || !meta || meta.id !== m[1]) continue;
      const b = st.size + (regular(p.readyMd(m[1]))?.size ?? 0) + (Number.isSafeInteger(meta.sheets?.bytes) ? meta.sheets.bytes : 0);
      u.count += 1; u.bytes += b; u.staged.count += 1; u.staged.bytes += b;
      if (meta.idemSha) idemIndex.set(meta.idemSha, meta.id);
    }
    usage = u;
  }
  function safeList(dir) { try { return fs.readdirSync(dir); } catch { return []; } }

  function init() {
    ownDir(filesDir);
    ownDir(stagingDir);
    rescan();
    ready = true;
    return api;
  }
  const need = () => { if (!ready) init(); };

  /** Metadata of one id, wherever it is (sent first, then staged), or null. Finishes a promotion a crash interrupted. */
  function get(id) {
    if (!ID_RE.test(String(id))) return null;
    need();
    const sent = readJson(p.meta(id));
    if (sent && sent.id === id && Object.hasOwn(KINDS, sent.kind)) {
      if (regular(p.readyMeta(id)) && !regular(p.ready(id))) unlinkQuiet(p.readyMeta(id)); // the promotion's last step
      return regular(p.file(id, KINDS[sent.kind].ext)) ? { ...sent, where: "files" } : null;
    }
    const staged = readJson(p.readyMeta(id));
    if (staged && staged.id === id && Object.hasOwn(KINDS, staged.kind)) {
      if (regular(p.ready(id))) return { ...staged, where: "staging" };
      // Codex P2 (B7 PR): a promotion interrupted AFTER the original was renamed into app-files but BEFORE the final metadata was published.
      // The bytes are safe; finish the promotion from the staged record instead of leaving the file unreachable (the client message key of
      // that send is unknown, so `sentKey` is null: a resend of it cannot reuse the file, the owner re-attaches).
      if (regular(p.file(id, KINDS[staged.kind].ext))) {
        try {
          if (staged.derived && regular(p.readyMd(id)) && !regular(p.derived(id))) fs.renameSync(p.readyMd(id), p.derived(id));
          try { if (staged.sheets) fs.renameSync(p.readySheets(id), p.sheets(id)); } catch { /* an aid only */ }
          const sent = { ...staged, state: "sent", expiresAt: null, sentAt: now(), sentKey: null };
          writeAtomic(p.meta(id), JSON.stringify(sent));
          unlinkQuiet(p.readyMeta(id));
          rescan(); // the recovered file now counts where it lives (a restart never counted it; a failed markSent left it counted as staged)
          return { ...sent, where: "files" };
        } catch { return null; }
      }
    }
    return null;
  }

  /** The path of the original bytes of a record from get() (never handed to a client). */
  const originalPath = (rec) => (rec.where === "files" ? p.file(rec.id, KINDS[rec.kind].ext) : p.ready(rec.id));
  const derivedPath = (rec) => (rec.derived ? (rec.where === "files" ? p.derived(rec.id) : p.readyMd(rec.id)) : null);

  /** Free bytes on the volume (null when it cannot be told). */
  function freeBytes() {
    try {
      const s = (statfs ?? ((d) => fs.statfsSync(d)))(stagingDir);
      return Number(s.bavail) * Number(s.bsize);
    } catch { return null; }
  }

  /** Room for `bytes` more: null, or "quota" (staged bytes cap) / "storage" (the volume would drop below its reserve). */
  function roomFor(bytes) {
    need();
    if (usage.staged.bytes + bytes > maxStagedBytes) return "quota";
    const free = freeBytes();
    if (free !== null && free - bytes < minFreeBytes) return "storage";
    return null;
  }

  /**
   * A new upload: an id and its `.part` file, opened O_EXCL|O_NOFOLLOW 0600. The returned writer counts and hashes every byte.
   * finish() fsyncs and closes; abort() closes and deletes the part. Nothing becomes visible until commit().
   */
  function beginUpload() {
    need();
    const id = newId();
    const file = p.part(id);
    const fd = fs.openSync(file, WRITE_NEW, 0o600);
    inFlight.add(id);
    const hash = crypto.createHash("sha256");
    let bytes = 0; let closed = false; let stopping = false;
    // Review fix (HIGH): every fs.write queued on this descriptor is tracked, and the descriptor is closed only once the last one has
    // settled. Closing it while a write still waits in the thread pool would let the kernel hand the same fd number to another open()
    // and the queued write would land in that unrelated file.
    let pending = Promise.resolve();
    const close = () => { if (!closed) { closed = true; try { fs.closeSync(fd); } catch { /* closed */ } } };
    let aborted = null;
    return {
      id,
      get bytes() { return bytes; },
      /** Append one chunk (asynchronous; the caller pauses its stream until it resolves). Refused once finish/abort started. */
      append(chunk) {
        if (closed || stopping) return Promise.reject(fail("storage", { why: "closed" }));
        const job = pending.then(async () => {
          let off = 0;
          while (off < chunk.length) {
            if (stopping) throw fail("storage", { why: "aborted" }); // stop between partial writes; the fd stays open until here
            off += await new Promise((resolve, reject) => fs.write(fd, chunk, off, chunk.length - off, null, (err, n) => (err ? reject(err) : resolve(n))));
          }
          hash.update(chunk); bytes += chunk.length;
        });
        pending = job.catch(() => {});
        return job;
      },
      /** The last queued write settled (used before finish/abort; never rejects). */
      settled: () => pending,
      finish() { if (stopping || closed) throw fail("storage", { why: "closed" }); fs.fsyncSync(fd); close(); return { id, size: bytes, sha256: hash.digest("hex") }; },
      /** Stop: wait for every queued write, THEN close and unlink (and only then leave the in-flight set the sweeper respects). */
      abort() {
        if (aborted) return aborted;
        stopping = true;
        aborted = pending.then(() => { close(); unlinkQuiet(file); inFlight.delete(id); });
        return aborted;
      },
      partPath: file,
    };
  }

  /** A read-only descriptor on a file this store owns (O_NOFOLLOW, regular file), or null. */
  function openRead(file) {
    let fd;
    try {
      fd = fs.openSync(file, READ);
      const st = fs.fstatSync(fd);
      if (!st.isFile()) { fs.closeSync(fd); return null; }
      return { fd, size: st.size };
    } catch { if (fd !== undefined) try { fs.closeSync(fd); } catch { /* closed */ } return null; }
  }

  /**
   * Publish a finished upload as STAGED: `.part` -> `.ready` (atomic rename), the derivative (if any) copied in as `.ready.md`, then
   * the metadata. `derivativePath` is a file the extractor wrote (regular, not a symlink, <= MAX_DERIVED_BYTES); it is copied, never moved.
   */
  function commitStaged({ id, kind, size, sha256: sha, extract, idem, derivativePath, csvPaths, sendBytes }) {
    need();
    if (!Object.hasOwn(KINDS, kind) || !SHA_RE.test(String(sha))) throw fail("storage", { why: "bad_commit" });
    let derived = null; let sheets = null;
    try {
      if (derivativePath) {
        const st = regular(derivativePath);
        if (!st || st.size > MAX_DERIVED_BYTES || st.size === 0) throw fail("corrupt", { why: "derivative" });
        const src = openRead(derivativePath);
        if (!src) throw fail("corrupt", { why: "derivative" });
        let buf;
        try { buf = fs.readFileSync(src.fd); } finally { fs.closeSync(src.fd); }
        const fd = fs.openSync(p.readyMd(id), WRITE_NEW, 0o600);
        try { fs.writeSync(fd, buf); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
        derived = { size: buf.length, sha256: crypto.createHash("sha256").update(buf).digest("hex") };
      }
      sheets = copySheets(id, csvPaths);
      // The admission check (roomFor) saw usage BEFORE the uploads still in flight; this commit runs one at a time, so the real stored-byte budget is
      // enforced HERE, counting what this file really adds (original + derivative + sheet CSVs). Over it: nothing is kept (the catch removes it all).
      const adds = size + (derived?.size ?? 0) + (sheets?.bytes ?? 0);
      if (usage.staged.bytes + adds > maxStagedBytes) throw fail("quota", { why: "staged_bytes" });
      fs.renameSync(p.part(id), p.ready(id));
      const t = now();
      const meta = { v: 1, id, kind, ext: KINDS[kind].ext, mime: KINDS[kind].mime, size, sha256: sha, createdAt: t, expiresAt: t + STAGED_TTL_MS,
        state: "staged", ...(idem ? { idemSha: sha256(`idem\0${idem}`) } : {}), ...(derived ? { derived } : {}), ...(sheets ? { sheets } : {}),
        extract: extract ?? null };
      // what this file adds to a chat.send frame (sendBytesOf): the derivative actually stored, else the caller's measure of the
      // native bytes to be sent (UTF-8 copy when transcoded), else the original size; an Office file without a derivative: 0
      meta.sendBytes = derived ? derived.size : KINDS[kind].native ? (Number.isSafeInteger(sendBytes) && sendBytes >= 0 ? sendBytes : size) : 0;
      writeAtomic(p.readyMeta(id), JSON.stringify(meta));
      const b = adds;
      usage.count += 1; usage.bytes += b; usage.staged.count += 1; usage.staged.bytes += b;
      if (meta.idemSha) idemIndex.set(meta.idemSha, id);
      return meta;
    } catch (err) {
      unlinkQuiet(p.readyMd(id)); unlinkQuiet(p.ready(id)); unlinkQuiet(p.part(id)); unlinkQuiet(p.readyMeta(id)); removeSheetsDir(p.readySheets(id));
      throw err;
    } finally { inFlight.delete(id); }
  }

  /**
   * The extractor's per-sheet CSVs (files it wrote, named sheetNNN.csv, regular, not symlinks) copied into <id>.ready.sheets/ (0700,
   * files 0600, O_EXCL). Bounded (MAX_SHEET_FILES, MAX_SHEET_BYTES): over the bound, or anything unexpected, none are kept (they are an
   * aid; the derivative is what the model gets). Returns {count, bytes} or null.
   */
  function copySheets(id, csvPaths) {
    if (!Array.isArray(csvPaths) || !csvPaths.length) return null;
    if (csvPaths.length > MAX_SHEET_FILES) { log?.info?.("app-files", `sheet CSVs not kept (${csvPaths.length} files)`); return null; }
    const seen = new Set(); let total = 0;
    for (const f of csvPaths) {
      const st = typeof f === "string" && path.isAbsolute(f) ? regular(f) : null;
      const base = typeof f === "string" ? path.basename(f) : "";
      if (!st || !SHEET_NAME_RE.test(base) || seen.has(base)) return null;
      seen.add(base); total += st.size;
    }
    if (total > MAX_SHEET_BYTES) { log?.info?.("app-files", `sheet CSVs not kept (${total} B)`); return null; }
    const dir = p.readySheets(id);
    fs.mkdirSync(dir, { mode: 0o700 });
    let bytes = 0;
    try {
      for (const f of csvPaths) {
        const src = openRead(f);
        if (!src) throw fail("corrupt", { why: "sheet" });
        let buf;
        try { buf = fs.readFileSync(src.fd); } finally { fs.closeSync(src.fd); }
        const fd = fs.openSync(path.join(dir, path.basename(f)), WRITE_NEW, 0o600);
        try { fs.writeSync(fd, buf); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
        bytes += buf.length;
      }
    } catch (err) { removeSheetsDir(dir); throw err; }
    return { count: csvPaths.length, bytes };
  }

  /** The existing file an idempotency key already produced, when its bytes are the same (sha256); {conflict} when they differ; else null. */
  function byIdem(idem, sha) {
    need();
    const id = idemIndex.get(sha256(`idem\0${idem}`));
    const rec = id ? get(id) : null;
    if (!rec) { if (id) idemIndex.delete(sha256(`idem\0${idem}`)); return null; }
    return rec.sha256 === sha ? { rec } : { conflict: true };
  }

  /**
   * STAGED -> SENT: `.ready` -> app-files/<id>.<ext>, `.ready.md` -> <id>.derived.md, then the final metadata, then the staged
   * metadata goes. `sentKey` is sha256 of the client message id (the plain id is never stored). Idempotent for a file already sent.
   */
  function markSent(id, clientMsgId) {
    need();
    const rec = get(id);
    if (!rec) return null;
    const key = sha256(`sent\0${clientMsgId}`);
    if (rec.where === "files") return rec;
    const { where, ...meta } = rec;
    const ext = KINDS[meta.kind].ext;
    // The ORIGINAL moves first: from that rename on, an interruption at any later step is finished by get() (it sees the original in app-files
    // and the staged record, and completes the derivative, the sheets and the metadata). Before it nothing has moved, so staging is intact.
    fs.renameSync(p.ready(id), p.file(id, ext));
    if (meta.derived) fs.renameSync(p.readyMd(id), p.derived(id));
    if (meta.sheets) { try { fs.renameSync(p.readySheets(id), p.sheets(id)); } catch { /* an aid only: the send goes on */ } }
    const sent = { ...meta, state: "sent", expiresAt: null, sentAt: now(), sentKey: key };
    writeAtomic(p.meta(id), JSON.stringify(sent));
    unlinkQuiet(p.readyMeta(id));
    const b = meta.size + (meta.derived?.size ?? 0) + (meta.sheets?.bytes ?? 0);
    usage.staged.count = Math.max(0, usage.staged.count - 1); usage.staged.bytes = Math.max(0, usage.staged.bytes - b);
    return { ...sent, where: "files" };
  }
  /** Was this sent file sent with this client message id (a resend of the same turn may carry it again)? */
  const sentWith = (rec, clientMsgId) => rec?.state === "sent" && rec.sentKey === sha256(`sent\0${clientMsgId}`);

  /** Delete one id everywhere (original, derivative, metadata). Idempotent: {deleted: false} when nothing was there. */
  function remove(id) {
    if (!ID_RE.test(String(id))) return { deleted: false };
    need();
    const rec = get(id);
    let any = false;
    for (const k of Object.keys(KINDS)) any = unlinkQuiet(p.file(id, KINDS[k].ext)) || any;
    any = unlinkQuiet(p.derived(id)) || any;
    any = unlinkQuiet(p.ready(id)) || any;
    any = unlinkQuiet(p.readyMd(id)) || any;
    any = unlinkQuiet(p.meta(id)) || any;
    any = unlinkQuiet(p.readyMeta(id)) || any;
    any = removeSheetsDir(p.sheets(id)) || any;
    any = removeSheetsDir(p.readySheets(id)) || any;
    if (rec) {
      const b = rec.size + (rec.derived?.size ?? 0) + (rec.sheets?.bytes ?? 0);
      usage.count = Math.max(0, usage.count - 1); usage.bytes = Math.max(0, usage.bytes - b);
      if (rec.where === "staging") { usage.staged.count = Math.max(0, usage.staged.count - 1); usage.staged.bytes = Math.max(0, usage.staged.bytes - b); }
      if (rec.idemSha) idemIndex.delete(rec.idemSha);
    }
    return { deleted: any };
  }

  /**
   * The sweeper: in app-staging ONLY, and only names matching <32 hex>.(part|ready|ready.json|ready.md) that are regular files
   * (lstat: a symlink or a directory is never followed or removed). `.part` older than PART_TTL_MS; a staged set whose `.ready` is
   * older than STAGED_TTL_MS; an orphan `.ready.json`/`.ready.md` (no `.ready`) older than PART_TTL_MS. Ids in flight are skipped.
   * Returns counts only.
   */
  function sweep() {
    need();
    const t = now();
    const out = { parts: 0, staged: 0, orphans: 0 };
    const names = safeList(stagingDir);
    const have = new Set(names);
    for (const name of names) {
      const m = STAGING_NAME_RE.exec(name);
      if (!m || inFlight.has(m[1]) || sending.has(m[1])) continue;
      const full = path.join(stagingDir, name);
      // an interrupted promotion (no .ready, its original already in app-files, the staged record still here): FINISH it, never sweep its pieces
      if (m[2] !== "ready" && m[2] !== "part" && !have.has(`${m[1]}.ready`)) {
        const sm = readJson(p.readyMeta(m[1]));
        if (sm && sm.id === m[1] && Object.hasOwn(KINDS, sm.kind) && regular(p.file(m[1], KINDS[sm.kind].ext))) { get(m[1]); continue; }
      }
      if (m[2] === "ready.sheets") {
        // an orphan sheets dir (no .ready: a commit that died half way) older than PART_TTL_MS; a live set goes with its .ready
        let ds; try { ds = fs.lstatSync(full); } catch { continue; }
        if (ds.isDirectory() && !have.has(`${m[1]}.ready`) && t - ds.mtimeMs > PART_TTL_MS && removeSheetsDir(full)) out.orphans += 1;
        continue;
      }
      const st = regular(full);
      if (!st) continue;
      const age = t - st.mtimeMs;
      if (m[2] === "part") { if (age > PART_TTL_MS && unlinkQuiet(full)) out.parts += 1; continue; }
      if (m[2] === "ready") {
        const meta = readJson(p.readyMeta(m[1]));
        const created = Number.isFinite(meta?.createdAt) ? meta.createdAt : st.mtimeMs;
        if (t - created > STAGED_TTL_MS) { remove(m[1]); out.staged += 1; }
        continue;
      }
      if (!have.has(`${m[1]}.ready`) && age > PART_TTL_MS && unlinkQuiet(full)) out.orphans += 1;
    }
    return out;
  }
  function startSweeper(every = SWEEP_EVERY_MS) {
    if (sweepTimer) return;
    const run = () => { try { const r = sweep(); if (r.parts || r.staged || r.orphans) log?.info?.("app-files", `swept parts=${r.parts} staged=${r.staged} orphans=${r.orphans}`); } catch (err) { log?.warn?.("app-files", `sweep failed: ${err?.code ?? "error"}`); } };
    run();
    sweepTimer = setInterval(run, every);
    sweepTimer.unref?.();
  }
  function stopSweeper() { if (sweepTimer) { clearInterval(sweepTimer); sweepTimer = null; } }

  const api = {
    filesDir, stagingDir, init, get, originalPath, derivedPath, beginUpload, commitStaged, byIdem, markSent, sentWith, remove, sweep,
    startSweeper, stopSweeper, roomFor, openRead,
    hold(ids) { for (const id of ids) sending.set(id, (sending.get(id) ?? 0) + 1); },
    unhold(ids) { for (const id of ids) { const n = (sending.get(id) ?? 0) - 1; if (n > 0) sending.set(id, n); else sending.delete(id); } },
    isHeld: (id) => sending.has(id), rescan: () => { need(); rescan(); },
    usage: () => { need(); return { count: usage.count, bytes: usage.bytes, staged: { ...usage.staged } }; },
  };
  return api;
}

/**
 * verify-files (CONTRACT §5), READ-ONLY: every file of the permanent store and of staging, as {id, state, kind, size, sha256, ok,
 * problems[]}. `hash: true` re-reads each original and compares its sha256 with the metadata. Nothing is repaired, moved or deleted;
 * no name or content is returned (ids and hashes only, which is what basht_files holds). The caller compares with its own index.
 */
export function verifyFilesIndex(stateDir, { hash = true } = {}) {
  const filesDir = path.join(stateDir, "app-files");
  const stagingDir = path.join(stateDir, "app-staging");
  const items = [];
  const list = (d) => { try { return fs.readdirSync(d); } catch { return null; } };
  const hashOf = (file) => {
    let fd;
    try {
      fd = fs.openSync(file, READ);
      const h = crypto.createHash("sha256"); const buf = Buffer.alloc(1 << 20);
      for (;;) { const n = fs.readSync(fd, buf, 0, buf.length, null); if (!n) break; h.update(buf.subarray(0, n)); }
      return h.digest("hex");
    } catch { return null; } finally { if (fd !== undefined) fs.closeSync(fd); }
  };
  const check = (meta, file, state, derivedFile) => {
    const problems = [];
    const st = regular(file);
    if (!st) problems.push("original_missing");
    else if (st.size !== meta.size) problems.push("size_mismatch");
    if (st && hash && hashOf(file) !== meta.sha256) problems.push("sha256_mismatch");
    if (meta.derived && !regular(derivedFile)) problems.push("derivative_missing");
    if (meta.sheets && state === "sent") { try { if (!fs.lstatSync(path.join(path.dirname(file), `${meta.id}.sheets`)).isDirectory()) problems.push("sheets_missing"); } catch { problems.push("sheets_missing"); } }
    items.push({ id: meta.id, state, kind: meta.kind, size: meta.size, sha256: meta.sha256, ok: problems.length === 0, problems });
  };
  const fnames = list(filesDir) ?? [];
  const seen = new Set();
  for (const name of fnames) {
    const m = /^([0-9a-f]{32})\.meta\.json$/.exec(name);
    if (!m) { const f = FILES_NAME_RE.exec(name); if (f) seen.add(f[1]); continue; }
    const meta = readJson(path.join(filesDir, name));
    if (!meta || meta.id !== m[1] || !Object.hasOwn(KINDS, meta.kind)) { items.push({ id: m[1], state: "unknown", ok: false, problems: ["meta_unreadable"] }); continue; }
    check(meta, path.join(filesDir, `${meta.id}.${KINDS[meta.kind].ext}`), "sent", path.join(filesDir, `${meta.id}.derived.md`));
  }
  const metaIds = new Set(items.map((i) => i.id));
  for (const id of seen) if (!metaIds.has(id)) items.push({ id, state: "unknown", ok: false, problems: ["meta_missing"] });
  for (const name of list(stagingDir) ?? []) {
    const m = /^([0-9a-f]{32})\.ready\.json$/.exec(name);
    if (!m) continue;
    const meta = readJson(path.join(stagingDir, name));
    if (!meta || meta.id !== m[1] || !Object.hasOwn(KINDS, meta.kind)) continue;
    check(meta, path.join(stagingDir, `${meta.id}.ready`), "staged", path.join(stagingDir, `${meta.id}.ready.md`));
  }
  return { ok: items.every((i) => i.ok), present: fnames !== null, items };
}
