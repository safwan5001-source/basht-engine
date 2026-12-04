// BASHT safe document extractor: the Node side (CONTRACT §2.4). ENG-1 injects `extractFile` as `deps.extract`.
//
//   extractFile({ path, kind, cursor?, signal?, outDir? }) -> Promise<{ ok, derivativePath?, meta, error?, ... }>
//
// Runs tools/office/safe_extract.py with the office venv's Python (`$OFFICE_PYTHON`, default /opt/basht-office/bin/python)
// as `python -I -S` (the parent is standard-library only; it starts its own sandboxed worker with the venv). One
// extraction at a time per process (a second call gets `busy` + `retryAfter`, the parent's file lock covers other
// processes such as the agent's CLI), a 120 s limit after which the whole process group is SIGKILLed, an AbortSignal
// that does the same. It never throws and never logs: no file name, path, content or extract text leaves this module
// except in the returned object. Rejected files are recorded by the parent as <stateDir>/app-quarantine/<sha256>.json
// (reason only). Design, limits and codes: docs/BASHT_OFFICE.md.
//
// REMOTE MODE (BASHT_DOCS_URL set, the production layout): this process never parses a document. The same call runs
// tools/docs-client/remote_extract.py (same command line, same JSON) which sends the bytes to the private basht-docs service
// (docs/BASHT_DOCS_SERVICE.md) and writes the returned derivative/CSV/profile into outDir. There is no fallback to a local parser:
// no URL, no answer or a malformed answer = engine_unavailable. The sandbox level this module reports is the SERVICE's, read by its probe.
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const DEFAULT_OFFICE_PYTHON = "/opt/basht-office/bin/python";
export const EXTRACT_TIMEOUT_MS = 120_000;
export const BUSY_RETRY_AFTER_S = 5;
export const OFFICE_KINDS = Object.freeze(["pdf", "docx", "xlsx", "pptx", "xls", "txt", "md", "csv", "json"]);
/** Closed error codes (CONTRACT §2.2 list ∩ extractor) + `bad_cursor`/`aborted` (caller-caused; see B7-ENG2-CONTRACT-CHANGES). */
export const EXTRACT_ERRORS = Object.freeze(["empty", "too_large", "unsupported_type", "macro_rejected", "encrypted", "corrupt",
  "unsafe", "busy", "engine_unavailable", "bad_cursor", "aborted"]);
/** Closed warning codes (CONTRACT §2.3). */
export const EXTRACT_WARNINGS = Object.freeze(["text_truncated", "pages_truncated", "rows_truncated", "sheets_truncated",
  "scanned_unreadable", "scanned_images_only", "ocr_used", "not_utf8_text", "formulas_uncached", "hidden_content",
  "external_links_ignored", "dde_neutralised"]);
const META_NUMBERS = ["pages", "pagesRead", "chars", "charsRead", "sheets", "rows", "slides", "firstPage", "lastPage", "ocrPages",
  "visionPages", "rowsRead", "sheetsRead", "slidesRead", "blocks", "blocksRead"];
const TEXT_LAYERS = new Set(["full", "partial", "none"]);
export const CURSOR_RE = /^(?:p\d{1,6}|b\d{1,7}|s\d{1,5}|x\d{1,4}:\d{1,7}|c\d{1,9})$/;
const STDOUT_MAX = 1024 * 1024;
const HERE = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_EXTRACTOR_SCRIPT = path.resolve(HERE, "../tools/office/safe_extract.py");
export const DEFAULT_REMOTE_SCRIPT = path.resolve(HERE, "../tools/docs-client/remote_extract.py");
export const REMOTE_EXTRACT_TIMEOUT_MS = 150_000;     // 120 s service-side kill + upload and download
const TESSDATA_DIRS = ["/usr/share/tesseract-ocr/5/tessdata", "/usr/share/tesseract-ocr/4.00/tessdata", "/usr/share/tessdata"];

/** The worker's confinement as the extractor reported it (never assumed): level "kernel" (seccomp + landlock), "seccomp", or
 * "audit-hook-only" (the host refused the kernel layers); the booleans say exactly what was installed. */
export function sanitizeSandbox(sb) {
  if (!sb || typeof sb !== "object") return null;
  const level = ["kernel", "seccomp", "audit-hook-only"].includes(sb.level) ? sb.level : "audit-hook-only";
  return { level, seccomp: sb.seccomp === true, landlock: Number.isSafeInteger(sb.landlock) && sb.landlock > 0 ? sb.landlock : 0,
    noNewPrivs: sb.noNewPrivs === true, dlopenClosed: sb.dlopenClosed === true, unprivileged: Number.isSafeInteger(sb.uid) && sb.uid > 0 };
}

function emptyMeta(kind) {
  return { kind: OFFICE_KINDS.includes(kind) ? kind : "unknown", truncated: false, warnings: [] };
}

/** Keep only the contract's Extract fields (and the documented additive counters), with checked types. */
export function sanitizeMeta(m, kind) {
  const out = emptyMeta(kind);
  if (!m || typeof m !== "object") return out;
  out.truncated = m.truncated === true;
  out.warnings = Array.isArray(m.warnings) ? [...new Set(m.warnings.filter((w) => EXTRACT_WARNINGS.includes(w)))].sort() : [];
  for (const k of META_NUMBERS) if (Number.isSafeInteger(m[k]) && m[k] >= 0) out[k] = m[k];
  if (TEXT_LAYERS.has(m.textLayer)) out.textLayer = m.textLayer;
  if (typeof m.nextCursor === "string" && CURSOR_RE.test(m.nextCursor)) out.nextCursor = m.nextCursor;
  if (out.nextCursor && !out.truncated) out.truncated = true;
  return out;
}

function within(dir, p) {
  if (typeof p !== "string" || typeof dir !== "string" || !path.isAbsolute(p) || p.includes("\0")) return false;
  const rel = path.relative(path.resolve(dir), path.resolve(p));
  return rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel);
}

function defaultOutDir(p, cursor) {
  const base = path.basename(p).replace(/\.[^.]*$/, "") || "input";
  return path.join(path.dirname(p), `${base}.derived${cursor ? "." + cursor.replace(":", "-") : ""}`);
}

function killGroup(child, evenIfExited = false) {
  if (!child?.pid || (!evenIfExited && (child.exitCode !== null || child.signalCode !== null))) return;
  try { process.kill(-child.pid, "SIGKILL"); } catch { try { child.kill("SIGKILL"); } catch { /* gone */ } }
}

function sha256File(p) {
  return new Promise((resolve) => {
    const h = crypto.createHash("sha256");
    let s;
    try { s = fs.createReadStream(p, { flags: fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW }); } catch { resolve(null); return; }
    s.on("error", () => resolve(null));
    s.on("data", (b) => h.update(b));
    s.on("end", () => resolve(h.digest("hex")));
  });
}

function writeQuarantine(qdir, sha, kind, error, reason) {
  try {
    fs.mkdirSync(qdir, { recursive: true, mode: 0o700 });
    if (!fs.lstatSync(qdir).isDirectory()) return;
    const tmp = path.join(qdir, `.${sha}.${process.pid}.tmp`);
    const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
    fs.writeSync(fd, JSON.stringify({ v: 1, error, reason, kind, at: new Date().toISOString() }));
    fs.closeSync(fd);
    fs.renameSync(tmp, path.join(qdir, `${sha}.json`));
  } catch { /* best effort, reason-only record */ }
}

/**
 * @param {{python?: string, script?: string, stateDir?: string, quarantineDir?: string, timeoutMs?: number}} [opts]
 */
export function createOfficeExtractor(opts = {}) {
  const python = () => opts.python ?? (process.env.OFFICE_PYTHON?.trim() || DEFAULT_OFFICE_PYTHON);
  /** The private service's base URL (http/https, no credentials, no path) or "" when this process is not in remote mode. */
  const docsUrl = () => {
    const v = String(opts.docsUrl ?? process.env.BASHT_DOCS_URL ?? "").trim();
    try { const u = new URL(v); return (u.protocol === "http:" || u.protocol === "https:") && u.hostname && !u.username && !u.password && (u.pathname === "/" || u.pathname === "") && !u.search && !u.hash ? v : ""; } catch { return ""; }
  };
  // Remote mode is decided by the variable being SET (any non-empty value), never by it being valid: a malformed URL (a typo such as a missing
  // scheme) must leave the extractor unavailable, not silently fall back to a local parser at a lower isolation level.
  const remote = () => String(opts.docsUrl ?? process.env.BASHT_DOCS_URL ?? "").trim() !== "";
  /** The shared secret of the private service (HMAC request signing, docs/BASHT_DOCS_SERVICE.md). Without a usable one no request can succeed, so the
   *  extractor is unavailable (fail closed) instead of sending anything unauthenticated. 32-256 printable characters, as the service requires. */
  const docsToken = () => { const t = String(opts.docsToken ?? process.env.BASHT_DOCS_TOKEN ?? "").trim(); return /^[\x21-\x7e]{32,256}$/.test(t) ? t : ""; };
  const script = () => opts.script ?? (remote() ? DEFAULT_REMOTE_SCRIPT : DEFAULT_EXTRACTOR_SCRIPT);
  let lastProbe = null;
  const stateDir = () => opts.stateDir ?? (process.env.OPENCLAW_STATE_DIR?.trim() || path.join(os.homedir(), ".openclaw"));
  const quarantineDir = () => opts.quarantineDir ?? path.join(stateDir(), "app-quarantine");
  const timeoutMs = () => (Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0 ? opts.timeoutMs : (remote() ? REMOTE_EXTRACT_TIMEOUT_MS : EXTRACT_TIMEOUT_MS));
  let running = false;
  let lastSandbox = null;

  function officeAvailable() {
    try {
      fs.accessSync(python(), fs.constants.X_OK);
      if (remote()) return docsUrl() !== "" && docsToken() !== "" && fs.statSync(script()).isFile();   // no worker, no parser here: the service holds them; a malformed URL = unavailable
      const dir = path.dirname(script());
      return fs.statSync(script()).isFile() && fs.statSync(path.join(dir, "worker.py")).isFile();
    } catch { return false; }
  }

  function ocrAvailable() {
    if (!officeAvailable()) return false;
    if (remote()) return lastProbe?.ocr === true;                      // the service's own report (tesseract + Arabic + English there)
    try { fs.accessSync("/usr/bin/tesseract", fs.constants.X_OK); } catch { return false; }
    return TESSDATA_DIRS.some((d) => ["ara", "eng"].every((l) => { try { return fs.statSync(path.join(d, `${l}.traineddata`)).size > 0; } catch { return false; } }));
  }

  /** Deep check (spawns the venv once): {python, imports, ocr, langs}. For diagnostics, not per request. */
  function probeOffice() {
    return new Promise((resolve) => {
      const fail = { python: false, imports: false, ocr: false, langs: [] };
      if (!officeAvailable()) { resolve(fail); return; }
      let out = "";
      let child;
      try {
        child = spawn(python(), ["-I", "-S", script(), "--probe", "--python", python()], { detached: true, stdio: ["ignore", "pipe", "ignore"], env: probeEnv() });
      } catch { resolve(fail); return; }
      const t = setTimeout(() => killGroup(child), 60_000);
      child.stdout.on("data", (b) => { if (out.length < 65536) out += b; });
      child.on("error", () => { clearTimeout(t); resolve(fail); });
      child.on("close", () => {
        clearTimeout(t);
        try {
          const r = JSON.parse(out);
          const sandbox = sanitizeSandbox(r.sandbox);
          if (sandbox && r.imports === true) lastSandbox = sandbox;
          if (remote()) lastProbe = { ocr: r.ocr === true && r.imports === true };
          resolve({ python: r.python === true, imports: r.imports === true, ocr: r.ocr === true, langs: Array.isArray(r.langs) ? r.langs.filter((l) => l === "ara" || l === "eng") : [], sandbox });
        } catch { resolve(fail); }
      });
    });
  }

  async function extractFile(args = {}) {
    const kind = args?.kind;
    const fail = (error, extra = {}) => ({ ok: false, error, meta: emptyMeta(kind), ...extra });
    try {
      const p = args?.path;
      const cursor = args?.cursor ?? "";
      const signal = args?.signal;
      if (!OFFICE_KINDS.includes(kind)) return fail("unsupported_type");
      if (typeof p !== "string" || !path.isAbsolute(p) || p.includes("\0") || p.length > 4096) return fail("unsupported_type");
      if (typeof cursor !== "string" || (cursor && !CURSOR_RE.test(cursor))) return fail("bad_cursor");
      const outDir = args?.outDir ?? defaultOutDir(p, cursor);
      if (typeof outDir !== "string" || !path.isAbsolute(outDir) || outDir.includes("\0")) return fail("unsupported_type");
      if (signal?.aborted) return fail("aborted");
      if (running) return fail("busy", { retryAfter: BUSY_RETRY_AFTER_S });
      if (!officeAvailable()) return fail("engine_unavailable");
      running = true;
      try {
        return await run(p, kind, cursor, outDir, signal);
      } finally {
        running = false;
      }
    } catch {
      return fail("engine_unavailable");
    }
  }

  /** The parent's environment is otherwise empty; the isolation level the OWNER required is passed explicitly (validated), so the worker enforces the
   *  same level the bridge accepted after its probe (Codex P2, PR #3). The parsing worker itself keeps an empty environment. */
  function probeEnv() {
    return remote() ? { LANG: "C.UTF-8", PATH: "/usr/bin:/bin", BASHT_DOCS_URL: docsUrl(), BASHT_DOCS_TOKEN: docsToken() } : { LANG: "C.UTF-8", PATH: "/usr/bin:/bin" };
  }

  function extractorEnv() {
    const env = { LANG: "C.UTF-8", LC_ALL: "C.UTF-8", PATH: "/usr/bin:/bin" };
    if (remote()) { env.BASHT_DOCS_URL = docsUrl(); env.BASHT_DOCS_TOKEN = docsToken(); return env; }       // the service decides the isolation level, not this process
    if (["kernel", "seccomp", "audit-hook-only"].includes(opts.requireSandbox)) env.OFFICE_REQUIRE_SANDBOX = opts.requireSandbox;
    return env;
  }

  function run(p, kind, cursor, outDir, signal) {
    return new Promise((resolve) => {
      const argv = ["-I", "-S", script(), p, "--kind", kind, "--out", outDir, "--quarantine", quarantineDir(), "--python", python()];
      if (cursor) argv.push("--cursor", cursor);
      let child;
      try {
        child = spawn(python(), argv, { detached: true, stdio: ["ignore", "pipe", "pipe"], env: extractorEnv() });
      } catch {
        resolve({ ok: false, error: "engine_unavailable", meta: emptyMeta(kind) });
        return;
      }
      let out = Buffer.alloc(0);
      let overflow = false;
      let ended = null;                       // "timeout" | "aborted" when we killed it
      let settled = false;
      const finish = (r) => { if (!settled) { settled = true; clearTimeout(timer); signal?.removeEventListener?.("abort", onAbort); resolve(r); } };
      const timer = setTimeout(() => { ended = "timeout"; killGroup(child); }, timeoutMs());
      const onAbort = () => { ended = "aborted"; killGroup(child); };
      signal?.addEventListener?.("abort", onAbort, { once: true });
      child.stdout.on("data", (b) => {
        if (out.length + b.length > STDOUT_MAX) { overflow = true; killGroup(child); return; }
        out = Buffer.concat([out, b]);
      });
      child.stderr.on("data", () => { /* drained, never logged: it may quote document text */ });
      child.on("error", () => finish({ ok: false, error: "engine_unavailable", meta: emptyMeta(kind) }));
      child.on("close", () => onClose().catch(() => finish({ ok: false, error: "engine_unavailable", meta: emptyMeta(kind) })));
      const onClose = async () => {
        killGroup(child, true);               // anything left in the group (normally empty; ESRCH is ignored)
        if (ended === "aborted") return finish({ ok: false, error: "aborted", meta: emptyMeta(kind) });
        if (ended === "timeout") {
          const sha = await sha256File(p);
          if (sha) writeQuarantine(quarantineDir(), sha, kind, "unsafe", "timeout");
          return finish({ ok: false, error: "unsafe", reason: "timeout", meta: emptyMeta(kind) });
        }
        if (overflow) return finish({ ok: false, error: "engine_unavailable", meta: emptyMeta(kind) });
        let r;
        try { r = JSON.parse(out.toString("utf8")); } catch { return finish({ ok: false, error: "engine_unavailable", meta: emptyMeta(kind) }); }
        finish(shape(r, kind, outDir));
      };
    });
  }

  function shape(r, kind, outDir) {
    if (!r || typeof r !== "object") return { ok: false, error: "engine_unavailable", meta: emptyMeta(kind) };
    const meta = sanitizeMeta(r.meta, kind);
    const stats = r.stats && typeof r.stats === "object" ? {
      elapsedMs: Number.isFinite(r.stats.elapsed_s) ? Math.round(r.stats.elapsed_s * 1000) : undefined,
      childPeakRssMb: Number.isFinite(r.stats.child_peak_rss_mb) ? r.stats.child_peak_rss_mb : undefined,
      ocrPages: Number.isSafeInteger(r.stats.ocr_pages) ? r.stats.ocr_pages : undefined,
    } : undefined;
    const sha256 = typeof r.sha256 === "string" && /^[0-9a-f]{64}$/.test(r.sha256) ? r.sha256 : undefined;
    if (r.ok !== true) {
      const error = EXTRACT_ERRORS.includes(r.error) ? r.error : "engine_unavailable";
      const res = { ok: false, error, meta, sha256, stats };
      if (typeof r.reason === "string" && /^[a-z_]{1,40}$/.test(r.reason)) res.reason = r.reason;
      if (error === "busy") res.retryAfter = BUSY_RETRY_AFTER_S;
      return res;
    }
    if (!within(outDir, r.derivativePath)) return { ok: false, error: "engine_unavailable", meta: emptyMeta(kind) };
    const files = (a) => (Array.isArray(a) ? a.filter((x) => within(outDir, x)) : []);
    const sandbox = sanitizeSandbox(r.sandbox);
    if (sandbox) lastSandbox = sandbox;
    const res = { ok: true, derivativePath: r.derivativePath, meta, sha256, stats, outDir, csvPaths: files(r.csvPaths), sandbox };
    if (within(outDir, r.profilePath)) res.profilePath = r.profilePath;
    return res;
  }

  /** The confinement the last extraction (or probeOffice) reported; null until one ran. Not a guess: see sanitizeSandbox. */
  const sandboxLevel = () => lastSandbox;
  return { extractFile, officeAvailable, ocrAvailable, probeOffice, sandboxLevel, isBusy: () => running };
}

let defaultExtractor = null;
const dflt = () => (defaultExtractor ??= createOfficeExtractor());

/** The default instance (environment read at call time): what ENG-1 injects as `deps.extract`. */
export function extractFile(args) { return dflt().extractFile(args); }
/** Cheap synchronous check for `/status` `files.office.v1`: the venv Python and the extractor files are present. */
export function officeAvailable() { return dflt().officeAvailable(); }
/** Cheap synchronous check for `/status` `files.ocr.v1`: office available + tesseract with Arabic and English data. */
export function ocrAvailable() { return dflt().ocrAvailable(); }
export function probeOffice() { return dflt().probeOffice(); }
/** The worker confinement last reported by the default instance ({level, seccomp, landlock, noNewPrivs, dlopenClosed, unprivileged}) or null. */
export function sandboxLevel() { return dflt().sandboxLevel(); }
