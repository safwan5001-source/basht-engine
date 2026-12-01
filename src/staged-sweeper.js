// B7 (lab L5/L8, CONTRACT §5): sweeper for the engine's per-turn STAGED COPIES of uploaded files.
// OpenClaw 2026.11.10 (dist staged-inputs-*.mjs, STAGED_INPUT_DIRECTORY_PREFIX "media/inbound/openclaw-staged-") copies every file of a
// turn into <workspace>/media/inbound/openclaw-staged-<uuid>/input-<id> with a fixed `.gitignore` marker, and never removes it (not even
// attachments.ttlHours): a second copy on disk and in every backup. Lab L8: only the agent reads that copy, through the path printed in
// the turn's prompt; history, downloads and `media://inbound/<id>` use <state>/media/inbound. Deleting a staged dir older than 7 days
// breaks only an agent re-reading that old printed path (it can use media://inbound/<id>).
//
// Deleted ONLY when every check holds (anything else is skipped and counted, never deleted):
//   - <workspace>/media and <workspace>/media/inbound are real directories (not symlinks), and realpath(inbound) is exactly
//     realpath(<workspace>)/media/inbound (never anything outside the workspace's media/inbound);
//   - the entry name is exactly ^openclaw-staged-(<uuid v1-8 lowercase>|<64 lowercase hex>)$ and the entry is a directory, not a symlink,
//     owned by this process's user;
//   - it holds only regular files (no sub-directory, symlink, FIFO, device), each with one link, among them `.gitignore` byte-identical to
//     the engine's marker (78 bytes, STAGED_GITIGNORE below);
//   - the directory's mtime and EVERY file's mtime and ctime are older than maxAgeMs (default 7 days).
// Deletion unlinks the listed names inside the dir (an unlink never follows a final symlink) and then rmdir (fails, and is counted, if
// anything new appeared). Dry-run checks the same and deletes nothing. Logs carry counts only (never a name or a path).
import fs from "node:fs";
import path from "node:path";

export const STAGED_PREFIX = "openclaw-staged-";
export const STAGED_NAME_RE = /^openclaw-staged-(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{64})$/;
/** OpenClaw 2026.11.10 STAGED_INPUT_GITIGNORE (78 bytes, sha256 c2ae4885…8e6f): the marker that a dir is the engine's staged copy. */
export const STAGED_GITIGNORE = "# Raw task inputs remain private; copy outputs into the project to publish.\n*\n";
export const STAGED_MAX_AGE_MS = 7 * 24 * 60 * 60_000;
export const SWEEP_INTERVAL_MS = 6 * 60 * 60_000;
export const SWEEP_FIRST_DELAY_MS = 10 * 60_000;
const MARKER = Buffer.from(STAGED_GITIGNORE, "utf8");
const MAX_ENTRIES_PER_DIR = 64;
const MAX_DIRS_PER_PASS = 5000;

/** BASHT_STAGED_SWEEP: "on" deletes, "dry-run" only counts, anything else (default unset) = the runner is not started. */
export function stagedSweepModeFromEnv(env = process.env) {
  const v = env?.BASHT_STAGED_SWEEP;
  return v === "on" ? "on" : v === "dry-run" ? "dry-run" : "off";
}

/** The real <workspace>/media/inbound when it is safe to work in, else null. */
function inboundOf(workspaceDir) {
  try {
    if (typeof workspaceDir !== "string" || !path.isAbsolute(workspaceDir)) return null;
    const media = path.join(workspaceDir, "media"), inbound = path.join(media, "inbound");
    for (const d of [media, inbound]) { const st = fs.lstatSync(d); if (!st.isDirectory() || st.isSymbolicLink()) return null; }
    // the KERNEL's view (realpath(3)): Node's JS realpath normalises "x/link/.." lexically first, the kernel follows the link; a
    // workspace path whose two readings differ is refused (review F9)
    const real = fs.realpathSync.native(inbound);
    return real === path.join(fs.realpathSync.native(workspaceDir), "media", "inbound") ? real : null;
  } catch { return null; }
}

const markerOk = (p) => {
  let fd;
  try {
    fd = fs.openSync(p, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size !== MARKER.length || st.nlink !== 1) return false;
    const b = Buffer.alloc(MARKER.length + 1);
    const n = fs.readSync(fd, b, 0, b.length, 0);
    return n === MARKER.length && b.subarray(0, n).equals(MARKER);
  } catch { return false; } finally { if (fd !== undefined) { try { fs.closeSync(fd); } catch { /* closed */ } } }
};

/** Judge one staged dir: {ok:true, files:[names]} or {ok:false, why}. */
export function judgeStagedDir(dir, { now = Date.now(), maxAgeMs = STAGED_MAX_AGE_MS, uid = process.getuid?.() } = {}) {
  let st;
  try { st = fs.lstatSync(dir); } catch { return { ok: false, why: "gone" }; }
  if (st.isSymbolicLink()) return { ok: false, why: "symlink" };
  if (!st.isDirectory()) return { ok: false, why: "not_dir" };
  if (uid !== undefined && st.uid !== uid) return { ok: false, why: "owner" };
  if (now - st.mtimeMs < maxAgeMs) return { ok: false, why: "young" };
  let names;
  try { names = fs.readdirSync(dir); } catch { return { ok: false, why: "unreadable" }; }
  if (names.length > MAX_ENTRIES_PER_DIR) return { ok: false, why: "too_many_entries" };
  if (!names.includes(".gitignore")) return { ok: false, why: "no_marker" };
  for (const n of names) {
    let s;
    try { s = fs.lstatSync(path.join(dir, n)); } catch { return { ok: false, why: "unreadable" }; }
    if (!s.isFile()) return { ok: false, why: "not_regular" };
    if (s.nlink !== 1) return { ok: false, why: "hard_link" };
    if (now - s.mtimeMs < maxAgeMs || now - s.ctimeMs < maxAgeMs) return { ok: false, why: "young" };
  }
  if (!markerOk(path.join(dir, ".gitignore"))) return { ok: false, why: "marker_mismatch" };
  return { ok: true, files: names };
}

/**
 * One pass. Returns counts only: {mode, scanned, eligible, removed, failed, skipped:{why:n}, unavailable}.
 * @param {{workspaceDir:string, dryRun?:boolean, now?:number, maxAgeMs?:number, log?:(line:string)=>void}} o
 */
export function sweepStagedCopies({ workspaceDir, dryRun = false, now = Date.now(), maxAgeMs = STAGED_MAX_AGE_MS, log, uid = process.getuid?.(), beforeDelete } = {}) {
  const out = { mode: dryRun ? "dry-run" : "on", scanned: 0, eligible: 0, removed: 0, failed: 0, skipped: {}, unavailable: false };
  const skip = (why) => { out.skipped[why] = (out.skipped[why] ?? 0) + 1; };
  if (!(Number.isFinite(maxAgeMs) && maxAgeMs >= 24 * 60 * 60_000)) maxAgeMs = STAGED_MAX_AGE_MS; // never younger than one day
  const inbound = inboundOf(workspaceDir);
  if (!inbound) { out.unavailable = true; log?.(`staged sweep (${out.mode}): workspace media/inbound unavailable`); return out; }
  let names = [];
  try { names = fs.readdirSync(inbound); } catch { out.unavailable = true; return out; }
  for (const name of names) {
    if (!name.startsWith(STAGED_PREFIX)) continue;
    if (out.scanned >= MAX_DIRS_PER_PASS) break;
    out.scanned += 1;
    if (!STAGED_NAME_RE.test(name)) { skip("name"); continue; }
    const dir = path.join(inbound, name);
    const j = judgeStagedDir(dir, { now, maxAgeMs, uid });
    if (!j.ok) { skip(j.why); continue; }
    out.eligible += 1;
    if (dryRun) continue;
    try {
      beforeDelete?.(dir); // tests only: the window between judging and deleting
      // the dir is checked again right before (a swap for a symlink after judging is refused here)
      const st = fs.lstatSync(dir);
      if (!st.isDirectory() || st.isSymbolicLink()) { skip("symlink"); continue; }
      for (const f of j.files) fs.unlinkSync(path.join(dir, f));
      fs.rmdirSync(dir);
      out.removed += 1;
    } catch { out.failed += 1; }
  }
  const sk = Object.entries(out.skipped).map(([k, v]) => `${k}=${v}`).join(",");
  log?.(`staged sweep (${out.mode}): scanned=${out.scanned} eligible=${out.eligible} removed=${out.removed} failed=${out.failed}${sk ? ` skipped=${sk}` : ""}`);
  return out;
}

/**
 * The scheduled runner the wrapper starts (src/server.js, after the gateway is up; see docs/BASHT_FILES_SECURITY.md "Staged copies"):
 *   const mode = stagedSweepModeFromEnv(); if (mode !== "off") startStagedSweeper({ workspaceDir: WORKSPACE_DIR, dryRun: mode === "dry-run",
 *     log: (l) => console.log(`[staged-sweep] ${l}`) });
 * First pass after `firstDelayMs`, then every `intervalMs`; timers are unref'd; a pass never throws. Returns {stop(), runNow()}.
 */
export function startStagedSweeper({ workspaceDir, dryRun = false, intervalMs = SWEEP_INTERVAL_MS, firstDelayMs = SWEEP_FIRST_DELAY_MS, maxAgeMs = STAGED_MAX_AGE_MS, log,
  setTimer = setTimeout, clearTimer = clearTimeout, now = () => Date.now() } = {}) {
  let timer = null, stopped = false;
  const runNow = () => {
    try { return sweepStagedCopies({ workspaceDir, dryRun, now: now(), maxAgeMs, log }); } catch { log?.("staged sweep: pass failed"); return null; }
  };
  const schedule = (ms) => {
    if (stopped) return;
    timer = setTimer(() => { runNow(); schedule(intervalMs); }, ms);
    timer?.unref?.();
  };
  schedule(firstDelayMs);
  return { runNow, stop() { stopped = true; if (timer) clearTimer(timer); } };
}
