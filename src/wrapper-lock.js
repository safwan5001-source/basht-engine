// One lock for every step of the wrapper that writes the OpenClaw config at gateway start (agent defaults, protection plugins, HQ plugin, HQ agents,
// admin-tool deny), plus the private directory that lock (and src/hq-agents.js's crash-recovery journal) live in.
//
// Where: <dataDir>/.basht-wrapper/ (mode 0700). It is NOT inside the agents' workspace tree (<dataDir>/hq-agents/...). The wrapper and the gateway
// (and so every agent) run as the same OS user in this image (USER openclaw), so 0700 is the floor and not a wall against an agent that can run code
// as that user (main with exec). It does keep the file out of the reach of agents limited to their own workspace (fs.workspaceOnly, no exec), which is
// what the HQ agents are. What a hostile writer can still do to the lock is only denial of service for this start; what it can do to the journal is
// bounded by the allow-list and the HMAC in src/hq-agents.js.
//
// Guarantees (each is tested in src/wrapper-lock.test.mjs):
//   * the lock file appears atomically WITH its content (tmp file + link()), so a reader never sees an empty or partial lock;
//   * a lock is stale if it is unreadable/malformed, its timestamp is in the future, it names this very pid but a nonce this
//     process does not hold (a leftover of an earlier incarnation), the boot id differs, the holder process is gone, or the holder pid now belongs to a
//     process with another start time (PID reuse after a container restart: PIDs are deterministic there). A holder whose identity is PROVEN (same pid, same /proc start time, same boot)
//     is never stale by age, however slow it is; age (10 min) only counts where /proc is unavailable;
//   * a stale lock is taken over by rename() to a unique name followed by a re-check of what was moved (never unlink-then-create); if the moved file
//     turns out to be live it is linked back;
//   * release only removes a lock that still carries this run's nonce; `held()` lets a holder re-verify before each write.
// Not guaranteed: the window between a successful `held()` and the write that follows it, and a displaced holder whose lock could not be linked back
// because a third process created one in that same instant (both need three contenders inside microseconds); and NFS-style filesystems without atomic link().
import { randomBytes } from "node:crypto";
import { constants } from "node:fs";
import { chmod, link, lstat, mkdir, open, readFile, rename, unlink } from "node:fs/promises";
import { join } from "node:path";

export const WRAPPER_DIR = ".basht-wrapper", LOCK_NAME = "config.lock";
export const LOCK_MAX_AGE_MS = 10 * 60_000, FUTURE_SKEW_MS = 60_000;
const HELD = new Set();                                   // nonces held by THIS process (two applyHqAgents calls in one process must still exclude each other)
const rnd = () => randomBytes(8).toString("hex");
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

/** What the lock needs to know about the machine; injectable for tests. startOf: the /proc start time, "gone" (no such process) or null (cannot tell). */
export const realSys = {
  async bootId() { try { return (await readFile("/proc/sys/kernel/random/boot_id", "utf8")).trim() || null; } catch { return null; } },
  async startOf(pid) {
    try { const s = await readFile(`/proc/${pid}/stat`, "utf8"); const f = s.slice(s.lastIndexOf(")") + 2).split(" "); return f[19] || null; }   // field 22 = starttime
    catch (e) { return e.code === "ENOENT" || e.code === "ESRCH" ? "gone" : null; }
  },
  alive(pid) { try { process.kill(pid, 0); return true; } catch (e) { return e.code === "EPERM"; } },
};

/** The private directory: <dataDir> must be a real directory (not a link); the wrapper dir is created 0700, must be ours, not a link, and not group/other accessible. */
export async function ensureWrapperDir(dataDir) {
  const st0 = await lstat(dataDir).catch((e) => { throw new Error(e.code === "ENOENT" ? `data dir ${dataDir} does not exist` : e.message); });
  if (st0.isSymbolicLink() || !st0.isDirectory()) throw new Error("the data dir is a symlink or not a directory: refused");
  const dir = join(dataDir, WRAPPER_DIR);
  let st = await lstat(dir).catch((e) => { if (e.code === "ENOENT") return null; throw e; });
  if (!st) { try { await mkdir(dir, { mode: 0o700 }); } catch (e) { if (e.code !== "EEXIST") throw e; } st = await lstat(dir); }
  if (st.isSymbolicLink() || !st.isDirectory()) throw new Error("the wrapper dir is a symlink or not a directory: refused");
  if (typeof process.getuid === "function" && st.uid !== process.getuid()) throw new Error("the wrapper dir is owned by another user: refused");
  if (st.mode & 0o077) { await chmod(dir, 0o700); st = await lstat(dir); if (st.mode & 0o077) throw new Error("the wrapper dir is accessible to group/other and could not be tightened: refused"); }
  return dir;
}

async function readRaw(path) {                            // null: absent. "": present but not a small regular file (treated as garbage = stale)
  let fh; try { fh = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW); } catch (e) { if (e.code === "ENOENT") return null; if (e.code === "ELOOP" || e.code === "EISDIR") return ""; throw e; }
  try { const st = await fh.stat(); if (!st.isFile() || st.size > 4096) return ""; return await fh.readFile("utf8"); } finally { await fh.close(); }
}
const parse = (raw) => { try { const j = JSON.parse(raw); return isObj(j) ? j : null; } catch { return null; } };

/** Is this lock content stale? {stale, why}. */
export async function judge(raw, now, sys) {
  const j = parse(raw);
  if (!j || !Number.isInteger(j.pid) || j.pid <= 0 || typeof j.ts !== "number" || !Number.isFinite(j.ts) || typeof j.nonce !== "string" || !j.nonce) return { stale: true, why: "empty or malformed" };
  if (j.pid === process.pid) return HELD.has(j.nonce) ? { stale: false } : { stale: true, why: "names this pid but not a lock this process holds (leftover of an earlier incarnation)" };
  if (j.ts > now + FUTURE_SKEW_MS) return { stale: true, why: "timestamp in the future" };
  const boot = await sys.bootId();
  if (boot && j.boot !== boot) return { stale: true, why: "another boot" };
  const st = await sys.startOf(j.pid);
  if (st === "gone") return { stale: true, why: "holder process is gone" };
  if (st) return !j.start || j.start !== st ? { stale: true, why: "pid reused by another process" } : { stale: false };       // identity proven: a running holder is NEVER stale by age (a slow run is not a dead one)
  if (!sys.alive(j.pid)) return { stale: true, why: "holder process is gone" };
  return now - j.ts > LOCK_MAX_AGE_MS ? { stale: true, why: "older than 10 minutes and its identity cannot be proven (no /proc)" } : { stale: false };   // the weak check: only here does age count
}

async function createLinked(dir, lock, content) {         // atomic create-with-content: the lock never exists empty or partial
  const tmp = join(dir, `.lock-${rnd()}.tmp`); const fh = await open(tmp, "wx", 0o600);
  try { try { await fh.writeFile(content); await fh.sync(); } finally { await fh.close(); } await link(tmp, lock); } finally { await unlink(tmp).catch(() => {}); }
}
async function takeOver(lock, now, sys) {                 // rename to a unique name, then look at what we actually moved
  const moved = `${lock}.stale-${rnd()}`;
  try { await rename(lock, moved); } catch (e) { if (e.code === "ENOENT") return; throw e; }
  const raw = await readRaw(moved);
  if (!(await judge(raw ?? "", now, sys)).stale) { try { await link(moved, lock); } catch { /* a third process created one meanwhile; the displaced holder's held() will notice */ } }
  await unlink(moved).catch(() => {});
}
async function removeIfOurs(lock, nonce) {
  const moved = `${lock}.rel-${rnd()}`; try { await rename(lock, moved); } catch (e) { if (e.code === "ENOENT") return; throw e; }
  const j = parse((await readRaw(moved)) ?? "");
  if (!(j && j.nonce === nonce && j.pid === process.pid)) { try { await link(moved, lock); } catch { /* not ours and not restorable: it was stale or replaced */ } }
  await unlink(moved).catch(() => {});
}

/** {locked:true} | {handle:{nonce, held(), release()}}. waitMs > 0 polls a live holder. Throws only on filesystem errors. */
export async function acquireLock(dir, { now = Date.now, sys = realSys, waitMs = 0, pollMs = 250 } = {}) {
  const lock = join(dir, LOCK_NAME), nonce = rnd(), t0 = Date.now(), start = await sys.startOf(process.pid);
  const content = JSON.stringify({ v: 1, pid: process.pid, start: start && start !== "gone" ? start : null, boot: await sys.bootId(), ts: now(), nonce });
  HELD.add(nonce); let acquired = false;                  // BEFORE the file exists: a second acquire in this process must never see our fresh lock as a stranger's
  try {
    for (let conflicts = 0; conflicts <= 40;) {
      try { await createLinked(dir, lock, content); acquired = true; break; }
      catch (e) {
        if (e.code !== "EEXIST") throw e;
        const raw = await readRaw(lock); if (raw === null) { conflicts++; continue; }              // vanished meanwhile: try to create again
        if ((await judge(raw, now(), sys)).stale) { await takeOver(lock, now(), sys); conflicts++; continue; }
        if (Date.now() - t0 >= waitMs) return { locked: true };
        await new Promise((r) => setTimeout(r, pollMs));
      }
    }
    if (!acquired) return { locked: true };
    const held = async () => { const j = parse((await readRaw(lock).catch(() => null)) ?? ""); return Boolean(j && j.nonce === nonce && j.pid === process.pid); };
    const release = async () => { try { await removeIfOurs(lock, nonce); } finally { HELD.delete(nonce); } };
    return { handle: { nonce, held, release } };
  } finally { if (!acquired) HELD.delete(nonce); }
}

/** Run fn(handle) under the wrapper-wide lock. {value} | {locked:true} | {error, phase:"lock"} (the lock or its dir is unusable: fn did NOT run) | {error, phase:"run", cause} (fn threw). Never throws. */
export async function withWrapperLock(dataDir, fn, opts = {}) {
  let a;
  try { a = await acquireLock(await ensureWrapperDir(dataDir), opts); } catch (e) { return { error: String(e?.message ?? e), phase: "lock" }; }
  if (a.locked) return { locked: true };
  try { return { value: await fn(a.handle) }; } catch (e) { return { error: String(e?.message ?? e), phase: "run", cause: e }; } finally { await a.handle.release().catch(() => {}); }
}
