// The wrapper-wide config lock (src/wrapper-lock.js): atomic create, staleness (PID reuse, future ts, empty/partial, boot id), race-free takeover, private dir.
import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtemp, readFile, writeFile, mkdir, symlink, lstat, readdir, chmod } from "node:fs/promises";
import { spawn } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { acquireLock, ensureWrapperDir, judge, realSys, withWrapperLock, WRAPPER_DIR, LOCK_NAME } from "./wrapper-lock.js";

const tmp = () => mkdtemp(join(tmpdir(), "wl-"));
const lockPath = (d) => join(d, WRAPPER_DIR, LOCK_NAME);
const fakeSys = (o = {}) => ({ bootId: async () => "boot-1", startOf: async (pid) => (pid === 4242 ? "777" : "gone"), alive: () => false, ...o });
const lockText = (o) => JSON.stringify({ v: 1, pid: 4242, start: "777", boot: "boot-1", ts: Date.now(), nonce: "n", ...o });

test("acquire creates the lock WITH content, a second acquire in the same process is refused, release removes only our own lock", async () => {
  const d = await tmp(); const dir = await ensureWrapperDir(d);
  const a = await acquireLock(dir); assert.ok(a.handle); const j = JSON.parse(await readFile(lockPath(d), "utf8")); assert.equal(j.pid, process.pid); assert.equal(j.nonce, a.handle.nonce);
  assert.equal((await acquireLock(dir)).locked, true, "same pid + held nonce = live, never 'stale'");
  assert.equal(await a.handle.held(), true); await a.handle.release(); await assert.rejects(lstat(lockPath(d))); assert.equal(await a.handle.held(), false);
  const b = await acquireLock(dir); await writeFile(lockPath(d), lockText({ nonce: "someone-else", pid: process.pid + 0 })); await b.handle.release();   // not ours any more: left alone
  assert.match(await readFile(lockPath(d), "utf8"), /someone-else/);
  assert.deepEqual((await readdir(dir)).filter((f) => f !== LOCK_NAME), [], "no tmp or moved files left behind");
});

test("race: many concurrent acquires, exactly ONE holds the lock (also when the lock they all find is stale)", async () => {
  for (const preStale of [false, true]) {
    const d = await tmp(); const dir = await ensureWrapperDir(d); if (preStale) await writeFile(lockPath(d), lockText({ pid: 4242, start: "999" }));   // PID reused: stale
    const rs = await Promise.all(Array.from({ length: 12 }, () => acquireLock(dir, { sys: fakeSys() })));
    assert.equal(rs.filter((r) => r.handle).length, 1, `preStale=${preStale}`); assert.equal(rs.filter((r) => r.locked).length, 11);
    const winner = rs.find((r) => r.handle); assert.equal(await winner.handle.held(), true); await winner.handle.release();
  }
});

test("staleness: empty, partial, malformed, future ts, too old, other boot, holder gone, PID reused (other start time), same pid with a nonce this process does not hold", async () => {
  const sys = fakeSys(); const now = Date.now();
  const cases = {
    empty: "", partial: '{"v":1,"pid":42', array: "[]", noNonce: JSON.stringify({ pid: 4242, ts: now }), future: lockText({ ts: now + 3_600_000 }),
    boot: lockText({ boot: "boot-0" }), gone: lockText({ pid: 31337 }), reused: lockText({ start: "999" }), noStart: lockText({ start: null }), ours_leftover: lockText({ pid: process.pid, nonce: "from-a-previous-incarnation" }),
  };
  for (const [name, raw] of Object.entries(cases)) assert.equal((await judge(raw, now, sys)).stale, true, name);
  assert.equal((await judge(lockText({}), now, sys)).stale, false, "a fresh lock of a live holder with the same start time is live");
  assert.equal((await judge(lockText({ ts: now + 30_000 }), now, sys)).stale, false, "small clock skew is tolerated");
  assert.equal((await judge(lockText({ ts: now - 3 * 3_600_000 }), now, sys)).stale, false, "a holder whose identity is proven is NEVER stale by age: a slow run is not a dead one");
  const weak = fakeSys({ startOf: async () => null, alive: () => true });
  assert.equal((await judge(lockText({ ts: now - 3_600_000 }), now, weak)).stale, true, "no /proc: only here does age count"); assert.equal((await judge(lockText({ ts: now - 60_000 }), now, weak)).stale, false);
  assert.equal((await judge(lockText({ ts: now - 60_000 }), now, fakeSys({ startOf: async () => null, alive: () => false }))).stale, true, "no /proc and not alive");
});

test("real /proc: a lock naming our parent process with a WRONG start time is stale (PID reuse); with its real start time it is live", async (t) => {
  const start = await realSys.startOf(process.ppid); if (!start || start === "gone") return t.skip("no /proc");
  const boot = await realSys.bootId(); const base = { v: 1, pid: process.ppid, boot, ts: Date.now(), nonce: "n" };
  assert.equal((await judge(JSON.stringify({ ...base, start: "1" }), Date.now(), realSys)).stale, true);
  assert.equal((await judge(JSON.stringify({ ...base, start }), Date.now(), realSys)).stale, false);
  const d = await tmp(); const dir = await ensureWrapperDir(d); await writeFile(lockPath(d), JSON.stringify({ ...base, start: "1" }));
  assert.ok((await acquireLock(dir)).handle, "the PID-reuse lock is taken over at once, not honoured for 10 minutes");
});

test("a takeover that moved a LIVE lock (it changed between the judgement and the rename) puts it back", async () => {
  const d = await tmp(); const dir = await ensureWrapperDir(d); const live = lockText({ nonce: "live-holder" });
  await writeFile(lockPath(d), live); const sys = fakeSys();
  // judge says stale for the first read only (simulating the lock having been replaced afterwards)
  let calls = 0; const flaky = { ...sys, startOf: async (pid) => (++calls === 1 ? "gone" : pid === 4242 ? "777" : "gone") };
  const r = await acquireLock(dir, { sys: flaky }); assert.equal(r.locked, true);
  assert.equal(await readFile(lockPath(d), "utf8"), live, "the live lock is back, untouched");
});

test("a symlink planted at the lock path is garbage: it is replaced, never followed", async () => {
  const d = await tmp(); const dir = await ensureWrapperDir(d); const victim = join(d, "victim"); await writeFile(victim, "keep");
  await symlink(victim, lockPath(d)); const a = await acquireLock(dir); assert.ok(a.handle); assert.equal(await readFile(victim, "utf8"), "keep"); await a.handle.release();
});

test("the private dir: 0700, created once, a loose mode is tightened, a symlinked dir or data dir is refused, a file in its place is refused", async () => {
  const d = await tmp(); const dir = await ensureWrapperDir(d); assert.equal((await lstat(dir)).mode & 0o777, 0o700);
  await chmod(dir, 0o755); await ensureWrapperDir(d); assert.equal((await lstat(dir)).mode & 0o777, 0o700);
  const e = await tmp(); const outside = await tmp(); await symlink(outside, join(e, WRAPPER_DIR)); await assert.rejects(ensureWrapperDir(e), /symlink/);
  const f = await tmp(); const real = await tmp(); const link = join(f, "data"); await symlink(real, link); await assert.rejects(ensureWrapperDir(link), /symlink/);
  const g = await tmp(); await writeFile(join(g, WRAPPER_DIR), "x"); await assert.rejects(ensureWrapperDir(g), /not a directory/);
  await assert.rejects(ensureWrapperDir(join(g, "nope")), /does not exist/);
  assert.deepEqual(await readdir(outside), [], "nothing was created through the link");
});

test("withWrapperLock never throws: an unusable dir is {error}, contention is {locked}, an exception inside fn is {error} and the lock is released", async () => {
  const g = await tmp(); await writeFile(join(g, WRAPPER_DIR), "x"); assert.ok((await withWrapperLock(g, async () => 1)).error);
  assert.ok((await withWrapperLock(join(g, "nope"), async () => 1)).error);
  const d = await tmp(); let inner;
  const r = await withWrapperLock(d, async () => { inner = await withWrapperLock(d, async () => "never"); return "outer"; }); assert.equal(r.value, "outer"); assert.equal(inner.locked, true);
  const t = await withWrapperLock(d, async () => { throw new Error("boom"); }); assert.match(t.error, /boom/); assert.ok((await withWrapperLock(d, async () => 2)).value === 2, "released after the exception");
});

test("waitMs polls a live holder and gets the lock once it is released", async () => {
  const d = await tmp(); const dir = await ensureWrapperDir(d); const a = await acquireLock(dir);
  setTimeout(() => a.handle.release(), 150); const b = await acquireLock(dir, { waitMs: 3000, pollMs: 40 }); assert.ok(b.handle); await b.handle.release();
});

test("a long wait (more polls than the conflict budget) still gets the lock; and 40 rounds of 8 racing acquires in one process never produce two holders", async () => {
  const d = await tmp(); const dir = await ensureWrapperDir(d); const a = await acquireLock(dir);
  setTimeout(() => a.handle.release(), 400); const b = await acquireLock(dir, { waitMs: 5000, pollMs: 5 }); assert.ok(b.handle, "80 polls did not exhaust a counter meant for create conflicts"); await b.handle.release();
  for (let i = 0; i < 40; i++) {
    const rs = await Promise.all(Array.from({ length: 8 }, () => acquireLock(dir))); assert.equal(rs.filter((r) => r.handle).length, 1, `round ${i}`); await rs.find((r) => r.handle).handle.release();
  }
});

test("cross-process: a REAL child process holds the lock (with a timestamp hours old): this process is locked out, the child's death frees it at once (SIGKILL, no cleanup)", async (t) => {
  const start = await realSys.startOf(process.pid); if (!start || start === "gone") return t.skip("no /proc");
  const d = await tmp(); const script = join(d, "holder.mjs"); const lib = new URL("./wrapper-lock.js", import.meta.url).href;
  await writeFile(script, `import { acquireLock, ensureWrapperDir } from ${JSON.stringify(lib)};\nconst a = await acquireLock(await ensureWrapperDir(process.argv[2]), { now: () => Date.now() - 3 * 3600_000 });\nconsole.log(a.handle ? "held" : "locked");\nsetInterval(() => {}, 1000);\n`);
  const child = spawn(process.execPath, [script, d], { stdio: ["ignore", "pipe", "inherit"] });
  try {
    await new Promise((res, rej) => { child.stdout.once("data", (b) => (String(b).includes("held") ? res() : rej(new Error("child did not get the lock")))); child.once("error", rej); });
    const dir = join(d, WRAPPER_DIR); const a = await acquireLock(dir); assert.equal(a.locked, true, "a live holder in another process, even with an old timestamp");
    const exited = new Promise((r) => child.once("exit", r)); child.kill("SIGKILL"); await exited;
    const b = await acquireLock(dir); assert.ok(b.handle, "the dead holder's lock is taken over"); await b.handle.release();
  } finally { child.kill("SIGKILL"); }
});
