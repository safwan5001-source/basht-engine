// B7 (lab L8): the sweeper of the engine's staged copies <workspace>/media/inbound/openclaw-staged-* (src/staged-sweeper.js).
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { STAGED_GITIGNORE, STAGED_MAX_AGE_MS, judgeStagedDir, stagedSweepModeFromEnv, startStagedSweeper, sweepStagedCopies } from "./staged-sweeper.js";

const DAY = 24 * 60 * 60_000;
const LATER = Date.now() + 8 * DAY; // ctime cannot be set back in a test: the pass runs "8 days later" instead
const uuid = () => crypto.randomUUID();
function ws() {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "staged-")));
  const w = path.join(root, "ws"), inbound = path.join(w, "media", "inbound");
  fs.mkdirSync(inbound, { recursive: true });
  return { root, w, inbound };
}
function staged(inbound, name = `openclaw-staged-${uuid()}`, { marker = STAGED_GITIGNORE, files = { "input-doc-1---x.txt": "data" } } = {}) {
  const d = path.join(inbound, name);
  fs.mkdirSync(d);
  if (marker !== null) fs.writeFileSync(path.join(d, ".gitignore"), marker);
  for (const [n, c] of Object.entries(files)) fs.writeFileSync(path.join(d, n), c);
  return d;
}

test("the engine marker is the 78-byte OpenClaw 2026.11.10 STAGED_INPUT_GITIGNORE", () => {
  assert.equal(Buffer.byteLength(STAGED_GITIGNORE), 78);
  assert.equal(crypto.createHash("sha256").update(STAGED_GITIGNORE).digest("hex"), "c2ae48852cf5745c7dcbcdfa46b0141497cb37fda5b011164f75dd3c08358e6f");
  assert.equal(STAGED_MAX_AGE_MS, 7 * DAY);
});

test("an old staged dir is removed; everything that fails a check is kept and counted; logs carry counts only", () => {
  const { root, w, inbound } = ws();
  const good = staged(inbound);
  const good64 = staged(inbound, `openclaw-staged-${"a".repeat(64)}`);
  const kept = {
    badName: staged(inbound, "openclaw-staged-NOT-A-UUID"),
    upper: staged(inbound, `openclaw-staged-${uuid().toUpperCase()}`),
    noMarker: staged(inbound, undefined, { marker: null }),
    wrongMarker: staged(inbound, undefined, { marker: "*\n" }),
    markerPlus: staged(inbound, undefined, { marker: `${STAGED_GITIGNORE} ` }),
    subdir: staged(inbound),
    symlinkInside: staged(inbound),
    hardlinkInside: staged(inbound),
  };
  fs.mkdirSync(path.join(kept.subdir, "nested"));
  const precious = path.join(w, "MEMORY.md"); fs.writeFileSync(precious, "memory");
  fs.symlinkSync(precious, path.join(kept.symlinkInside, "input-link"));
  fs.linkSync(precious, path.join(kept.hardlinkInside, "input-hard"));
  // a symlinked "staged dir" pointing at precious data outside
  fs.mkdirSync(path.join(root, "outside")); fs.writeFileSync(path.join(root, "outside", ".gitignore"), STAGED_GITIGNORE); fs.writeFileSync(path.join(root, "outside", "x"), "keep");
  const linkName = `openclaw-staged-${uuid()}`; fs.symlinkSync(path.join(root, "outside"), path.join(inbound, linkName));
  fs.writeFileSync(path.join(inbound, "doc-1---x.pdf"), "the engine's own inbound file");
  const lines = [];
  const r = sweepStagedCopies({ workspaceDir: w, now: LATER, log: (l) => lines.push(l) });
  assert.equal(r.removed, 2); assert.equal(r.eligible, 2); assert.equal(r.failed, 0);
  assert.ok(!fs.existsSync(good) && !fs.existsSync(good64));
  for (const [k, d] of Object.entries(kept)) assert.ok(fs.existsSync(d), k);
  assert.equal(fs.readFileSync(precious, "utf8"), "memory");
  assert.ok(fs.existsSync(path.join(root, "outside", "x")) && fs.lstatSync(path.join(inbound, linkName)).isSymbolicLink());
  assert.ok(fs.existsSync(path.join(inbound, "doc-1---x.pdf")), "never anything but openclaw-staged-* dirs");
  assert.deepEqual(r.skipped, { name: 2, no_marker: 1, marker_mismatch: 2, not_regular: 2, hard_link: 1, symlink: 1 });
  assert.equal(lines.length, 1);
  assert.match(lines[0], /^staged sweep \(on\): scanned=\d+ eligible=2 removed=2 failed=0 skipped=/);
  assert.ok(!lines[0].includes("openclaw-staged-") && !lines[0].includes(w), "no names or paths in the log");
});

test("young dirs and young files are kept; dry-run deletes nothing; the age floor is one day", () => {
  const { w, inbound } = ws();
  const d = staged(inbound);
  assert.equal(sweepStagedCopies({ workspaceDir: w }).removed, 0, "fresh (now): young");
  assert.deepEqual(judgeStagedDir(d, { now: Date.now() + 3 * DAY }), { ok: false, why: "young" });
  const dry = sweepStagedCopies({ workspaceDir: w, now: LATER, dryRun: true });
  assert.equal(dry.eligible, 1); assert.equal(dry.removed, 0); assert.ok(fs.existsSync(d));
  assert.equal(sweepStagedCopies({ workspaceDir: w, now: Date.now() + 2 * DAY, maxAgeMs: 1000 }).removed, 0, "maxAgeMs below a day falls back to 7 days");
  assert.equal(sweepStagedCopies({ workspaceDir: w, now: LATER }).removed, 1);
});

test("never outside <workspace>/media/inbound: symlinked media or inbound, relative or missing workspace = unavailable, nothing touched", () => {
  const { root, w, inbound } = ws();
  const other = path.join(root, "other", "inbound"); fs.mkdirSync(other, { recursive: true });
  const victim = staged(other);
  fs.rmSync(inbound, { recursive: true }); fs.symlinkSync(other, inbound);
  assert.equal(sweepStagedCopies({ workspaceDir: w, now: LATER }).unavailable, true);
  assert.ok(fs.existsSync(victim));
  fs.rmSync(path.join(w, "media"), { recursive: true }); fs.symlinkSync(path.join(root, "other"), path.join(w, "media"));
  assert.equal(sweepStagedCopies({ workspaceDir: w, now: LATER }).unavailable, true);
  assert.ok(fs.existsSync(victim));
  assert.equal(sweepStagedCopies({ workspaceDir: "relative/ws", now: LATER }).unavailable, true);
  assert.equal(sweepStagedCopies({ workspaceDir: path.join(root, "nope"), now: LATER }).unavailable, true);
});

test("the runner: off unless BASHT_STAGED_SWEEP is on/dry-run; first pass after the delay, then every interval; stop() ends it", () => {
  assert.equal(stagedSweepModeFromEnv({}), "off");
  assert.equal(stagedSweepModeFromEnv({ BASHT_STAGED_SWEEP: "on" }), "on");
  assert.equal(stagedSweepModeFromEnv({ BASHT_STAGED_SWEEP: "dry-run" }), "dry-run");
  assert.equal(stagedSweepModeFromEnv({ BASHT_STAGED_SWEEP: "yes" }), "off");
  const { w, inbound } = ws();
  const d = staged(inbound);
  const timers = [];
  const s = startStagedSweeper({ workspaceDir: w, firstDelayMs: 5, intervalMs: 7, now: () => LATER, setTimer: (fn, ms) => { timers.push({ fn, ms }); return { unref() {} }; }, clearTimer() {} });
  assert.deepEqual(timers.map((t) => t.ms), [5]);
  timers[0].fn();
  assert.ok(!fs.existsSync(d)); assert.deepEqual(timers.map((t) => t.ms), [5, 7]);
  s.stop(); timers[1].fn();
  assert.equal(timers.length, 2, "nothing scheduled after stop()");
});

test("review F9: the owner (uid) check — a staged dir owned by another user is kept", () => {
  const { w, inbound } = ws();
  const d = staged(inbound);
  const me = process.getuid?.() ?? 0;
  const r = sweepStagedCopies({ workspaceDir: w, now: LATER, uid: me + 1 });
  assert.equal(r.removed, 0); assert.deepEqual(r.skipped, { owner: 1 }); assert.ok(fs.existsSync(d));
  assert.equal(sweepStagedCopies({ workspaceDir: w, now: LATER, uid: me }).removed, 1);
});

test("review F9: the ctime check — a file whose mtime was set back but was changed recently (ctime) is young", () => {
  const { w, inbound } = ws();
  const d = staged(inbound);
  const old = new Date(Date.now() - 30 * DAY);
  for (const n of fs.readdirSync(d)) fs.utimesSync(path.join(d, n), old, old);
  fs.utimesSync(d, old, old);
  // now: 3 days later. mtimes say 33 days old; ctimes (set by utimes itself) say 3 days: kept
  const r = sweepStagedCopies({ workspaceDir: w, now: Date.now() + 3 * DAY });
  assert.equal(r.removed, 0); assert.deepEqual(r.skipped, { young: 1 }); assert.ok(fs.existsSync(d));
});

test("review F9: the re-check right before deleting — a dir swapped for a symlink after judging is not followed", () => {
  const { root, w, inbound } = ws();
  const d = staged(inbound);
  const victim = path.join(root, "victim"); fs.mkdirSync(victim);
  fs.writeFileSync(path.join(victim, ".gitignore"), "keep"); fs.writeFileSync(path.join(victim, "input-doc-1---x.txt"), "keep");
  const r = sweepStagedCopies({ workspaceDir: w, now: LATER, beforeDelete: (dir) => { fs.rmSync(dir, { recursive: true }); fs.symlinkSync(victim, dir); } });
  assert.equal(r.removed, 0); assert.deepEqual(r.skipped, { symlink: 1 });
  assert.deepEqual(fs.readdirSync(victim).sort(), [".gitignore", "input-doc-1---x.txt"], "the victim's files are untouched");
  assert.ok(fs.lstatSync(d).isSymbolicLink());
});

test("review F9: inbound realpath equality — a workspace path that climbs out of a symlink (`link/..`) is refused", () => {
  const { root } = ws();
  // lexically <root>/media/inbound is a real directory, but the workspace the path names is really <root>/elsewhere
  const inbound = path.join(root, "media", "inbound"); fs.mkdirSync(inbound, { recursive: true });
  const d = staged(inbound);
  fs.mkdirSync(path.join(root, "elsewhere", "deep"), { recursive: true });
  fs.symlinkSync(path.join(root, "elsewhere", "deep"), path.join(root, "link"));
  const r = sweepStagedCopies({ workspaceDir: `${root}/link/..`, now: LATER });
  assert.equal(r.unavailable, true); assert.ok(fs.existsSync(d));
  assert.equal(sweepStagedCopies({ workspaceDir: root, now: LATER }).removed, 1, "the real workspace path works");
});
