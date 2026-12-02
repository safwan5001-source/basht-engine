#!/usr/bin/env node
// Run AS the Gateway user by `main-exec-sandbox.sh supervise` (never as root): makes the files and directories the Gateway wrote
// into main's shared workspace (dreaming: DREAMS.md, MEMORY.md promotions, memory/*.md; OpenClaw creates them 0600/0700, which
// also zeroes the ACL mask) readable and writable for the sandbox group, so main's sandboxed read/write/exec keeps working.
// Symlink- and race-safe (P2-R M1): the walk never resolves a workspace PATH twice. Each directory is opened once with
// O_NOFOLLOW|O_DIRECTORY and its children are listed and opened THROUGH that descriptor (/proc/self/fd/<fd>/<name>, O_NOFOLLOW),
// so swapping any directory on the walk for a symlink after it was opened cannot redirect the walk or a chmod elsewhere; a symlink
// in place of the final component is refused by O_NOFOLLOW. Modes change only through the descriptor, and only for regular files /
// directories owned by the caller. Depth is capped so a planted deep tree cannot stall the supervisor.
//
// P3-S M2 (guard mode, `--guard <audit dir>`): the same fd walk also (a) moves any symlink planted in the workspace whose target
// resolves OUTSIDE the workspace into <audit dir>/quarantine (never deleted; rename, so nothing is read or followed) and (b) keeps a
// sha256 record of the identity files (AGENTS/SOUL/IDENTITY/USER/TOOLS/HEARTBEAT/BOOTSTRAP.md and skills/*/SKILL.md) and logs every
// change. (b) is DETECTION ONLY: main edits these files legitimately on owner request, so nothing is blocked or reverted.
// Why (a) although OpenClaw's own readers already refuse symlinks (lab evidence P3_S_M2_symlink_identity.md): defence in depth against
// a reader that follows one in a future version, and against Gateway-side WRITERS that open a planted link.
// Policy BASHT_SBX_SYMLINK_POLICY: `private` (default) quarantines an outside-pointing link unless its target is world-accessible
// (e.g. /usr/bin/python3 for a venv, which gives the sandbox user nothing it lacks); `strict` quarantines every outside link.
// usage: main-exec-sandbox-normalize.mjs <absolute workspace dir> [--guard <absolute audit dir>]
import {
  openSync, closeSync, fstatSync, fchmodSync, readdirSync, readlinkSync, realpathSync, renameSync, lstatSync, statSync,
  mkdirSync, appendFileSync, readFileSync, writeFileSync, chmodSync, constants as C,
} from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import { isAbsolute, join, resolve, dirname, sep } from 'node:path';

const uid = process.getuid();
const MAX_DEPTH = 64;
let changed = 0;

function openNF(path, dir) {
  try { return openSync(path, C.O_RDONLY | C.O_NOFOLLOW | C.O_NONBLOCK | (dir ? C.O_DIRECTORY : 0)); } catch { return -1; }
}

function fixFd(fd, dir) {   // returns the fstat of the descriptor (or null); chmods only what the caller owns
  try {
    const st = fstatSync(fd);
    if (dir ? !st.isDirectory() : !st.isFile()) return null;
    const want = dir ? 0o2070 : 0o0060;
    if (st.uid === uid && (st.mode & want) !== want) { fchmodSync(fd, (st.mode & 0o7777) | want); changed++; }
    return st;
  } catch { return null; }
}

let G = null;   // guard context (null = legacy normalize only)

function audit(ev) {
  const rec = { ts: new Date().toISOString(), ...ev };
  console.error(`guard: ${JSON.stringify(rec)}`);
  try { appendFileSync(join(G.audit, 'events.jsonl'), JSON.stringify(rec) + '\n', { mode: 0o600 }); } catch { /* the stderr line stays */ }
}

// P3-R M4: a failure that repeats every tick is logged once per path and error, then at most once an hour (state survives ticks).
function auditOnce(event, path, extra) {
  const f = join(G.audit, 'failures.json'); let seen = {};
  try { seen = JSON.parse(readFileSync(f, 'utf8')); } catch { /* first */ }
  const k = event + '|' + path.slice(0, 300) + '|' + (extra?.error ?? ''); const now = Date.now();
  if (seen[k] && now - seen[k] < 3_600_000) return;
  seen[k] = now; const keys = Object.keys(seen); if (keys.length > 1000) for (const x of keys.slice(0, keys.length - 1000)) delete seen[x];
  try { writeFileSync(f, JSON.stringify(seen), { mode: 0o600 }); } catch { /* best effort */ }
  audit({ event, path: path.slice(0, 300), ...extra });
}

// A path the sandbox user can read/traverse anyway ("other" bits only: stricter than the truth, never looser).
function worldAccessible(p) {
  let cur = p;
  for (;;) {   // nearest existing ancestor of a dangling target
    try { statSync(cur); break; } catch (e) { if (e.code !== 'ENOENT') return false; const up = dirname(cur); if (up === cur) return false; cur = up; }
  }
  let st; try { st = statSync(cur); } catch { return false; }
  if (!(st.mode & (st.isDirectory() ? 0o005 : 0o004))) return false;
  // P3-R M3: world-readable is not enough — a target the GATEWAY user (or anyone but root) can write would let the sandbox user use
  // the link as a write/read channel into gateway-controlled data. Keep only root-owned targets nobody else can write.
  if (st.uid !== 0 || (st.mode & 0o022)) return false;
  for (let d = dirname(cur); ; d = dirname(d)) {
    try { if (!(statSync(d).mode & 0o001)) return false; } catch { return false; }
    if (d === dirname(d)) break;
  }
  return true;
}

function classifyLink(linkPath, target) {   // -> {outside, resolved}
  let resolved;
  try { resolved = realpathSync(linkPath); }
  catch { resolved = resolve(dirname(linkPath), target); }   // dangling / loop / unreachable: judge the lexical target
  const inside = resolved === G.wsReal || resolved.startsWith(G.wsReal + sep);
  if (inside) return { outside: false, resolved };
  if (G.policy === 'strict') return { outside: true, resolved };
  return { outside: !worldAccessible(resolved), resolved };
}

function quarantineLink(base, name, rel) {
  if (G.quarantined >= G.maxQuarantine) { if (G.quarantined === G.maxQuarantine) { audit({ event: 'quarantine-cap', cap: G.maxQuarantine }); G.quarantined++; } return; }
  const src = `${base}/${name}`;
  let target; try { target = readlinkSync(src); } catch { return; }
  const logical = join(G.wsReal, ...rel, name);
  const { outside, resolved } = classifyLink(logical, target);
  if (!outside) return;
  let owner = null; try { owner = lstatSync(src).uid; } catch { /* gone */ }
  // P3-R M4: the quarantine name is bounded (a 240-character link name used to fail with ENAMETOOLONG every tick)
  const dest = join(G.quarantine, `${new Date().toISOString().replace(/[-:.]/g, '')}-${randomBytes(3).toString('hex')}-${name.replace(/[^\w.-]/g, '_').slice(0, 64)}`);
  try { renameSync(src, dest); } catch (e) { auditOnce('symlink-quarantine-failed', [...rel, name].join('/'), { target: String(target).slice(0, 200), error: e.code }); return; }
  G.quarantined++;
  let still = false; try { still = lstatSync(dest).isSymbolicLink(); } catch { /* gone */ }
  if (!still) {   // the name was swapped for something else between the check and the rename: put it back, untouched
    try { lstatSync(src); audit({ event: 'quarantine-race-kept', path: [...rel, name].join('/'), movedTo: dest }); }
    catch { try { renameSync(dest, src); audit({ event: 'quarantine-race-restored', path: [...rel, name].join('/') }); } catch { /* kept in quarantine */ } }
    return;
  }
  audit({ event: 'symlink-quarantined', path: [...rel, name].join('/'), target, resolved, ownerUid: owner, quarantinedAs: dest });
}

function walkFd(dfd, depth, rel) {
  if (depth > MAX_DEPTH) return;
  const base = `/proc/self/fd/${dfd}`;
  let ents; try { ents = readdirSync(base, { withFileTypes: true }); } catch { return; }
  for (const e of ents) {
    if (e.isSymbolicLink()) { if (G) quarantineLink(base, e.name, rel); continue; }
    const dir = e.isDirectory();
    if (!dir && !e.isFile()) continue;
    const fd = openNF(`${base}/${e.name}`, dir);
    if (fd < 0) continue;
    try { if (fixFd(fd, dir) && dir) walkFd(fd, depth + 1, [...rel, e.name]); } finally { closeSync(fd); }
  }
}

export function normalize(ws, guard = null) {
  changed = 0;
  G = null;
  if (guard) {
    const quarantine = join(guard.audit, 'quarantine');
    mkdirSync(quarantine, { recursive: true, mode: 0o700 });
    G = { audit: guard.audit, quarantine, policy: guard.policy === 'strict' ? 'strict' : 'private', wsReal: realpathSync(ws), quarantined: 0, maxQuarantine: guard.maxQuarantine ?? 500 };
  }
  const fd = openNF(ws, true);
  if (fd < 0) return 0;
  try { if (fixFd(fd, true)) walkFd(fd, 0, []); } finally { closeSync(fd); }
  return changed;
}

// ---- identity files: sha256 record + change log (detection only) ----
const IDENTITY = ['AGENTS.md', 'SOUL.md', 'IDENTITY.md', 'USER.md', 'TOOLS.md', 'HEARTBEAT.md', 'BOOTSTRAP.md'];
const MAX_HASH_BYTES = 4 * 1024 * 1024;

function hashAt(path) {   // O_NOFOLLOW; a symlink / non-regular file is recorded as such, never read through
  const fd = openNF(path, false);
  if (fd < 0) { try { return lstatSync(path).isSymbolicLink() ? { kind: 'symlink' } : { kind: 'unreadable' }; } catch { return null; } }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) return { kind: 'non-regular' };
    if (st.size > MAX_HASH_BYTES) return { kind: 'oversize', size: st.size, uid: st.uid };
    return { kind: 'file', sha256: createHash('sha256').update(readFileSync(fd)).digest('hex'), size: st.size, uid: st.uid };
  } catch { return { kind: 'unreadable' }; } finally { closeSync(fd); }
}

function collectIdentity(ws) {
  const out = {};
  const wfd = openNF(ws, true);
  if (wfd < 0) return out;
  try {
    const base = `/proc/self/fd/${wfd}`;
    for (const n of IDENTITY) { const h = hashAt(`${base}/${n}`); if (h) out[n] = h; }
    const sfd = openNF(`${base}/skills`, true);
    if (sfd >= 0) {
      try {
        let ents = []; try { ents = readdirSync(`/proc/self/fd/${sfd}`, { withFileTypes: true }); } catch { /* none */ }
        for (const e of ents.slice(0, 500)) {
          if (e.isSymbolicLink()) { out[`skills/${e.name}`] = { kind: 'symlink' }; continue; }
          if (!e.isDirectory()) continue;
          const dfd = openNF(`/proc/self/fd/${sfd}/${e.name}`, true);
          if (dfd < 0) continue;
          try { const h = hashAt(`/proc/self/fd/${dfd}/SKILL.md`); if (h) out[`skills/${e.name}/SKILL.md`] = h; } finally { closeSync(dfd); }
        }
      } finally { closeSync(sfd); }
    }
  } finally { closeSync(wfd); }
  return out;
}

const sig = (h) => (h ? (h.kind === 'file' ? h.sha256 : `<${h.kind}>`) : null);

export function identityCheck(ws, auditDir) {
  G = G ?? { audit: auditDir };
  const stateFile = join(auditDir, 'identity-sha256.json');
  let prev = null; try { prev = JSON.parse(readFileSync(stateFile, 'utf8')); } catch { /* first run */ }
  const cur = collectIdentity(ws);
  const events = [];
  if (!prev) {
    audit({ event: 'identity-baseline', files: Object.keys(cur).length });
  } else {
    for (const k of new Set([...Object.keys(prev.files), ...Object.keys(cur)])) {
      const a = sig(prev.files[k]), b = sig(cur[k]);
      if (a === b) continue;
      const event = a === null ? 'identity-added' : b === null ? 'identity-removed' : 'identity-changed';
      events.push(event);
      audit({ event, file: k, old: a, new: b, ownerUid: cur[k]?.uid ?? null, size: cur[k]?.size ?? null });
    }
  }
  try {
    const tmp = `${stateFile}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify({ updated: new Date().toISOString(), files: cur }, null, 1), { mode: 0o600 });
    renameSync(tmp, stateFile); chmodSync(stateFile, 0o600);
  } catch (e) { console.error(`guard: cannot record identity hashes: ${e.code ?? e}`); }
  return events;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const ws = process.argv[2];
  const gi = process.argv.indexOf('--guard');
  const auditDir = gi > 0 ? process.argv[gi + 1] : null;
  if (!ws || !isAbsolute(ws) || (gi > 0 && (!auditDir || !isAbsolute(auditDir)))) {
    console.error('usage: main-exec-sandbox-normalize.mjs <absolute workspace dir> [--guard <absolute audit dir>]'); process.exit(2);
  }
  if (!auditDir) console.log(normalize(ws));
  else {
    const n = normalize(ws, { audit: auditDir, policy: process.env.BASHT_SBX_SYMLINK_POLICY });
    const ev = identityCheck(ws, auditDir);
    console.log(JSON.stringify({ normalized: n, quarantined: G.quarantined, identityEvents: ev.length }));
  }
}
