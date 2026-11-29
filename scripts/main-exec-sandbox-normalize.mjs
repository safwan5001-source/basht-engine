#!/usr/bin/env node
// Run AS the Gateway user by `main-exec-sandbox.sh supervise` (never as root): makes the files and directories the Gateway wrote
// into main's shared workspace (dreaming: DREAMS.md, MEMORY.md promotions, memory/*.md; OpenClaw creates them 0600/0700, which
// also zeroes the ACL mask) readable and writable for the sandbox group, so main's sandboxed read/write/exec keeps working.
// Symlink- and race-safe (P2-R M1): the walk never resolves a workspace PATH twice. Each directory is opened once with
// O_NOFOLLOW|O_DIRECTORY and its children are listed and opened THROUGH that descriptor (/proc/self/fd/<fd>/<name>, O_NOFOLLOW),
// so swapping any directory on the walk for a symlink after it was opened cannot redirect the walk or a chmod elsewhere; a symlink
// in place of the final component is refused by O_NOFOLLOW. Modes change only through the descriptor, and only for regular files /
// directories owned by the caller. Depth is capped so a planted deep tree cannot stall the supervisor.
// usage: main-exec-sandbox-normalize.mjs <absolute workspace dir>
import { openSync, closeSync, fstatSync, fchmodSync, readdirSync, constants as C } from 'node:fs';
import { isAbsolute } from 'node:path';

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

function walkFd(dfd, depth) {
  if (depth > MAX_DEPTH) return;
  const base = `/proc/self/fd/${dfd}`;
  let ents; try { ents = readdirSync(base, { withFileTypes: true }); } catch { return; }
  for (const e of ents) {
    if (e.isSymbolicLink()) continue;
    const dir = e.isDirectory();
    if (!dir && !e.isFile()) continue;
    const fd = openNF(`${base}/${e.name}`, dir);
    if (fd < 0) continue;
    try { if (fixFd(fd, dir) && dir) walkFd(fd, depth + 1); } finally { closeSync(fd); }
  }
}

export function normalize(ws) {
  changed = 0;
  const fd = openNF(ws, true);
  if (fd < 0) return 0;
  try { if (fixFd(fd, true)) walkFd(fd, 0); } finally { closeSync(fd); }
  return changed;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const ws = process.argv[2];
  if (!ws || !isAbsolute(ws)) { console.error('usage: main-exec-sandbox-normalize.mjs <absolute workspace dir>'); process.exit(2); }
  console.log(normalize(ws));
}
