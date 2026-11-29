#!/usr/bin/env node
// Run AS the Gateway user by `main-exec-sandbox.sh supervise` (never as root): makes the files and directories the Gateway wrote
// into main's shared workspace (dreaming: DREAMS.md, MEMORY.md promotions, memory/*.md; OpenClaw creates them 0600/0700, which
// also zeroes the ACL mask) readable and writable for the sandbox group, so main's sandboxed read/write/exec keeps working.
// Symlink-safe: every entry is opened with O_NOFOLLOW and changed through the descriptor only if it is a regular file / directory
// owned by the caller, so a path the sandbox user swaps for a symlink can never redirect a chmod elsewhere.
// usage: main-exec-sandbox-normalize.mjs <absolute workspace dir>
import { openSync, closeSync, fstatSync, fchmodSync, readdirSync, constants as C } from 'node:fs';
import { join, isAbsolute } from 'node:path';

const uid = process.getuid();
let changed = 0;

function fix(path, dir) {
  let fd;
  try { fd = openSync(path, C.O_RDONLY | C.O_NOFOLLOW | C.O_NONBLOCK | (dir ? C.O_DIRECTORY : 0)); } catch { return false; }
  try {
    const st = fstatSync(fd);
    if (st.uid !== uid || (dir ? !st.isDirectory() : !st.isFile())) return false;
    const want = dir ? 0o2070 : 0o0060;
    if ((st.mode & want) !== want) { fchmodSync(fd, (st.mode & 0o7777) | want); changed++; }
    return true;
  } catch { return false; } finally { closeSync(fd); }
}

function walk(dir) {
  let ents; try { ents = readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of ents) {
    const p = join(dir, e.name);
    if (e.isSymbolicLink()) continue;
    if (e.isDirectory()) { fix(p, true); walk(p); } else if (e.isFile()) fix(p, false);
  }
}

export function normalize(ws) { changed = 0; fix(ws, true); walk(ws); return changed; }

if (import.meta.url === `file://${process.argv[1]}`) {
  const ws = process.argv[2];
  if (!ws || !isAbsolute(ws)) { console.error('usage: main-exec-sandbox-normalize.mjs <absolute workspace dir>'); process.exit(2); }
  console.log(normalize(ws));
}
