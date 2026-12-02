import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, chmodSync, statSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const HELPER = fileURLToPath(new URL('../../../scripts/main-exec-sandbox-normalize.mjs', import.meta.url));
const mode = (p) => statSync(p).mode & 0o7777;

test('normalize adds group rw to files and rwxs to dirs, never follows symlinks', () => {
  const root = mkdtempSync(join(tmpdir(), 'sbxnorm-'));
  try {
    const ws = join(root, 'ws'); mkdirSync(join(ws, 'memory'), { recursive: true }); chmodSync(ws, 0o700); chmodSync(join(ws, 'memory'), 0o700);
    writeFileSync(join(ws, 'DREAMS.md'), 'x', { mode: 0o600 }); writeFileSync(join(ws, 'memory', 'a.md'), 'x', { mode: 0o600 });
    const outside = join(root, 'outside.json'); writeFileSync(outside, 'secret', { mode: 0o600 });
    symlinkSync(outside, join(ws, 'memory', 'link.md'));
    const n = Number(execFileSync(process.execPath, [HELPER, ws]).toString().trim());
    assert.equal(n, 4);
    assert.equal(mode(join(ws, 'DREAMS.md')) & 0o060, 0o060);
    assert.equal(mode(join(ws, 'memory')) & 0o2070, 0o2070);
    assert.equal(mode(outside), 0o600, 'a symlink target is never changed');
    assert.equal(Number(execFileSync(process.execPath, [HELPER, ws]).toString().trim()), 0, 'idempotent');
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test('normalize refuses a relative path', () => {
  assert.throws(() => execFileSync(process.execPath, [HELPER, 'rel'], { stdio: 'pipe' }));
});
