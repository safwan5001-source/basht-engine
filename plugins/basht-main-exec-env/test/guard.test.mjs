// P3-S M2: the supervisor's workspace guard (main-exec-sandbox-normalize.mjs --guard): quarantine of symlinks that leave the workspace
// and sha256 detection of identity-file changes. Pure node: no root, no users.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  mkdtempSync, mkdirSync, writeFileSync, readFileSync, symlinkSync, readlinkSync, lstatSync, existsSync, readdirSync, chmodSync, statSync, rmSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const HELPER = fileURLToPath(new URL('../../../scripts/main-exec-sandbox-normalize.mjs', import.meta.url));

function lab() {
  const root = mkdtempSync(join(tmpdir(), 'sbxguard-'));
  chmodSync(root, 0o755);   // world-traversable: lets a test build a "world-accessible" outside target
  const ws = join(root, 'ws'), audit = join(root, 'audit'), secret = join(root, 'state');
  mkdirSync(join(ws, 'memory'), { recursive: true }); mkdirSync(join(ws, 'skills', 'basht-daftra'), { recursive: true });
  mkdirSync(secret, { mode: 0o700 }); mkdirSync(join(secret, 'dir'), { mode: 0o700 });
  writeFileSync(join(secret, 'openclaw.json'), '{"token":"CANARY-GW-ONLY"}', { mode: 0o600 });
  writeFileSync(join(secret, 'dir', 'note.md'), 'CANARY-DIR', { mode: 0o600 });
  return { root, ws, audit, secret, quarantine: join(audit, 'quarantine'), events: join(audit, 'events.jsonl') };
}
const guard = (L, env = {}) => {
  const r = spawnSync(process.execPath, [HELPER, L.ws, '--guard', L.audit], { env: { ...process.env, ...env }, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  return { out: JSON.parse(r.stdout), stderr: r.stderr };
};
const events = (L) => (existsSync(L.events) ? readFileSync(L.events, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l)) : []);
const done = (L) => rmSync(L.root, { recursive: true, force: true });

test('guard quarantines symlinks that leave the workspace (file, dir, bootstrap file, skill, dangling) and never touches the targets', () => {
  const L = lab();
  try {
    symlinkSync(join(L.secret, 'openclaw.json'), join(L.ws, 'memory', 'x.md'));
    symlinkSync(join(L.secret, 'dir'), join(L.ws, 'memory', 'ext'));
    symlinkSync(join(L.secret, 'openclaw.json'), join(L.ws, 'AGENTS.md'));
    symlinkSync(join(L.secret, 'openclaw.json'), join(L.ws, 'skills', 'basht-daftra', 'SKILL.md'));
    symlinkSync(join(L.secret, 'does-not-exist.md'), join(L.ws, 'memory', 'dangling.md'));
    symlinkSync(join(L.secret, 'dir'), join(L.ws, 'skills', 'dirskill'));
    writeFileSync(join(L.ws, 'memory', 'legit.md'), 'legit note');
    const { out } = guard(L);
    assert.equal(out.quarantined, 6);
    for (const p of ['memory/x.md', 'memory/ext', 'AGENTS.md', 'skills/basht-daftra/SKILL.md', 'memory/dangling.md', 'skills/dirskill']) {
      assert.throws(() => lstatSync(join(L.ws, p)), `${p} must be gone from the workspace`);
    }
    const q = readdirSync(L.quarantine);
    assert.equal(q.length, 6, 'moved, not deleted');
    for (const n of q) assert.ok(lstatSync(join(L.quarantine, n)).isSymbolicLink(), `${n} is still a symlink (renamed, never dereferenced)`);
    assert.equal(readFileSync(join(L.secret, 'openclaw.json'), 'utf8'), '{"token":"CANARY-GW-ONLY"}', 'target untouched');
    assert.equal(readFileSync(join(L.secret, 'dir', 'note.md'), 'utf8'), 'CANARY-DIR');
    assert.equal(readFileSync(join(L.ws, 'memory', 'legit.md'), 'utf8'), 'legit note');
    const ev = events(L).filter((e) => e.event === 'symlink-quarantined');
    assert.equal(ev.length, 6);
    assert.ok(ev.every((e) => e.target && e.path && e.quarantinedAs), 'each event records path, target, quarantine name');
    assert.equal(statSync(L.quarantine).mode & 0o777, 0o700);
    assert.equal(guard(L).out.quarantined, 0, 'idempotent');
  } finally { done(L); }
});

test('guard keeps symlinks that resolve inside the workspace and follows chains', () => {
  const L = lab();
  try {
    writeFileSync(join(L.ws, 'memory', 'a.md'), 'a');
    symlinkSync('a.md', join(L.ws, 'memory', 'rel.md'));
    symlinkSync(join(L.ws, 'memory', 'a.md'), join(L.ws, 'abs.md'));
    symlinkSync('../skills', join(L.ws, 'memory', 'skills-alias'));
    symlinkSync(join(L.ws, 'hop1'), join(L.ws, 'hop2'));            // hop2 -> hop1 -> outside: both leave the workspace
    symlinkSync(join(L.secret, 'openclaw.json'), join(L.ws, 'hop1'));
    symlinkSync('../../state/openclaw.json', join(L.ws, 'memory', 'dotdot.md'));   // relative escape (ws/memory/../../state)
    const { out } = guard(L);
    assert.ok(out.quarantined >= 2 && out.quarantined <= 3);   // hop2 goes in the same pass or, if hop1 went first, is left dangling (resolves nowhere)
    for (const p of ['memory/rel.md', 'abs.md', 'memory/skills-alias']) assert.ok(lstatSync(join(L.ws, p)).isSymbolicLink(), `${p} stays`);
    for (const p of ['hop1', 'memory/dotdot.md']) assert.throws(() => lstatSync(join(L.ws, p)), `${p} must be quarantined`);
    assert.ok(!existsSync(join(L.ws, 'hop2')), 'hop2 no longer reaches the secret');
    assert.equal(guard(L).out.quarantined, 0, 'a dangling link that points inside the workspace is left alone (it reaches nothing)');
  } finally { done(L); }
});

test('policy: private keeps a link to a world-accessible target (venv python), strict quarantines it', () => {
  for (const [policy, expectKept] of [['private', true], ['strict', false]]) {
    const L = lab();
    try {
      const pub = join(L.root, 'bin-python'); writeFileSync(pub, '#!/bin/sh\n', { mode: 0o755 }); chmodSync(pub, 0o755);
      symlinkSync(pub, join(L.ws, 'python'));
      symlinkSync(join(L.secret, 'openclaw.json'), join(L.ws, 'secret.md'));
      guard(L, { BASHT_SBX_SYMLINK_POLICY: policy });
      assert.equal(existsSync(join(L.ws, 'python')) || lstatSync(join(L.ws, 'python'), { throwIfNoEntry: false }) !== undefined, expectKept, `${policy}: world-accessible target`);
      assert.equal(lstatSync(join(L.ws, 'secret.md'), { throwIfNoEntry: false }), undefined, `${policy}: private target always quarantined`);
    } finally { done(L); }
  }
});

test('guard never follows a symlinked directory while walking', () => {
  const L = lab();
  try {
    symlinkSync(L.secret, join(L.ws, 'memory', 'ext'));               // would expose state/openclaw.json to the walk if followed
    writeFileSync(join(L.secret, 'planted.md'), 'x', { mode: 0o600 });
    guard(L);
    assert.ok(!existsSync(join(L.ws, 'memory', 'ext')));
    assert.equal(statSync(join(L.secret, 'planted.md')).mode & 0o777, 0o600, 'the walk did not chmod through the link');
    assert.equal(statSync(L.secret).mode & 0o777, 0o700);
  } finally { done(L); }
});

test('identity files: baseline, change, add, remove, symlink replacement are logged; nothing is blocked or reverted', () => {
  const L = lab();
  try {
    writeFileSync(join(L.ws, 'AGENTS.md'), 'v1'); writeFileSync(join(L.ws, 'SOUL.md'), 'soul');
    writeFileSync(join(L.ws, 'skills', 'basht-daftra', 'SKILL.md'), 'skill v1');
    const first = guard(L);
    assert.equal(first.out.identityEvents, 0);
    assert.deepEqual(events(L).map((e) => e.event), ['identity-baseline']);
    assert.equal(guard(L).out.identityEvents, 0, 'unchanged files log nothing');

    writeFileSync(join(L.ws, 'AGENTS.md'), 'v2 edited by the sandbox user');                // change
    writeFileSync(join(L.ws, 'IDENTITY.md'), 'new');                                       // add
    rmSync(join(L.ws, 'SOUL.md'));                                                         // remove
    writeFileSync(join(L.ws, 'skills', 'basht-daftra', 'SKILL.md'), 'skill v2 tampered');  // skill change
    mkdirSync(join(L.ws, 'skills', 'evil')); writeFileSync(join(L.ws, 'skills', 'evil', 'SKILL.md'), 'new skill');
    const second = guard(L);
    assert.equal(second.out.identityEvents, 5);
    const ev = Object.fromEntries(events(L).filter((e) => e.file).map((e) => [e.file, e]));
    assert.equal(ev['AGENTS.md'].event, 'identity-changed');
    assert.notEqual(ev['AGENTS.md'].old, ev['AGENTS.md'].new);
    assert.match(ev['AGENTS.md'].new, /^[0-9a-f]{64}$/);
    assert.equal(ev['IDENTITY.md'].event, 'identity-added');
    assert.equal(ev['SOUL.md'].event, 'identity-removed');
    assert.equal(ev['skills/basht-daftra/SKILL.md'].event, 'identity-changed');
    assert.equal(ev['skills/evil/SKILL.md'].event, 'identity-added');
    assert.equal(readFileSync(join(L.ws, 'AGENTS.md'), 'utf8'), 'v2 edited by the sandbox user', 'detection only: the edit stays');
    assert.equal(guard(L).out.identityEvents, 0, 'a change is reported once');
    assert.equal(statSync(join(L.audit, 'identity-sha256.json')).mode & 0o777, 0o600);

    writeFileSync(join(L.secret, 'USER.md'), 'outside', { mode: 0o600 });                  // a symlinked identity file is recorded, never read through
    symlinkSync(join(L.ws, 'memory', 'nope'), join(L.ws, 'USER.md'));                      // dangling but inside: kept by the scan, flagged by identity
    const third = guard(L);
    assert.equal(third.out.identityEvents, 1);
    assert.equal(events(L).at(-1).new, '<symlink>');
  } finally { done(L); }
});

test('guard mode needs absolute paths; legacy mode (no --guard) still prints only the count and creates no audit dir', () => {
  const L = lab();
  try {
    assert.notEqual(spawnSync(process.execPath, [HELPER, L.ws, '--guard', 'relative'], { encoding: 'utf8' }).status, 0);
    assert.notEqual(spawnSync(process.execPath, [HELPER, L.ws, '--guard'], { encoding: 'utf8' }).status, 0);
    symlinkSync(join(L.secret, 'openclaw.json'), join(L.ws, 'memory', 'x.md'));
    const r = spawnSync(process.execPath, [HELPER, L.ws], { encoding: 'utf8' });
    assert.match(r.stdout.trim(), /^\d+$/);
    assert.ok(lstatSync(join(L.ws, 'memory', 'x.md')).isSymbolicLink(), 'legacy mode does not quarantine');
    assert.ok(!existsSync(L.audit));
  } finally { done(L); }
});
