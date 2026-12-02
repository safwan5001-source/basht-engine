// Layout guarantees for "main unchanged": the HQ extension never enters the Daftra skill bundle that skill-sync.sh copies into
// main's workspace, and the broker image (Dockerfile.broker) still finds it at /app/hq when BROKER_HQ_ENABLED=1.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync, mkdtempSync, mkdirSync, cpSync, rmSync, symlinkSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
const walk = (d) => readdirSync(d).flatMap((n) => { const p = join(d, n); return statSync(p).isDirectory() ? walk(p) : [p]; });

test('skill-sync source set (skills/basht-daftra, and every other synced skill) contains no hq-* file and no static HQ import', () => {
  const sync = readFileSync(join(repo, 'skill-sync.sh'), 'utf8');
  assert.match(sync, /case "\$NAME" in basht-daftra\|basht-accounting\|basht-transport-sales\|basht-office-documents\)/, 'the synced skill set is what this test covers');
  for (const skill of ['basht-daftra', 'basht-accounting', 'basht-transport-sales', 'basht-office-documents']) {
    const files = walk(join(repo, 'skills', skill)).map((p) => p.slice(repo.length + 1));
    assert.deepEqual(files.filter((f) => /(^|\/)hq-[^/]*$/.test(f)), [], skill + ' must not carry HQ files');
    for (const f of files.filter((x) => x.endsWith('.mjs')))
      assert.ok(!/(?:from|import)\s*\(?\s*['"][^'"]*hq-[a-z-]+\.mjs['"]/.test(readFileSync(join(repo, f), 'utf8')), f + ' statically imports an HQ module');
  }
});

test('Dockerfile.broker ships the HQ lib (not its tests) at /app/hq; the OpenClaw image never copies broker/', () => {
  const b = readFileSync(join(repo, 'Dockerfile.broker'), 'utf8');
  assert.match(b, /^COPY broker\/hq\/lib \.\/hq$/m);
  assert.ok(!/^COPY broker\/hq(\/test)?\s/m.test(b.replace(/^COPY broker\/hq\/lib \.\/hq$/m, '')), 'only the lib is copied');
  assert.ok(readFileSync(join(repo, '.dockerignore'), 'utf8').split('\n').includes('broker/hq/test'));
  assert.ok(!/broker\//.test(readFileSync(join(repo, 'Dockerfile'), 'utf8')));
});

test('loadHqModule (R4 L4): null without the flag; ONLY the fixed in-image path /app/hq; never relative to the script, never a symlink', async () => {
  const { loadHqModule, HQ_MODULE_DIR } = await import('../../../skills/basht-daftra/scripts/daftra-broker-service.mjs');
  assert.equal(HQ_MODULE_DIR, '/app/hq');
  assert.equal(await loadHqModule({}), null);
  assert.equal(await loadHqModule({ BROKER_HQ_ENABLED: '0' }), null);
  if (!existsSync('/app/hq')) assert.equal(await loadHqModule({ BROKER_HQ_ENABLED: '1' }), null, 'no repo-relative fallback any more');
  assert.equal(typeof (await loadHqModule({ BROKER_HQ_ENABLED: '1' }, { dir: join(repo, 'broker/hq/lib') })).createHqRouter, 'function', 'explicit dir (tests only; no env override)');
  const tmp = mkdtempSync(join(tmpdir(), 'hq-l4-'));
  try {
    symlinkSync(join(repo, 'broker/hq/lib'), join(tmp, 'linked-dir'));
    assert.equal(await loadHqModule({ BROKER_HQ_ENABLED: '1' }, { dir: join(tmp, 'linked-dir') }), null, 'a symlinked directory is refused');
    mkdirSync(join(tmp, 'd'));
    symlinkSync(join(repo, 'broker/hq/lib/hq-broker-router.mjs'), join(tmp, 'd', 'hq-broker-router.mjs'));
    assert.equal(await loadHqModule({ BROKER_HQ_ENABLED: '1' }, { dir: join(tmp, 'd') }), null, 'a symlinked file is refused');
  } finally { rmSync(tmp, { recursive: true, force: true }); }
  const src = readFileSync(join(repo, 'skills/basht-daftra/scripts/daftra-broker-service.mjs'), 'utf8');
  assert.ok(!/broker\/hq\/lib/.test(src.replace(/\/\/.*$/gm, '')), 'no repo path in code');
  assert.ok(!/BROKER_HQ_MODULE|HQ_DIR\b.*process\.env/.test(src), 'no environment override of the module path');
});

function runImage(root, extraEnv) {
  const state = join(root, 'state'); mkdirSync(state, { mode: 0o700, recursive: true });
  const env = { PATH: process.env.PATH, PORT: '0', BROKER_PRIVATE_PORT: '0', BROKER_PUBLIC_HOST: '127.0.0.1', BROKER_PRIVATE_HOST: '127.0.0.1', BROKER_STATE_DIR: state, ...extraEnv };
  return new Promise((ok, fail) => {
    const child = spawn(process.execPath, [join(root, 'app/scripts/daftra-broker-service.mjs')], { env, cwd: root });
    let out = ''; const timer = setTimeout(() => { child.kill('SIGKILL'); fail(new Error('broker did not start: ' + out)); }, 20_000);
    const onData = (d) => { out += d; if (/"svc":"basht-broker","configured"/.test(out)) { clearTimeout(timer); child.kill('SIGTERM'); } };
    child.stdout.on('data', onData); child.stderr.on('data', onData);
    child.on('exit', () => { clearTimeout(timer); ok(out); });
  });
}

test('CLI entry: HQ stays OFF without the flag; with the flag it loads ONLY /app/hq — a copy next to the script (e.g. main\'s synced skill folder) is never loaded', { timeout: 60_000 }, async () => {
  const root = mkdtempSync(join(tmpdir(), 'basht-broker-image-'));
  try {
    mkdirSync(join(root, 'app/scripts'), { recursive: true });
    for (const f of readdirSync(join(repo, 'skills/basht-daftra/scripts')).filter((n) => !/\.test(-helper)?\.mjs$/.test(n))) cpSync(join(repo, 'skills/basht-daftra/scripts', f), join(root, 'app/scripts', f));
    cpSync(join(repo, 'broker/hq/lib'), join(root, 'app/hq'), { recursive: true });       // planted relative to the script, NOT /app/hq
    const off = await runImage(root, {});
    assert.ok(!/HQ extension|HQ module/.test(off), off);
    const on = await runImage(root, { BROKER_HQ_ENABLED: '1' });
    if (!existsSync('/app/hq')) {
      assert.match(on, /HQ module is not installed: HQ is OFF/, on);
      assert.ok(!/HQ extension enabled/.test(on), 'the relative copy was not loaded');
    }
  } finally { rmSync(root, { recursive: true, force: true }); }
});
