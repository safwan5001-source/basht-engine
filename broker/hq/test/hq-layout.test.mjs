// Layout guarantees for "main unchanged": the HQ extension never enters the Daftra skill bundle that skill-sync.sh copies into
// main's workspace, and the broker image (Dockerfile.broker) still finds it at /app/hq when BROKER_HQ_ENABLED=1.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync, mkdtempSync, mkdirSync, cpSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
const walk = (d) => readdirSync(d).flatMap((n) => { const p = join(d, n); return statSync(p).isDirectory() ? walk(p) : [p]; });

test('skill-sync source set (skills/basht-daftra, and every other synced skill) contains no hq-* file and no static HQ import', () => {
  const sync = readFileSync(join(repo, 'skill-sync.sh'), 'utf8');
  assert.match(sync, /case "\$NAME" in basht-daftra\|basht-accounting\|basht-transport-sales\)/, 'the synced skill set is what this test covers');
  for (const skill of ['basht-daftra', 'basht-accounting', 'basht-transport-sales']) {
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

test('loadHqModule: null without the flag; the repository layout resolves broker/hq/lib', async () => {
  const { loadHqModule } = await import('../../../skills/basht-daftra/scripts/daftra-broker-service.mjs');
  assert.equal(await loadHqModule({}), null);
  assert.equal(await loadHqModule({ BROKER_HQ_ENABLED: '0' }), null);
  assert.equal(typeof (await loadHqModule({ BROKER_HQ_ENABLED: '1' })).createHqRouter, 'function');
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

test('image layout (/app/scripts + /app/hq): the CLI entry loads the HQ extension only when BROKER_HQ_ENABLED=1', { timeout: 60_000 }, async () => {
  const root = mkdtempSync(join(tmpdir(), 'basht-broker-image-'));
  try {
    mkdirSync(join(root, 'app/scripts'), { recursive: true });
    for (const f of readdirSync(join(repo, 'skills/basht-daftra/scripts')).filter((n) => !/\.test(-helper)?\.mjs$/.test(n))) cpSync(join(repo, 'skills/basht-daftra/scripts', f), join(root, 'app/scripts', f));
    cpSync(join(repo, 'broker/hq/lib'), join(root, 'app/hq'), { recursive: true });
    const on = await runImage(root, { BROKER_HQ_ENABLED: '1' });
    assert.match(on, /HQ extension enabled/, on);
    assert.ok(!/HQ module is not installed/.test(on));
    const off = await runImage(root, {});
    assert.ok(!/HQ extension|HQ module/.test(off), off);
    rmSync(join(root, 'app/hq'), { recursive: true });
    const missing = await runImage(root, { BROKER_HQ_ENABLED: '1' });
    assert.match(missing, /HQ module is not installed: HQ is OFF/);
  } finally { rmSync(root, { recursive: true, force: true }); }
});
