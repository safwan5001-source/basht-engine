// Second independent review, finding 3: the file parsers run in a separate worker (own uid, no secrets) behind a unix socket.
// These tests run the real worker as a separate process (and, when this machine is root, as an unprivileged uid) and prove that:
//   * results through the worker equal the in-process results (images, PDF, ZIP);
//   * the worker refuses tools and paths outside its allowlist, and refuses to run as root;
//   * the broker side FAILS CLOSED when the worker is unreachable or busy (no in-process fallback);
//   * the worker process really is another uid that cannot read the broker's /proc entry or its private files.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { chmodSync, mkdtempSync, readFileSync, writeFileSync, mkdirSync, existsSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { createConnection } from 'node:net';
import { fileURLToPath } from 'node:url';
import { decode, GateRefused, sniff } from '../lib/hq-visual-gate.mjs';
import { stageBytes } from '../lib/hq-attachments.mjs';
import { runTool, setToolRunner, localRunTool, ToolRefused } from '../lib/hq-tools.mjs';
import { createWorkerRunner } from '../lib/hq-parse-client.mjs';
import { startWorker } from '../lib/hq-parse-worker.mjs';
import { createDecoder, encodeFrame, responseSizes } from '../lib/hq-parse-wire.mjs';
import { hqConfigFromEnv } from '../lib/hq-broker-router.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const WORKER = join(HERE, '..', 'lib', 'hq-parse-worker.mjs');
const dir = mkdtempSync(join(tmpdir(), 'hq-parse-'));
chmodSync(dir, 0o755);
const png = execFileSync('convert', ['-size', '64x32', 'xc:#0B1F3A', '-fill', 'white', '-draw', 'rectangle 4,4 20,20', 'png:-']);
const pdf = (() => {
  const objs = ['<< /Type /Catalog /Pages 2 0 R >>', '<< /Type /Pages /Kids [3 0 R] /Count 1 >>', '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] >>'];
  let out = '%PDF-1.4\n'; const offs = [];
  objs.forEach((o, i) => { offs.push(Buffer.byteLength(out)); out += `${i + 1} 0 obj\n${o}\nendobj\n`; });
  const x = Buffer.byteLength(out);
  out += `xref\n0 4\n0000000000 65535 f \n${offs.map((o) => String(o).padStart(10, '0') + ' 00000 n \n').join('')}trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n${x}\n%%EOF\n`;
  return Buffer.from(out, 'latin1');
})();
mkdirSync(join(dir, 'zsrc'));
writeFileSync(join(dir, 'zsrc', 'a.txt'), 'hello');
execFileSync('zip', ['-qj', join(dir, 'ok.zip'), join(dir, 'zsrc', 'a.txt')]);
const zip = readFileSync(join(dir, 'ok.zip'));

const sock = join(dir, 'parse.sock');
const w = await startWorker({ socketPath: sock, concurrency: 2 });
after(async () => { setToolRunner({ name: 'local', mode: 'local', run: localRunTool }); await w.close(); });
const useWorker = (p = sock) => setToolRunner(createWorkerRunner({ socketPath: p }));
const useLocal = () => setToolRunner({ name: 'local', mode: 'local', run: localRunTool });
const store = join(dir, 'sealed'); const tmpd = join(dir, 'stage-tmp');

test('through the worker: decode, PDF re-render and ZIP verification give the same results as in-process', async () => {
  useLocal();
  const local = await decode(png);
  const localPdf = await stageBytes({ buf: pdf, name: 'a.pdf', store, tmpDir: tmpd });
  const localZip = await stageBytes({ buf: zip, name: 'ok.zip', store, tmpDir: tmpd });
  useWorker();
  const viaWorker = await decode(png);
  assert.equal(viaWorker.width, local.width); assert.equal(viaWorker.height, local.height); assert.ok(viaWorker.rgba.equals(local.rgba));
  const wPdf = await stageBytes({ buf: pdf, name: 'a.pdf', store, tmpDir: tmpd });
  assert.equal(wPdf.pages, localPdf.pages); assert.equal(wPdf.rerendered, true);
  const wZip = await stageBytes({ buf: zip, name: 'ok.zip', store, tmpDir: tmpd });
  assert.equal(wZip.entries, localZip.entries); assert.equal(wZip.uncompressed, localZip.uncompressed);
  assert.equal(sniff(png), 'png');
});

test('hostile input is still refused through the worker (corrupt PNG, truncated ZIP, non-PDF)', async () => {
  useWorker();
  await assert.rejects(decode(Buffer.concat([png.subarray(0, 40), Buffer.alloc(50, 0xff)])), (e) => e instanceof GateRefused && e.code === 'DECODE_FAILED');
  await assert.rejects(stageBytes({ buf: zip.subarray(0, zip.length - 10), name: 'x.zip', store, tmpDir: tmpd }), (e) => /^ZIP_/.test(e.code));
  await assert.rejects(stageBytes({ buf: Buffer.from('%PDF-1.7\nnot a pdf\n%%EOF\n'), name: 'x.pdf', store, tmpDir: tmpd }), (e) => e.code === 'PDF_INVALID');
});

test('the worker refuses tools and paths outside its allowlist (validated on both sides)', async () => {
  const bad = [{ cmd: 'sh', args: ['-c', 'id'] }, { cmd: 'cat', args: ['/etc/passwd'] }, { cmd: 'unzip', args: ['/etc/passwd'] }, { cmd: 'unzip', args: ['$DIR/../etc/passwd'] },
    { cmd: 'unzip', args: ['$DIR/a b'] }, { cmd: 'convert', args: ['..'] }, { cmd: 'convert', args: [], files: [{ name: '../x', bytes: Buffer.from('x') }] }];
  for (const req of bad) {
    await assert.rejects(runTool.call(null, req).catch((e) => { throw e; }), ToolRefused, JSON.stringify(req));
    useWorker();
    await assert.rejects(runTool(req), ToolRefused);
    useLocal();
  }
  // a raw frame that bypasses the client's own validation is refused BY THE WORKER
  const reply = await new Promise((resolve, reject) => {
    const s = createConnection(sock); const dec = createDecoder(responseSizes);
    s.on('connect', () => s.write(encodeFrame({ cmd: 'sh', args: ['-c', 'id'], timeoutMs: 1000, stdinSize: 0, files: [], outputs: [] }, [Buffer.alloc(0)])));
    s.on('data', (c) => { const m = dec.push(c); if (m) { s.destroy(); resolve(m.header); } });
    s.on('error', reject);
  });
  assert.equal(reply.ok, false); assert.equal(reply.error, 'TOOL_REFUSED');
});

test('FAIL CLOSED: an unreachable or busy worker refuses the work; nothing falls back to an in-process parser', async () => {
  useWorker(join(dir, 'missing.sock'));
  await assert.rejects(decode(png), (e) => e instanceof GateRefused && e.code === 'PARSER_UNAVAILABLE');
  await assert.rejects(stageBytes({ buf: pdf, name: 'a.pdf', store, tmpDir: tmpd }), (e) => e.code === 'PARSER_UNAVAILABLE');
  const busySock = join(dir, 'busy.sock'); const busy = await startWorker({ socketPath: busySock, concurrency: 0 });
  try { useWorker(busySock); await assert.rejects(decode(png), (e) => e.code === 'PARSER_UNAVAILABLE'); } finally { await busy.close(); }
});

test('a worker started as a separate process runs as an unprivileged uid and cannot read the broker\'s process or private files (root machines)', async (t) => {
  if (process.getuid?.() !== 0 || !existsSync('/usr/bin/setpriv')) return t.skip('needs root and setpriv to switch uid');
  const secretDir = join(dir, 'broker-state'); mkdirSync(secretDir, { mode: 0o700 }); writeFileSync(join(secretDir, 'ledger.json'), '{"secret":1}', { mode: 0o600 });
  const sdir = join(dir, 'sock'); mkdirSync(sdir); chmodSync(sdir, 0o777);
  const s2 = join(sdir, 'proc.sock');
  // the worker is another (non-root, non-owner) uid; /run-like socket dir must be reachable by it
  const child = spawn('/usr/bin/setpriv', ['--reuid=65534', '--regid=65534', '--clear-groups', 'node', WORKER], { env: { PATH: process.env.PATH, HQ_PARSE_SOCKET: s2, HOME: '/nonexistent', TMPDIR: '/tmp' }, stdio: ['ignore', 'ignore', 'pipe'] });
  let err = ''; child.stderr.on('data', (d) => { err += d; });
  try {
    for (let i = 0; i < 50 && !existsSync(s2); i++) await new Promise((r) => setTimeout(r, 100));
    assert.ok(existsSync(s2), `worker did not start: ${err}`);
    const uid = Number(/^Uid:\s+(\d+)/m.exec(readFileSync(`/proc/${child.pid}/status`, 'utf8'))[1]);
    assert.equal(uid, 65534);
    // what a compromised parser could try as that uid: read this (broker-side) process' environment and the private state
    const probe = (cmd) => { try { execFileSync('/usr/bin/setpriv', ['--reuid=65534', '--regid=65534', '--clear-groups', 'sh', '-c', cmd], { stdio: 'pipe' }); return 'READ'; } catch { return 'DENIED'; } };
    assert.equal(probe(`cat /proc/${process.pid}/environ >/dev/null`), 'DENIED');
    assert.equal(probe(`cat ${secretDir}/ledger.json >/dev/null`), 'DENIED');
    // and it still does its job for the broker
    chmodSync(s2, 0o666);
    setToolRunner(createWorkerRunner({ socketPath: s2 }));
    const d = await decode(png); assert.equal(d.width, 64);
  } finally { child.kill('SIGKILL'); useLocal(); }
});

test('the worker refuses to run as root', () => {
  if (process.getuid?.() !== 0) return;
  let code = 0;
  try { execFileSync('node', [WORKER], { env: { PATH: process.env.PATH, HQ_PARSE_SOCKET: join(dir, 'root.sock') }, stdio: 'pipe' }); } catch (e) { code = e.status; }
  assert.equal(code, 2);
  assert.ok(!readdirSync(dir).includes('root.sock'));
});

test('configuration: with the isolated parser REQUIRED a missing socket is a readiness issue; a relative socket is refused; unset stays in-process (tests)', () => {
  const base = { BROKER_HQ_ENABLED: '1', BROKER_HQ_GATEWAYS: 'TD-A', BROKER_HQ_GATEWAY_SECRET_TD_A: 'x'.repeat(40) };
  assert.ok(hqConfigFromEnv({ ...base, BROKER_HQ_PARSE_REQUIRED: '1' }).issues.some((i) => /PARSE_SOCKET/.test(i)));
  assert.ok(hqConfigFromEnv({ ...base, BROKER_HQ_PARSE_SOCKET: 'relative.sock' }).issues.some((i) => /absolute/.test(i)));
  assert.ok(!hqConfigFromEnv({ ...base, BROKER_HQ_PARSE_REQUIRED: '1', BROKER_HQ_PARSE_SOCKET: '/run/hq-parse/parse.sock' }).issues.some((i) => /PARSE/.test(i)));
  assert.ok(!hqConfigFromEnv(base).issues.some((i) => /PARSE/.test(i)));
});
