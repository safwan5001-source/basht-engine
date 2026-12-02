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
import { createConnection, createServer } from 'node:net';
import { symlinkSync, rmSync, utimesSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { decode, canonicalPng, canonicalJpeg, verifyCanonicalPng, verifyCanonicalJpeg, GateRefused, sniff } from '../lib/hq-visual-gate.mjs';
import { stageBytes, verifyCleanPdf } from '../lib/hq-attachments.mjs';
import { runTool, setToolRunner, localRunTool, ToolRefused, validateRequest, collectOutputs } from '../lib/hq-tools.mjs';
import { createWorkerRunner } from '../lib/hq-parse-client.mjs';
import { startWorker } from '../lib/hq-parse-worker.mjs';
import { createDecoder, encodeFrame, requestSizes, responseSizes } from '../lib/hq-parse-wire.mjs';
import { crc32 } from 'node:zlib';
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

// ---- findings of the independent review of the worker itself (3c52c1b) ------------------------------------------------------------
/** A fake worker that speaks the real wire protocol and answers with whatever `answer(header, blobs)` says: a COMPROMISED parser. */
async function fakeWorker(path, answer) {
  const srv = createServer((sock) => {
    const dec = createDecoder(requestSizes); sock.on('error', () => {});
    sock.on('data', (c) => { let m; try { m = dec.push(c); } catch { return sock.destroy(); } if (!m) return;
      const r = answer(m.header, m.blobs); sock.end(encodeFrame({ ok: true, code: 0, over: false, bytes: r.stdout?.length ?? 0, stderr: '', stdoutSize: (r.stdout ?? Buffer.alloc(0)).length,
        outputs: (r.outputs ?? []).map((o) => ({ name: o.name, size: o.bytes.length })) }, [r.stdout ?? Buffer.alloc(0), ...(r.outputs ?? []).map((o) => o.bytes)])); });
  });
  await new Promise((r) => srv.listen(path, r));
  return { close: () => new Promise((r) => srv.close(r)) };
}
const chunk = (type, body) => { const t = Buffer.from(type, 'latin1'); const len = Buffer.alloc(4); len.writeUInt32BE(body.length); const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(Buffer.concat([t, body]))); return Buffer.concat([len, t, body, crc]); };

test('finding 1: a COMPROMISED worker cannot make the broker seal forged output (PDF with an OpenAction script, PNG with extra chunks / trailing data / other pixels, JPEG with EXIF)', async () => {
  const evil = Buffer.from('%PDF-1.4\n1 0 obj\n<< /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n'.padEnd(80, ' '), 'latin1');
  const fw = await fakeWorker(join(dir, 'liar.sock'), (h) => (h.cmd === 'pdfinfo' ? { stdout: Buffer.from('Pages:          1\nEncrypted:      no\n') } : h.cmd === 'pdftocairo' ? { outputs: [{ name: 'out.pdf', bytes: evil }] } : { stdout: Buffer.alloc(0) }));
  try {
    useWorker(join(dir, 'liar.sock'));
    await assert.rejects(stageBytes({ buf: pdf, name: 'a.pdf', store, tmpDir: tmpd }), (e) => e.code === 'PDF_ACTIVE_CONTENT');
  } finally { await fw.close(); useLocal(); }
  assert.throws(() => verifyCleanPdf(evil), (e) => e.code === 'PDF_ACTIVE_CONTENT');
  // PNG: take the genuine canonical bytes and doctor them
  const d = await decode(png); const good = await canonicalPng(d.rgba, d.width, d.height);
  verifyCanonicalPng(good, d.rgba, d.width, d.height);                                              // the genuine one passes
  const iend = good.length - 12;
  const withText = Buffer.concat([good.subarray(0, iend), chunk('tEXt', Buffer.from('k\0<script>')), good.subarray(iend)]);
  assert.throws(() => verifyCanonicalPng(withText, d.rgba, d.width, d.height), /not allowed/);
  assert.throws(() => verifyCanonicalPng(Buffer.concat([good, Buffer.from('<html>')]), d.rgba, d.width, d.height), /data after IEND|truncated/);
  const other = Buffer.from(d.rgba); other[0] ^= 0xff;
  assert.throws(() => verifyCanonicalPng(good, other, d.width, d.height), /pixels differ/);
  assert.throws(() => verifyCanonicalPng(good, d.rgba, d.width + 1, d.height), /IHDR fields/);
  // JPEG
  const jpg = await canonicalJpeg(d.rgba, d.width, d.height); verifyCanonicalJpeg(jpg, d.width, d.height);
  const app1 = Buffer.concat([jpg.subarray(0, 2), Buffer.from([0xff, 0xe1, 0x00, 0x08, 0x45, 0x78, 0x69, 0x66, 0, 0]), jpg.subarray(2)]);
  assert.throws(() => verifyCanonicalJpeg(app1, d.width, d.height), /not allowed/);
  assert.throws(() => verifyCanonicalJpeg(Buffer.concat([jpg, Buffer.from('x')]), d.width, d.height), /EOI/);
});

test('finding 2: the frame decoder is linear time (100 MiB in 16 KiB chunks) and a reply larger than the request allows is refused at its header', () => {
  const total = 100 * 1024 * 1024; const head = Buffer.from(JSON.stringify({ ok: true, stdoutSize: total, outputs: [] }));
  const lenb = Buffer.alloc(4); lenb.writeUInt32BE(head.length);
  const dec = createDecoder(responseSizes); const t0 = Date.now(); let msg = null;
  const first = Buffer.concat([lenb, head]); msg = dec.push(first);
  const piece = Buffer.alloc(16 * 1024);
  for (let sent = 0; sent < total && !msg; sent += piece.length) msg = dec.push(piece);
  assert.ok(msg, 'frame completed'); assert.ok(Date.now() - t0 < 5000, `took ${Date.now() - t0} ms`);
  const small = createDecoder(responseSizes, { maxTotal: 1024 });
  assert.throws(() => small.push(Buffer.concat([lenb, head])), /bad blob sizes/);
});

test('finding 3: the worker decides BUSY from the header (before buffering blobs), caps connections and enforces an absolute deadline', async () => {
  const s3 = join(dir, 'caps.sock'); const w3 = await startWorker({ socketPath: s3, concurrency: 1, maxConnections: 2, deadlineMs: 400 });
  const hdr = (size) => encodeFrame({ cmd: 'unzip', args: ['-tqq', '$DIR/z.zip'], timeoutMs: 1000, stdinSize: 0, files: [{ name: 'z.zip', size }], outputs: [] }, []).subarray(0, undefined);
  const open = (bytes) => new Promise((resolve) => { const sck = createConnection(s3); const dec = createDecoder(responseSizes); let reply = null;
    sck.on('connect', () => sck.write(bytes)); sck.on('error', () => {}); sck.on('close', () => resolve({ reply, sck }));
    sck.on('data', (c) => { try { const m = dec.push(c); if (m) reply = m.header; } catch { /* ignore */ } }); });
  try {
    const slow = createConnection(s3); slow.on('error', () => {});                                    // holds the only slot: header only, blobs never come
    await new Promise((r) => slow.on('connect', r)); slow.write(hdr(5_000_000)); await new Promise((r) => setTimeout(r, 80));
    const t0 = Date.now(); const second = await open(hdr(10));
    assert.equal(second.reply?.error, 'BUSY'); assert.ok(Date.now() - t0 < 300, 'BUSY came from the header, not after a timeout');
    await new Promise((r) => setTimeout(r, 100));                                                    // let the server finish closing the rejected connection (it still counts until then)
    const third = createConnection(s3); third.on('error', () => {}); await new Promise((r) => third.on('connect', r)); await new Promise((r) => setTimeout(r, 60));
    const fourth = await open(Buffer.alloc(0)); assert.equal(fourth.reply?.error, 'BUSY');          // 3rd connection beyond maxConnections=2
    await new Promise((r) => setTimeout(r, 500));                                                    // absolute deadline destroys the slow-loris connection
    assert.ok(slow.destroyed, 'the slow connection was cut at the deadline'); third.destroy();
  } finally { await w3.close(); }
});

test('finding 4+5: outputs are a short unique list; symlinks are never read; only EXACT argument shapes run (the reviewer\'s bypasses are refused)', () => {
  const ok = (r) => validateRequest(r);
  ok({ cmd: 'unzip', args: ['-tqq', '$DIR/z.zip'], files: [{ name: 'z.zip', bytes: Buffer.from('x') }] });
  ok({ cmd: 'pdftocairo', args: ['-pdf', '$DIR/in.pdf', '$DIR/out.pdf'], files: [{ name: 'in.pdf', bytes: Buffer.from('x') }], outputs: ['out.pdf'] });
  ok({ cmd: 'convert', args: ['png:-', '-alpha', 'on', '-depth', '8', 'rgba:-'] });
  const f = [{ name: 'z.zip', bytes: Buffer.from('x') }];
  for (const r of [
    { cmd: 'unzip', args: ['-o', '-d/tmp/pwn-out', '$DIR/z.zip'], files: f }, { cmd: 'unzip', args: ['$DIR/z.zip'], files: f }, { cmd: 'unzip', args: ['-tqq', '$DIR/z.zip', 'extra'], files: f },
    { cmd: 'convert', args: ['-size', '4x4', 'rgba:-', 'PNG:/tmp/pwn.png'] }, { cmd: 'convert', args: ['@/etc/hostname', 'png:-'] }, { cmd: 'convert', args: ['text:/etc/passwd', 'png:-'] },
    { cmd: 'convert', args: ['png:-', '-write', 'x.png', 'png:-'] }, { cmd: 'pdfinfo', args: ['-upw', 'x', '$DIR/in.pdf'], files: [{ name: 'in.pdf', bytes: Buffer.from('x') }] },
    { cmd: 'pdfinfo', args: ['~/x'] }, { cmd: 'unzip', args: ['-tqq', '$DIR/z.zip'], files: f, outputs: 'z.zip' }, { cmd: 'unzip', args: ['-tqq', '$DIR/z.zip'], files: f, outputs: Array(200).fill('z.zip') },
    { cmd: 'unzip', args: ['-tqq', '$DIR/z.zip'], files: f, outputs: ['a', 'a'] }, { cmd: 'unzip', args: ['-tqq', '$DIR/other.zip'], files: f }]) assert.throws(() => validateRequest(r), ToolRefused, JSON.stringify(r).slice(0, 80));
  const d2 = mkdtempSync(join(tmpdir(), 'hq-sym-')); symlinkSync('/etc/hostname', join(d2, 'lnk')); writeFileSync(join(d2, 'real'), 'ok');
  assert.deepEqual(Object.keys(collectOutputs(d2, ['lnk', 'real'])), ['real']);                       // the symlink is "absent", never followed
  rmSync(d2, { recursive: true, force: true });
});

test('finding 6+7: the client ignores output names it did not ask for (even __proto__), and where the isolated parser is REQUIRED the in-process runner is never used', async () => {
  const fw = await fakeWorker(join(dir, 'proto.sock'), () => ({ outputs: [{ name: '__proto__', bytes: Buffer.from('x') }, { name: 'out.pdf', bytes: Buffer.from('y') }] }));
  try {
    useWorker(join(dir, 'proto.sock'));
    const r = await runTool({ cmd: 'pdftocairo', args: ['-pdf', '$DIR/in.pdf', '$DIR/out.pdf'], files: [{ name: 'in.pdf', bytes: Buffer.from('x') }], outputs: ['out.pdf'] });
    assert.deepEqual(Object.keys(r.outputs), ['out.pdf']); assert.equal(Object.getPrototypeOf(r.outputs), null);
  } finally { await fw.close(); useLocal(); }
  process.env.BROKER_HQ_PARSE_REQUIRED = '1';
  try {
    await assert.rejects(runTool({ cmd: 'unzip', args: ['-tqq', '$DIR/z.zip'], files: [{ name: 'z.zip', bytes: zip }] }), (e) => e.code === 'PARSER_UNAVAILABLE');
    await assert.rejects(decode(png), (e) => e.code === 'PARSER_UNAVAILABLE');
  } finally { delete process.env.BROKER_HQ_PARSE_REQUIRED; }
});
