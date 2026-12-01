// BASHT HQ — the parse worker. Runs as its OWN unprivileged uid (`broker-parse`), holds NO secret (a minimal environment, no access to the
// broker's 0700 state directory or its /proc entry), and executes only the four allowlisted parser tools for the broker over a unix socket.
// A memory-corruption bug in a parser therefore yields an identity that cannot read the broker's keys or ledger (second review, finding 3).
//
//   node hq-parse-worker.mjs   env: HQ_PARSE_SOCKET=/run/hq-parse/parse.sock   [HQ_PARSE_CONCURRENCY=2]
import { createServer } from 'node:net';
import { chmodSync, existsSync, lstatSync, mkdtempSync, readFileSync, rmSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { tmpdir } from 'node:os';
import { createDecoder, encodeFrame, requestSizes } from './hq-parse-wire.mjs';
import { ToolRefused, execInDir, validateRequest } from './hq-tools.mjs';

export function startWorker({ socketPath, concurrency = 2, mode = 0o660, log = () => {} } = {}) {
  if (typeof socketPath !== 'string' || !socketPath.startsWith('/')) throw new Error('HQ_PARSE_SOCKET must be an absolute path');
  if (existsSync(socketPath)) { if (!lstatSync(socketPath).isSocket()) throw new Error('socket path exists and is not a socket'); unlinkSync(socketPath); }
  let active = 0;
  const server = createServer((sock) => {
    const dec = createDecoder(requestSizes);
    let handled = false;
    sock.setTimeout(150_000, () => sock.destroy());
    sock.on('error', () => {});
    sock.on('data', async (chunk) => {
      if (handled) return;
      let msg;
      try { msg = dec.push(chunk); } catch { handled = true; return sock.end(encodeFrame({ ok: false, error: 'BAD_FRAME' }, [])); }
      if (!msg) return;
      handled = true;
      if (active >= concurrency) return sock.end(encodeFrame({ ok: false, error: 'BUSY' }, []));
      active++;
      let dir;
      try {
        const h = msg.header;
        const req = { cmd: h.cmd, args: h.args, timeoutMs: h.timeoutMs, stdoutMode: h.stdoutMode, stdoutCap: h.stdoutCap, outputs: h.outputs ?? [],
          files: (h.files ?? []).map((f, i) => ({ name: f.name, bytes: msg.blobs[1 + i] })), stdin: msg.blobs[0]?.length ? msg.blobs[0] : undefined };
        validateRequest(req);
        dir = mkdtempSync(join(tmpdir(), 'hq-parse-'));
        for (const f of req.files) writeFileSync(join(dir, f.name), f.bytes, { mode: 0o600, flag: 'wx' });
        const r = await execInDir(req, dir);
        const outs = [];
        for (const o of req.outputs) { try { if (statSync(join(dir, o)).isFile()) outs.push({ name: o, bytes: readFileSync(join(dir, o)) }); } catch { /* absent */ } }
        sock.end(encodeFrame({ ok: true, code: r.code, over: !!r.over, bytes: r.bytes, stderr: r.stderr, stdoutSize: r.stdout.length, outputs: outs.map((o) => ({ name: o.name, size: o.bytes.length })) }, [r.stdout, ...outs.map((o) => o.bytes)]));
      } catch (e) {
        log(`request failed: ${e?.code ?? e?.message}`);
        sock.end(encodeFrame({ ok: false, error: e instanceof ToolRefused ? 'TOOL_REFUSED' : 'WORKER_ERROR' }, []));
      } finally { active--; if (dir) rmSync(dir, { recursive: true, force: true }); }
    });
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(socketPath, () => { try { chmodSync(socketPath, mode); } catch { /* best effort */ } resolve({ server, close: () => new Promise((r) => server.close(() => { try { unlinkSync(socketPath); } catch { /* gone */ } r(); })) }); });
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const socketPath = process.env.HQ_PARSE_SOCKET;
  if (!socketPath) { console.error('[hq-parse-worker] HQ_PARSE_SOCKET is required'); process.exit(2); }
  if (process.getuid?.() === 0) { console.error('[hq-parse-worker] refusing to run as root'); process.exit(2); }
  const w = await startWorker({ socketPath, concurrency: Number(process.env.HQ_PARSE_CONCURRENCY) || 2, log: (m) => console.error(`[hq-parse-worker] ${m}`) });
  console.error(`[hq-parse-worker] listening on ${socketPath} as uid ${process.getuid?.()}`);
  const stop = () => { w.close().then(() => process.exit(0)); };
  process.on('SIGTERM', stop); process.on('SIGINT', stop);
  void dirname;
}
