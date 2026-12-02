// BASHT HQ — the parse worker. Runs as its OWN unprivileged uid (`broker-parse`), holds NO secret (a minimal environment, no access to the
// broker's 0700 state directory or its /proc entry), and executes only the four allowlisted parser tools for the broker over a unix socket.
// A memory-corruption bug in a parser therefore yields an identity that cannot read the broker's keys or ledger (second review, finding 3).
//
//   node hq-parse-worker.mjs   env: HQ_PARSE_SOCKET=/run/hq-parse/parse.sock   [HQ_PARSE_CONCURRENCY=2]
import { createServer } from 'node:net';
import { chmodSync, existsSync, lstatSync, mkdtempSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createDecoder, encodeFrame, requestSizes } from './hq-parse-wire.mjs';
import { ToolRefused, collectOutputs, execInDir, validateRequest } from './hq-tools.mjs';

export function startWorker({ socketPath, concurrency = 2, mode = 0o660, maxConnections = 8, maxInflightBytes = 320 * 1024 * 1024, deadlineMs = 150_000, log = () => {} } = {}) {
  if (typeof socketPath !== 'string' || !socketPath.startsWith('/')) throw new Error('HQ_PARSE_SOCKET must be an absolute path');
  if (existsSync(socketPath)) { if (!lstatSync(socketPath).isSocket()) throw new Error('socket path exists and is not a socket'); unlinkSync(socketPath); }
  let active = 0; let conns = 0; let inflight = 0; const open = new Set();
  const server = createServer((sock) => {
    // second review (findings 2-3): bounded connections, an ABSOLUTE deadline per connection (not just idle), and the concurrency / byte budget is
    // decided from the HEADER, before any blob is buffered
    if (conns >= maxConnections) { sock.on('error', () => {}); return sock.end(encodeFrame({ ok: false, error: 'BUSY' }, [])); }
    conns++; open.add(sock);
    let reserved = 0; let slot = false;
    const dl = setTimeout(() => sock.destroy(), deadlineMs);
    sock.on('close', () => { clearTimeout(dl); open.delete(sock); conns--; inflight -= reserved; if (slot) active--; });
    sock.on('error', () => {});
    let handled = false;
    const dec = createDecoder(requestSizes, { onHeader: (h, sizes) => {
      const total = sizes.reduce((x, y) => x + y, 0);
      if (active >= concurrency || inflight + total > maxInflightBytes) throw Object.assign(new Error('busy'), { busy: true });
      active++; slot = true; reserved = total; inflight += total;
    } });
    sock.on('data', async (chunk) => {
      if (handled) return;
      let msg;
      try { msg = dec.push(chunk); } catch (e) { handled = true; return sock.end(encodeFrame({ ok: false, error: e?.busy ? 'BUSY' : 'BAD_FRAME' }, [])); }
      if (!msg) return;
      handled = true;
      let dir;
      try {
        const h = msg.header;
        const req = { cmd: h.cmd, args: h.args, timeoutMs: h.timeoutMs, stdoutMode: h.stdoutMode, stdoutCap: h.stdoutCap, outputs: h.outputs ?? [],
          files: (h.files ?? []).map((f, i) => ({ name: f.name, bytes: msg.blobs[1 + i] })), stdin: msg.blobs[0]?.length ? msg.blobs[0] : undefined };
        validateRequest(req);
        dir = mkdtempSync(join(tmpdir(), 'hq-parse-'));
        for (const f of req.files) writeFileSync(join(dir, f.name), f.bytes, { mode: 0o600, flag: 'wx' });
        const r = await execInDir(req, dir);
        const o = collectOutputs(dir, req.outputs);
        const outs = Object.entries(o).map(([name, bytes]) => ({ name, bytes }));
        sock.end(encodeFrame({ ok: true, code: r.code, over: !!r.over, bytes: r.bytes, stderr: r.stderr, stdoutSize: r.stdout.length, outputs: outs.map((x) => ({ name: x.name, size: x.bytes.length })) }, [r.stdout, ...outs.map((x) => x.bytes)]));
      } catch (e) {
        log(`request failed: ${e?.code ?? e?.message}`);
        sock.end(encodeFrame({ ok: false, error: e instanceof ToolRefused ? 'TOOL_REFUSED' : 'WORKER_ERROR' }, []));
      } finally { if (dir) rmSync(dir, { recursive: true, force: true }); }
    });
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(socketPath, () => { try { chmodSync(socketPath, mode); } catch { /* best effort */ } resolve({ server, close: () => new Promise((r) => { for (const c of open) c.destroy(); server.close(() => { try { unlinkSync(socketPath); } catch { /* gone */ } r(); }); }) }); });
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
}
