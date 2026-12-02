// Client side of the parse worker (see hq-tools.mjs). Fails CLOSED: an unreachable worker is a refusal, never an in-process fallback.
import { createConnection } from 'node:net';
import { createDecoder, encodeFrame, responseSizes } from './hq-parse-wire.mjs';
import { MAX_OUTPUT_BYTES, ToolRefused, ToolUnavailable, validateRequest } from './hq-tools.mjs';

export function createWorkerRunner({ socketPath, connectTimeoutMs = 3000, slackMs = 10_000 } = {}) {
  if (typeof socketPath !== 'string' || !socketPath.startsWith('/')) throw new Error('parse worker socket path must be absolute');
  async function run(req) {
    validateRequest(req);
    const files = (req.files ?? []).map((f) => ({ name: f.name, bytes: Buffer.isBuffer(f.bytes) ? f.bytes : Buffer.from(f.bytes) }));
    const stdin = req.stdin ? Buffer.from(req.stdin) : Buffer.alloc(0);
    const header = { cmd: req.cmd, args: req.args, timeoutMs: req.timeoutMs ?? 20_000, stdoutMode: req.stdoutMode ?? 'buffer', stdoutCap: req.stdoutCap ?? (1 << 20),
      stdinSize: stdin.length, files: files.map((f) => ({ name: f.name, size: f.bytes.length })), outputs: req.outputs ?? [] };
    const frame = encodeFrame(header, [stdin, ...files.map((f) => f.bytes)]);
    return new Promise((resolve, reject) => {
      const sock = createConnection(socketPath);
      // the reply may not be larger than this request allows (stdout cap + the declared output files): a compromised worker cannot stall the broker with 200 MiB
      const dec = createDecoder(responseSizes, { maxTotal: Math.min((req.stdoutMode === 'count' ? 0 : (req.stdoutCap ?? (1 << 20))) + (req.outputs ?? []).length * MAX_OUTPUT_BYTES, 200 * 1024 * 1024) });
      let settled = false;
      const done = (fn, v) => { if (settled) return; settled = true; clearTimeout(ct); clearTimeout(rt); sock.destroy(); fn(v); };
      const ct = setTimeout(() => done(reject, new ToolUnavailable('parse worker connect timeout')), connectTimeoutMs);
      const rt = setTimeout(() => done(reject, new ToolUnavailable('parse worker response timeout')), (req.timeoutMs ?? 20_000) + slackMs);
      sock.on('connect', () => { clearTimeout(ct); sock.write(frame); });
      sock.on('error', () => done(reject, new ToolUnavailable('parse worker unreachable')));
      sock.on('close', () => done(reject, new ToolUnavailable('parse worker closed the connection')));
      sock.on('data', (chunk) => {
        let msg;
        try { msg = dec.push(chunk); } catch { return done(reject, new ToolUnavailable('malformed parse worker reply')); }
        if (!msg) return;
        const h = msg.header;
        if (!h.ok) return done(reject, h.error === 'TOOL_REFUSED' ? new ToolRefused('the parse worker refused the request') : new ToolUnavailable(`parse worker error: ${String(h.error).slice(0, 60)}`));
        const outputs = Object.create(null); const wanted = new Set(req.outputs ?? []);
        (h.outputs ?? []).forEach((o, i) => { if (wanted.has(o.name)) outputs[o.name] = msg.blobs[1 + i]; });
        done(resolve, { code: h.code, over: !!h.over, bytes: h.bytes ?? 0, stderr: h.stderr ?? '', stdout: msg.blobs[0] ?? Buffer.alloc(0), outputs });
      });
    });
  }
  return { name: 'worker', mode: 'worker', socketPath, run };
}
