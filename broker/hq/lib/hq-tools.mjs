// BASHT HQ — the ONE place the broker runs a file-parsing tool (convert, pdfinfo, pdftocairo, unzip).
//
// Second independent review, finding 3: the parsers (libpng, libwebp, libjpeg, poppler, unzip ...) process hostile files. A memory-corruption bug
// in any of them must NOT hand the attacker the broker's identity (its uid can read /proc/<node>/environ with the Daftra key and the approval
// secret, and the 0700 state directory). So the broker never executes a parser itself in production: it asks a PARSE WORKER that runs as a
// different, secret-less uid over a unix socket (hq-parse-worker.mjs; started by broker-entrypoint.sh as `broker-parse`).
//
//   * runTool({ cmd, args, files, stdin, outputs, timeoutMs, stdoutMode, stdoutCap })  -> { code, stdout, stderr, bytes, over, outputs }
//       `args` may use the token $DIR, the private per-call directory; `files` are written there first, `outputs` are read back after.
//   * the local runner (same semantics, same allowlist, same environment) is used by tests and when no worker socket is configured;
//     setToolRunner() lets the router switch to the worker. Production requires the worker (HQ_PARSE_REQUIRED, default on when a socket path
//     is configured by the entrypoint): when it is unreachable the call FAILS CLOSED (ToolUnavailable), it never falls back to in-process.
import { execFile, spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const POLICY_DIR = join(dirname(fileURLToPath(import.meta.url)), 'magick-policy');
export const ALLOWED_TOOLS = Object.freeze(['convert', 'pdfinfo', 'pdftocairo', 'unzip']);
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const BASE_ENV = Object.freeze({ PATH: '/usr/bin:/bin:/usr/local/bin', HOME: '/nonexistent', LC_ALL: 'C' });
// per-child resource ceilings (finding 1: "no ulimit/prlimit anywhere"): address space, CPU seconds, largest file written
const LIMITS = Object.freeze({
  convert: { as: 3 * 1024 ** 3, cpu: 60, fsize: 256 * 1024 ** 2 },
  pdfinfo: { as: 2 * 1024 ** 3, cpu: 30, fsize: 16 * 1024 ** 2 },
  pdftocairo: { as: 2 * 1024 ** 3, cpu: 120, fsize: 256 * 1024 ** 2 },
  unzip: { as: 1 * 1024 ** 3, cpu: 60, fsize: 256 * 1024 ** 2 },
});
const PRLIMIT = existsSync('/usr/bin/prlimit') ? '/usr/bin/prlimit' : null;

export class ToolUnavailable extends Error {
  constructor(message) { super(message); this.code = 'PARSER_UNAVAILABLE'; }
}
export class ToolRefused extends Error {
  constructor(message) { super(message); this.code = 'TOOL_REFUSED'; }
}

/** Validate a request the same way in the client, the local runner and the worker. Throws ToolRefused. */
export function validateRequest(req) {
  if (!req || typeof req !== 'object') throw new ToolRefused('bad request');
  if (!ALLOWED_TOOLS.includes(req.cmd)) throw new ToolRefused('tool not allowed');
  if (!Array.isArray(req.args) || req.args.length > 24 || req.args.some((a) => typeof a !== 'string' || a.length > 512 || a.includes('\0'))) throw new ToolRefused('bad arguments');
  for (const a of req.args) {
    // a path may only be $DIR/<plain file name>; the only other absolute-looking values are option values without a slash
    if (a.includes('$DIR') && !/^\$DIR\/[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(a)) throw new ToolRefused('bad path argument');
    if (!a.includes('$DIR') && a.startsWith('/')) throw new ToolRefused('absolute path refused');
    if (a.includes('..')) throw new ToolRefused('path traversal refused');
  }
  for (const f of req.files ?? []) if (!NAME_RE.test(f.name)) throw new ToolRefused('bad file name');
  for (const o of req.outputs ?? []) if (!NAME_RE.test(o)) throw new ToolRefused('bad output name');
  return req;
}

function envFor(cmd) {
  return cmd === 'convert' ? { PATH: '/usr/bin:/bin', MAGICK_CONFIGURE_PATH: POLICY_DIR, MAGICK_THREAD_LIMIT: '2', HOME: '/nonexistent' } : { ...BASE_ENV };
}

/** Execute one validated request inside `dir` (already holding the input files). Shared by the local runner and the worker. */
export function execInDir(req, dir) {
  validateRequest(req);
  const args = req.args.map((a) => a.replaceAll('$DIR', dir));
  const lim = LIMITS[req.cmd];
  const [bin, binArgs] = PRLIMIT
    ? [PRLIMIT, [`--as=${lim.as}`, `--cpu=${lim.cpu}`, `--fsize=${lim.fsize}`, '--core=0', '--', req.cmd, ...args]]
    : [req.cmd, args];
  const timeout = Math.min(Math.max(Number(req.timeoutMs) || 20_000, 1000), 120_000);
  const env = envFor(req.cmd);
  return new Promise((resolve) => {
    if (req.stdoutMode === 'count') {
      const child = spawn(bin, binArgs, { env, cwd: dir, stdio: ['ignore', 'pipe', 'ignore'] });
      let bytes = 0; let over = false; let timedOut = false;
      const t = setTimeout(() => { timedOut = true; child.kill('SIGKILL'); }, timeout);
      child.stdout.on('data', (d) => { bytes += d.length; if (bytes > req.stdoutCap && !over) { over = true; child.kill('SIGKILL'); } });
      child.on('close', (code) => { clearTimeout(t); resolve({ code: timedOut ? -1 : code, bytes, over, stdout: Buffer.alloc(0), stderr: '' }); });
      child.on('error', () => { clearTimeout(t); resolve({ code: -1, bytes, over, stdout: Buffer.alloc(0), stderr: '' }); });
      return;
    }
    const cap = Math.min(Number(req.stdoutCap) || (1 << 20), 160 * 1024 * 1024);
    const child = execFile(bin, binArgs, { encoding: 'buffer', timeout, maxBuffer: cap, killSignal: 'SIGKILL', env, cwd: dir },
      (err, stdout, stderr) => resolve({ code: err ? (typeof err.code === 'number' ? err.code : -1) : 0, stdout: stdout ?? Buffer.alloc(0), stderr: String(stderr ?? '').slice(0, 2000), bytes: (stdout ?? []).length, over: false }));
    child.stdin.on('error', () => {});
    child.stdin.end(req.stdin ?? undefined);
  });
}

/** In-process runner: used by the tests and by development setups without a worker socket. */
export async function localRunTool(req) {
  validateRequest(req);
  const dir = mkdtempSync(join(tmpdir(), 'hq-tool-'));
  try {
    for (const f of req.files ?? []) writeFileSync(join(dir, f.name), f.bytes, { mode: 0o600, flag: 'wx' });
    const r = await execInDir(req, dir);
    const outputs = {};
    for (const o of req.outputs ?? []) {
      try { if (statSync(join(dir, o)).isFile()) outputs[o] = readFileSync(join(dir, o)); } catch { /* missing output = absent */ }
    }
    return { ...r, outputs };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

let runner = { name: 'local', run: localRunTool, mode: 'local' };
export function setToolRunner(r) { runner = r; }
export function toolRunnerInfo() { return { name: runner.name, mode: runner.mode }; }
/** The single entry point used by hq-visual-gate.mjs and hq-attachments.mjs. */
export function runTool(req) { return runner.run(req); }
