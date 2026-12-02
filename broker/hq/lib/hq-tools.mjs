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
import { existsSync, lstatSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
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
export const MAX_OUTPUT_BYTES = 120 * 1024 * 1024;            // total bytes a worker may hand back as files (second review, finding 4)
const REQUIRED = () => process.env.BROKER_HQ_PARSE_REQUIRED === '1';

export class ToolUnavailable extends Error {
  constructor(message) { super(message); this.code = 'PARSER_UNAVAILABLE'; }
}
export class ToolRefused extends Error {
  constructor(message) { super(message); this.code = 'TOOL_REFUSED'; }
}

const FILE = String.raw`\$DIR/[A-Za-z0-9][A-Za-z0-9._-]{0,63}`;
const FILE_RE = new RegExp(`^${FILE}$`);
// Second review, finding 5: a per-tool allowlist of EXACT argument shapes (no blacklist): nothing the broker does not build today can run.
const CONVERT_VALUES = Object.freeze({
  '-size': /^\d{1,5}x\d{1,5}$/, '-depth': /^8$/, '-alpha': /^(on|remove)$/, '-background': /^white$/, '-quality': /^\d{1,3}$/, '-sampling-factor': /^4:2:0$/,
  '-define': /^(png:exclude-chunks=[A-Za-z,]{1,80}|png:color-type=6)$/, '-interlace': /^none$/, '-format': /^[%\w\[\] \n\\]{1,40}$/,
});
const CONVERT_CODER = /^(png|jpeg|webp|gif|rgba|info):-$/;                 // stdin/stdout only: never a path after the coder
function convertArgsOk(args) {
  let i = 0;
  while (i < args.length) {
    const a = args[i];
    if (a === '-strip') { i += 1; continue; }
    if (Object.hasOwn(CONVERT_VALUES, a)) { if (i + 1 >= args.length || !CONVERT_VALUES[a].test(args[i + 1])) return false; i += 2; continue; }
    if (CONVERT_CODER.test(a)) { i += 1; continue; }
    return false;
  }
  return args.length > 0;
}
const eq = (a, b) => a.length === b.length && a.every((x, i) => (typeof b[i] === 'function' ? b[i](x) : x === b[i]));
const isFile = (x) => FILE_RE.test(x);
const SHAPES = Object.freeze({
  unzip: (a) => eq(a, ['-tqq', isFile]) || eq(a, ['-p', '-qq', isFile]),
  pdfinfo: (a) => eq(a, [isFile]) || eq(a, ['-js', isFile]),
  pdftocairo: (a) => eq(a, ['-pdf', isFile, isFile]),
  convert: convertArgsOk,
});

/** Validate a request the same way in the client, the local runner and the worker. Throws ToolRefused. */
export function validateRequest(req) {
  if (!req || typeof req !== 'object') throw new ToolRefused('bad request');
  if (!ALLOWED_TOOLS.includes(req.cmd)) throw new ToolRefused('tool not allowed');
  if (!Array.isArray(req.args) || req.args.length > 24 || req.args.some((a) => typeof a !== 'string' || a.length > 512 || a.includes('\0'))) throw new ToolRefused('bad arguments');
  if (!SHAPES[req.cmd](req.args)) throw new ToolRefused('argument shape not allowed');
  if (req.files !== undefined && (!Array.isArray(req.files) || req.files.length > 4)) throw new ToolRefused('bad files');
  const names = new Set();
  for (const f of req.files ?? []) { if (typeof f?.name !== 'string' || !NAME_RE.test(f.name) || names.has(f.name)) throw new ToolRefused('bad file name'); names.add(f.name); }
  if (req.outputs !== undefined && (!Array.isArray(req.outputs) || req.outputs.length > 2)) throw new ToolRefused('bad outputs');
  const outs = new Set();
  for (const o of req.outputs ?? []) { if (typeof o !== 'string' || !NAME_RE.test(o) || outs.has(o)) throw new ToolRefused('bad output name'); outs.add(o); }
  if (req.stdoutMode !== undefined && !['buffer', 'count'].includes(req.stdoutMode)) throw new ToolRefused('bad stdout mode');
  if (req.stdoutCap !== undefined && !(Number.isFinite(req.stdoutCap) && req.stdoutCap >= 0 && req.stdoutCap <= 160 * 1024 * 1024)) throw new ToolRefused('bad stdout cap');
  // every $DIR argument must name a file that was shipped or is an expected output
  for (const a of req.args) if (isFile(a) && !names.has(a.slice(5)) && !outs.has(a.slice(5))) throw new ToolRefused('argument names an unknown file');
  return req;
}

/** Read the requested output files from `dir`: regular files only (lstat: a symlink is never followed), capped in total. */
export function collectOutputs(dir, names) {
  const out = {}; let total = 0;
  for (const n of names ?? []) {
    let st; try { st = lstatSync(join(dir, n)); } catch { continue; }
    if (!st.isFile()) continue;                                  // a symlink / directory / device is "absent"
    total += st.size; if (total > MAX_OUTPUT_BYTES) throw new ToolRefused('outputs too large');
    out[n] = readFileSync(join(dir, n));
  }
  return out;
}

function envFor(cmd, dir) {
  // TMPDIR / MAGICK_TMPDIR point into the call's private directory, so pixel-cache and scratch files are removed with it (finding 8)
  return cmd === 'convert' ? { PATH: '/usr/bin:/bin', MAGICK_CONFIGURE_PATH: POLICY_DIR, MAGICK_THREAD_LIMIT: '2', HOME: '/nonexistent', TMPDIR: dir, MAGICK_TMPDIR: dir }
    : { ...BASE_ENV, TMPDIR: dir };
}

/** Execute one validated request inside `dir` (already holding the input files). Shared by the local runner and the worker. */
export function execInDir(req, dir) {
  validateRequest(req);
  const args = req.args.map((a) => a.replaceAll('$DIR', dir));
  const lim = LIMITS[req.cmd];
  if (!PRLIMIT && REQUIRED()) throw new ToolUnavailable('prlimit is missing: refusing to run a parser without resource ceilings');
  const [bin, binArgs] = PRLIMIT
    ? [PRLIMIT, [`--as=${lim.as}`, `--cpu=${lim.cpu}`, `--fsize=${lim.fsize}`, '--nofile=256', '--core=0', '--', req.cmd, ...args]]
    : [req.cmd, args];
  const timeout = Math.min(Math.max(Number(req.timeoutMs) || 20_000, 1000), 120_000);
  const env = envFor(req.cmd, dir);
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
    return { ...r, outputs: collectOutputs(dir, req.outputs) };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

let runner = { name: 'local', run: localRunTool, mode: 'local' };
export function setToolRunner(r) { runner = r; }
export function toolRunnerInfo() { return { name: runner.name, mode: runner.mode }; }
/** The single entry point used by hq-visual-gate.mjs and hq-attachments.mjs. */
export function runTool(req) {
  // finding 7: where the isolated parser is REQUIRED (the image sets BROKER_HQ_PARSE_REQUIRED=1) the in-process runner is never used
  if (runner.mode === 'local' && REQUIRED()) return Promise.reject(new ToolUnavailable('the isolated parser is required but not configured'));
  return runner.run(req);
}
