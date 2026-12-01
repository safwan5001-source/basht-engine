// BASHT HQ — deterministic visual quality gate (Phase 4, track V1; DEC-40: the gate lives in the BROKER, under the broker's identity,
// never in the producing agent's process). It replaces the v0.4 engine's in-process `core.quality` + `Service.approve` and closes the
// review's issues 1, 2, 4 (with the control plane's approved asset registry, track V2), V-7 (sealed bytes) and V-8 (separate identity):
//
//   1  alpha:          pixels are compared as RGBA (8-bit), so a transparency-only change outside the mask is a change.
//   2  metadata-only:  approval needs a VISIBLE change inside the edit mask (>= minChangedPixels RGBA pixels); a file whose bytes
//                      differ but whose pixels do not is NO_VISIBLE_CHANGE.
//   4  real logo:      protected regions come from the APPROVED registry entry (control plane, owner-approved), never from the
//                      caller; a mask that overlaps a protected region is refused before any pixel is read.
//   V-7 TOCTOU:        both files are read ONCE into memory, hashed, and decoded from those bytes (stdin), and the approved bytes are
//                      written to a broker-owned sealed store (0444, name = sha256); delivery sends that copy only (hq-attachments.mjs).
//   V-12 decoding:     the format comes from magic bytes, decoding is pinned to that coder (png:- / jpeg:- / webp:-), ImageMagick runs
//                      under a restrictive policy (magick-policy/policy.xml: no SVG / MVG / URL / PS / PDF / delegates, resource caps)
//                      with a hard timeout, and pixel / byte caps are checked before decoding.
//
// The gate is deterministic and CANNOT judge semantics (brief compliance, Arabic text correctness, taste): that is miyar's independent
// review (track V4). Its verdict is a precondition for miyar's review and the owner's approval, never a substitute for them.
import { createHash } from 'node:crypto';
import { crc32, inflateSync } from 'node:zlib';
import { runTool, POLICY_DIR as TOOL_POLICY_DIR } from './hq-tools.mjs';
import { closeSync, constants, fstatSync, fsyncSync, mkdirSync, openSync, readFileSync, writeSync, lstatSync, renameSync, chmodSync, existsSync, readdirSync, rmSync } from 'node:fs';
import { join, resolve } from 'node:path';

export const GATE_VERSION = 'hq-visual-gate/1';
const POLICY_DIR = TOOL_POLICY_DIR;                       // the coder allowlist now lives with the tool runner (hq-tools.mjs)
const MAX_BYTES = 40 * 1024 * 1024;
const MAX_PIXELS = 25_000_000;
const TIMEOUT_MS = 20_000;
const CODERS = { png: 'png', jpeg: 'jpeg', webp: 'webp', gif: 'gif' };
const LOSSLESS = new Set(['png', 'webp-lossless']);

export class GateRefused extends Error {
  constructor(code, message, detail = {}) { super(message); this.code = code; this.detail = detail; }
}

export const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

/** Format from magic bytes only (never from the file name). */
export function sniff(buf) {
  if (buf.length >= 8 && buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'png';
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'jpeg';
  if (buf.length >= 12 && buf.toString('latin1', 0, 4) === 'RIFF' && buf.toString('latin1', 8, 12) === 'WEBP') return 'webp';
  if (buf.length >= 6 && /^GIF8[79]a$/.test(buf.toString('latin1', 0, 6))) return 'gif';
  return null;
}

async function magick(args, input, { maxBuffer = 4 * MAX_PIXELS + 1024 } = {}) {
  // second review (finding 3): ImageMagick runs in the parse worker (its own uid, no secrets) when one is configured; see hq-tools.mjs
  let r;
  try { r = await runTool({ cmd: 'convert', args, stdin: input, stdoutMode: 'buffer', stdoutCap: maxBuffer, timeoutMs: TIMEOUT_MS }); }
  catch (e) {
    if (e?.code === 'PARSER_UNAVAILABLE') throw new GateRefused('PARSER_UNAVAILABLE', 'the isolated parser is not available; nothing was processed', { tool: 'convert' });
    throw new GateRefused('DECODE_FAILED', 'the image could not be decoded safely', { tool: 'convert' });
  }
  if (r.code !== 0) throw new GateRefused('DECODE_FAILED', 'the image could not be decoded safely', { tool: 'convert' });
  return r.stdout;
}

/** Decode `buf` (pinned coder) to { format, width, height, frames, lossless, rgba }. Refuses anything outside the caps. */
export async function decode(buf, label = 'image') {
  if (!Buffer.isBuffer(buf) || buf.length === 0) throw new GateRefused('EMPTY', `${label} is empty`);
  if (buf.length > MAX_BYTES) throw new GateRefused('TOO_LARGE', `${label} exceeds ${MAX_BYTES} bytes`);
  const format = sniff(buf);
  if (!format) throw new GateRefused('UNSUPPORTED_FORMAT', `${label} is not PNG / JPEG / WebP / GIF (by content)`);
  const coder = CODERS[format] + ':-';
  const info = (await magick([coder, '-format', '%w %h %n %[channels] %Q\n', 'info:-'], buf, { maxBuffer: 1 << 16 })).toString('utf8').trim().split('\n');
  const [w, h, n] = info[0].split(' ').map(Number);
  if (!(w > 0 && h > 0) || !Number.isInteger(w) || !Number.isInteger(h)) throw new GateRefused('DECODE_FAILED', `${label}: no dimensions`);
  if (n !== 1 || info.length !== 1) throw new GateRefused('MULTI_FRAME', `${label} has ${info.length} frames (animations are not gated here)`);
  if (w * h > MAX_PIXELS) throw new GateRefused('TOO_MANY_PIXELS', `${label} has ${w * h} pixels (cap ${MAX_PIXELS})`);
  // WebP: lossless only when the FIRST chunk after the RIFF header is VP8L (not a substring anywhere: review L)
  const lossless = format === 'png' || (format === 'webp' && buf.toString('latin1', 12, 16) === 'VP8L');
  const rgba = await magick([coder, '-alpha', 'on', '-depth', '8', 'rgba:-'], buf);
  if (rgba.length !== w * h * 4) throw new GateRefused('DECODE_FAILED', `${label}: truncated pixel data`);
  return { format: lossless && format === 'webp' ? 'webp-lossless' : format, width: w, height: h, lossless, rgba };
}

/**
 * Review H1: the bytes that leave the broker are a CANONICAL re-encode of exactly the RGBA pixels that were checked — a single-frame
 * PNG with no ancillary chunks (no APNG frames, gAMA / iCCP / cICP colour changes, EXIF orientation, text / GPS metadata, or data after
 * IEND). Never the producer's original bytes. Verified by decoding the result again and comparing pixels.
 */
export async function canonicalPng(rgba, width, height) {
  const out = await magick(['-size', `${width}x${height}`, '-depth', '8', 'rgba:-', '-strip', '-define', 'png:exclude-chunks=date,time,bKGD,gAMA,cHRM,iCCP,sRGB,tEXt,zTXt,iTXt,eXIf',
    '-define', 'png:color-type=6', '-interlace', 'none', 'png:-'], rgba);
  // Second review, finding 1: the parse worker is not trusted for the VERDICT either. The broker itself parses the PNG it is about to seal
  // (chunk allowlist, CRCs, no trailing data), inflates its pixels with zlib and compares them with the RGBA that was checked.
  verifyCanonicalPng(out, rgba, width, height);
  const back = await decode(out, 'canonical');
  if (!back.rgba.equals(rgba) || back.width !== width || back.height !== height) throw new GateRefused('CANONICAL_MISMATCH', 'canonical re-encode does not reproduce the checked pixels');
  return out;
}

const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
/** Pure-JS verification of a canonical RGBA PNG (8-bit, non-interlaced, only IHDR / IDAT / IEND): it decodes to exactly `rgba`. Throws GateRefused. */
export function verifyCanonicalPng(png, rgba, width, height) {
  const bad = (why) => new GateRefused('CANONICAL_MISMATCH', `canonical PNG failed the broker's own check: ${why}`);
  if (!Buffer.isBuffer(png) || png.length < 8 + 25 + 12 || !png.subarray(0, 8).equals(PNG_SIG)) throw bad('signature');
  let o = 8; const idat = []; let seenIhdr = false; let seenIend = false;
  while (o < png.length) {
    if (seenIend) throw bad('data after IEND');
    if (o + 12 > png.length) throw bad('truncated chunk');
    const len = png.readUInt32BE(o); const type = png.toString('latin1', o + 4, o + 8);
    if (len > png.length - o - 12) throw bad('chunk length');
    const body = png.subarray(o + 8, o + 8 + len);
    if (crc32(png.subarray(o + 4, o + 8 + len)) !== png.readUInt32BE(o + 8 + len)) throw bad('crc');
    if (!seenIhdr) {
      if (type !== 'IHDR' || len !== 13) throw bad('IHDR first');
      if (body.readUInt32BE(0) !== width || body.readUInt32BE(4) !== height || body[8] !== 8 || body[9] !== 6 || body[10] !== 0 || body[11] !== 0 || body[12] !== 0) throw bad('IHDR fields');
      seenIhdr = true;
    } else if (type === 'IDAT') idat.push(body);
    else if (type === 'IEND') { if (len !== 0) throw bad('IEND length'); seenIend = true; }
    else throw bad(`chunk ${type} is not allowed`);
    o += 12 + len;
  }
  if (!seenIend || !idat.length) throw bad('missing IDAT / IEND');
  const stride = width * 4; const expect = (stride + 1) * height;
  let raw; try { raw = inflateSync(Buffer.concat(idat), { maxOutputLength: expect + 1 }); } catch { throw bad('IDAT does not inflate within its size'); }
  if (raw.length !== expect) throw bad('IDAT size');
  const px = Buffer.alloc(stride * height);
  for (let y = 0; y < height; y++) {
    const ft = raw[y * (stride + 1)]; const src = y * (stride + 1) + 1; const dst = y * stride; const prev = dst - stride;
    for (let x = 0; x < stride; x++) {
      const a = x >= 4 ? px[dst + x - 4] : 0; const b = y > 0 ? px[prev + x] : 0; const c = x >= 4 && y > 0 ? px[prev + x - 4] : 0; const v = raw[src + x];
      let r;
      switch (ft) {
        case 0: r = v; break; case 1: r = v + a; break; case 2: r = v + b; break; case 3: r = v + ((a + b) >> 1); break;
        case 4: { const p = a + b - c; const pa = Math.abs(p - a); const pb = Math.abs(p - b); const pc = Math.abs(p - c); r = v + (pa <= pb && pa <= pc ? a : pb <= pc ? b : c); break; }
        default: throw bad('filter type');
      }
      px[dst + x] = r & 0xff;
    }
  }
  if (!px.equals(rgba)) throw bad('pixels differ from the checked image');
}

/** Same for a lossy delivery: a baseline JPEG re-encoded from the checked pixels, without metadata or orientation tags. */
export async function canonicalJpeg(rgba, width, height, quality = 92) {
  const out = await magick(['-size', `${width}x${height}`, '-depth', '8', 'rgba:-', '-background', 'white', '-alpha', 'remove', '-strip',
    '-quality', String(quality), '-sampling-factor', '4:2:0', 'jpeg:-'], rgba);
  verifyCanonicalJpeg(out, width, height);
  return out;
}

/** Pure-JS structure check of a delivered JPEG: SOI, only JFIF APP0 / DQT / DHT / SOF0 / SOS before the scan, EOI as the very last bytes; no APP1+ / COM. */
export function verifyCanonicalJpeg(jpg, width, height) {
  const bad = (why) => new GateRefused('CANONICAL_MISMATCH', `canonical JPEG failed the broker's own check: ${why}`);
  if (!Buffer.isBuffer(jpg) || jpg.length < 4 || jpg[0] !== 0xff || jpg[1] !== 0xd8) throw bad('no SOI');
  if (jpg[jpg.length - 2] !== 0xff || jpg[jpg.length - 1] !== 0xd9) throw bad('no EOI at the end');
  let o = 2; let sof = false;
  while (o + 4 <= jpg.length) {
    if (jpg[o] !== 0xff) throw bad('marker expected');
    const m = jpg[o + 1]; const len = jpg.readUInt16BE(o + 2);
    if (len < 2 || o + 2 + len > jpg.length) throw bad('segment length');
    if (m === 0xc0) { if (len < 8 || jpg.readUInt16BE(o + 5) !== height || jpg.readUInt16BE(o + 7) !== width) throw bad('dimensions'); sof = true; }
    else if (m === 0xda) return void (sof || (() => { throw bad('scan before frame header'); })());
    else if (!(m === 0xe0 || m === 0xdb || m === 0xc4)) throw bad(`marker 0x${m.toString(16)} is not allowed`);
    o += 2 + len;
  }
  throw bad('no scan');
}

/** Fractional rect {x,y,w,h} (0..1) -> integer pixel box [x0,y0,x1,y1) (rounded outward, clamped). */
export function toBox(r, width, height) {
  const ok = (v) => typeof v === 'number' && Number.isFinite(v);
  if (!r || !ok(r.x) || !ok(r.y) || !ok(r.w) || !ok(r.h) || r.x < 0 || r.y < 0 || r.w <= 0 || r.h <= 0 || r.x + r.w > 1.0001 || r.y + r.h > 1.0001) {
    throw new GateRefused('BAD_REGION', 'regions are fractions {x, y, w, h} inside the image');
  }
  return [Math.max(0, Math.floor(r.x * width)), Math.max(0, Math.floor(r.y * height)),
          Math.min(width, Math.ceil((r.x + r.w) * width)), Math.min(height, Math.ceil((r.y + r.h) * height))];
}
const overlaps = (a, b) => a[0] < b[2] && b[0] < a[2] && a[1] < b[3] && b[1] < a[3];
const inside = (px, py, b) => px >= b[0] && px < b[2] && py >= b[1] && py < b[3];

/**
 * The gate. `original` / `candidate`: Buffers (read once by the caller from its own store). `masks`: where the brief allows change
 * (fractions). `asset`: the APPROVED registry entry the original must be ({ sha256, protected_regions, rules }) — from the control
 * plane's /visual-assets/gate, never from the producing agent. Returns a report; `pass` is true only when every check passes.
 */
export async function gate({ original, candidate, masks, asset, minChangedPixels = 1, tolerance = 0 }) {
  const checks = [];
  const add = (id, ok, detail = {}) => { checks.push({ id, ok: !!ok, ...detail }); return !!ok; };
  const origSha = sha256(original); const candSha = sha256(candidate);
  if (!asset || typeof asset.sha256 !== 'string') throw new GateRefused('NO_APPROVED_ASSET', 'the gate needs the approved registry entry of the original');
  add('original_is_approved_version', origSha === asset.sha256, { expected: asset.sha256.slice(0, 12), got: origSha.slice(0, 12) });
  if (!Array.isArray(masks) || masks.length === 0 || masks.length > 20) throw new GateRefused('BAD_MASK', 'one to twenty edit masks are required');
  const o = await decode(original, 'original'); const c = await decode(candidate, 'candidate');
  add('same_dimensions', o.width === c.width && o.height === c.height, { original: [o.width, o.height], candidate: [c.width, c.height] });
  add('lossless_output', !o.lossless || c.lossless, { original: o.format, candidate: c.format });
  add('bytes_differ', origSha !== candSha);
  const W = o.width; const H = o.height;
  const maskBoxes = masks.map((m) => toBox(m, W, H));
  const protectedBoxes = (asset.protected_regions ?? []).map((r) => toBox(r, W, H));
  const clash = maskBoxes.some((m) => protectedBoxes.some((p) => overlaps(m, p)));
  add('mask_clear_of_protected_regions', !clash);
  let outside = 0; let inMask = 0; let inProtected = 0; let alphaOnly = 0;
  if (o.width === c.width && o.height === c.height) {
    const a = o.rgba; const b = c.rgba;
    for (let y = 0; y < H; y++) {
      for (let x = 0; x < W; x++) {
        const i = (y * W + x) * 4;
        const dr = Math.abs(a[i] - b[i]); const dg = Math.abs(a[i + 1] - b[i + 1]); const db = Math.abs(a[i + 2] - b[i + 2]); const da = Math.abs(a[i + 3] - b[i + 3]);
        if (Math.max(dr, dg, db, da) <= tolerance) continue;
        if (dr <= tolerance && dg <= tolerance && db <= tolerance) alphaOnly++;
        if (protectedBoxes.some((p) => inside(x, y, p))) inProtected++;
        if (maskBoxes.some((m) => inside(x, y, m))) inMask++; else outside++;
      }
    }
  }
  add('no_change_outside_mask', outside === 0, { changed_pixels: outside, alpha_only_changes: alphaOnly });
  add('protected_regions_untouched', inProtected === 0, { changed_pixels: inProtected });
  add('visible_change_inside_mask', inMask >= minChangedPixels, { changed_pixels: inMask, required: minChangedPixels });
  const pass = checks.every((k) => k.ok);
  const report = { gate: GATE_VERSION, pass, original_sha256: origSha, candidate_sha256: candSha, width: W, height: H, format: c.format, checks,
    note: 'deterministic checks only; brief compliance and text correctness are for the independent review (miyar)' };
  if (pass) {
    // H1: what gets sealed / delivered is the canonical PNG of the checked pixels (non-enumerable: never serialised into a reply)
    const canonical = await canonicalPng(c.rgba, W, H);
    report.canonical_sha256 = sha256(canonical);
    Object.defineProperty(report, 'canonical', { value: canonical, enumerable: false });
  }
  return report;
}

/**
 * Sealed store (V-7): write `buf` as <dir>/<sha256><ext>, mode 0444, via a temp file + fsync + rename, inside a broker-owned 0700
 * directory. Idempotent for the same bytes. Returns { sha256, path, bytes }.
 */
/**
 * Second review (finding 1): remove temp files a crashed or killed run left behind (older than `staleMs`) and report the bytes the
 * store holds. Sealed files themselves are NEVER deleted here: they are deliverables waiting for the owner's approval.
 */
export function sweepStore(dir, { staleMs = 10 * 60_000, now = Date.now() } = {}) {
  let bytes = 0; let removed = 0;
  let names; try { names = readdirSync(resolve(dir)); } catch { return { bytes: 0, removed: 0 }; }
  for (const n of names) {
    const p = join(resolve(dir), n); let st; try { st = lstatSync(p); } catch { continue; }
    if (!st.isFile()) continue;
    if ((n.startsWith('.tmp-') || n.startsWith('in-') || n.startsWith('out-') || n.startsWith('z-')) && now - st.mtimeMs > staleMs) { try { rmSync(p, { force: true }); removed++; } catch { /* ignore */ } continue; }
    bytes += st.size;
  }
  return { bytes, removed };
}

export function seal(dir, buf, ext = '', { quotaBytes = null } = {}) {
  if (!/^(\.[a-z0-9]{1,8})?$/.test(ext)) throw new GateRefused('BAD_EXTENSION', 'extension must be .[a-z0-9]{1,8}');
  const root = resolve(dir);
  mkdirSync(root, { recursive: true, mode: 0o700 });
  const st = lstatSync(root);
  if (st.isSymbolicLink() || !st.isDirectory()) throw new GateRefused('STORE_UNSAFE', 'sealed store is not a real directory');
  const sum = sha256(buf); const final = join(root, sum + ext);
  if (existsSync(final)) {
    if (sha256(readFileSync(final)) !== sum) throw new GateRefused('SEALED_TAMPERED', 'an existing sealed file does not match its name');
    return { sha256: sum, path: final, bytes: buf.length };
  }
  if (quotaBytes != null && sweepStore(root).bytes + buf.length > quotaBytes) throw new GateRefused('STORE_FULL', 'the sealed store is full: the owner must retire old attachments before more can be staged');
  const tmp = join(root, '.tmp-' + process.pid + '-' + Math.random().toString(36).slice(2));
  const fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
  try { writeSync(fd, buf); fsyncSync(fd); } finally { closeSync(fd); }
  chmodSync(tmp, 0o444); renameSync(tmp, final);
  return { sha256: sum, path: final, bytes: buf.length };
}

/** Read a sealed file back for delivery and verify it still is what its name says (refuses symlinks and tampering). */
export function readSealed(dir, sum, ext = '') {
  if (!/^[0-9a-f]{64}$/.test(sum)) throw new GateRefused('BAD_HASH', 'sha256 expected');
  const p = join(resolve(dir), sum + ext);
  const fd = openSync(p, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    if (!fstatSync(fd).isFile()) throw new GateRefused('SEALED_TAMPERED', 'not a regular file');
    const buf = readFileSync(fd);
    if (sha256(buf) !== sum) throw new GateRefused('SEALED_TAMPERED', 'sealed bytes do not match their hash');
    return buf;
  } finally { closeSync(fd); }
}
