// BASHT HQ — attachment staging (Phase 4, track V3; DEC-42): the ONLY way a file becomes an outbound attachment. A producing agent
// never hands the channel a path; the broker stages the file into its own sealed store and the delivery step sends the sealed copy.
// Closes the v0.4 review's issues 5, 6, V-10, V-11, V-12, V-7 — and the P4 independent review's H1, H2, H3, M1, M2, M5:
//
//   * source:   (readSource, not on a route today) lstat FIRST (regular file only: a FIFO / device never blocks the broker), open the
//               REAL path with O_NOFOLLOW | O_NONBLOCK, re-check through /proc/self/fd that the opened file is inside a staging root,
//               read at most cap + 1 bytes. Everything after works on those in-memory bytes.
//   * type:     from content (magic bytes at offset 0) and a REAL parser, never from the extension; the extension must match.
//   * output = a SANITISED, canonical copy, never the producer's bytes:
//       images  decoded under the restrictive ImageMagick policy and RE-ENCODED from the decoded pixels (PNG / GIF / WebP -> PNG,
//               JPEG -> baseline JPEG), stripped: no animation frames, colour-profile tricks, EXIF orientation / GPS, or trailing data
//       PDF     pdfinfo must parse it (not encrypted, page cap, no JavaScript per `pdfinfo -js`), then it is RE-RENDERED with
//               pdftocairo -pdf: actions, scripts, forms, attachments and object-stream tricks do not survive into the delivered copy
//       ZIP     EOCD must end the file exactly; every local header must match its central entry; names / nested / executable entry
//               types refused; the TRUE uncompressed size is measured by inflating (unzip -p, streamed, byte cap); unzip -tqq CRC check
//       text    .txt / .csv / .md: valid UTF-8, no NUL; CSV cells starting with = + - @ are refused (formula injection)
//       SVG     refused wherever it appears in the first 4 KiB, whatever the name (V-11)
//   * temp:     parser temp copies are removed after every call (refused ones included)
import { runTool } from './hq-tools.mjs';
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, realpathSync, rmSync, mkdirSync } from 'node:fs';
import { basename, extname, join, resolve, sep } from 'node:path';
import { randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { canonicalJpeg, canonicalPng, decode, GateRefused, seal, sha256, sniff, sweepStore } from './hq-visual-gate.mjs';

export const STAGE_VERSION = 'hq-attachments/2';
const MAX_BYTES = 25 * 1024 * 1024;
const ZIP = { maxEntries: 500, maxTotal: 100 * 1024 * 1024, maxRatio: 100, maxNameLen: 255 };
const ZIP_DENY = /\.(zip|jar|7z|rar|tar|gz|tgz|xz|bz2|exe|dll|scr|msi|bat|cmd|com|ps1|vbs|vbe|js|mjs|jse|wsf|hta|sh|apk|app|dmg|html?|xhtml|svg|lnk|iso|pif|cpl|reg|url|scf|chm|msc|inf|docm|xlsm|pptm|dotm|xltm|potm|ppam|xlam|jnlp|msp|mst|gadget|ws[fhc]?|appx|msix)$/i;
const PDF_MAX_PAGES = 500;
const TYPES = {
  png: { mime: 'image/png', exts: ['.png'] }, jpeg: { mime: 'image/jpeg', exts: ['.jpg', '.jpeg'] },
  webp: { mime: 'image/webp', exts: ['.webp'] }, gif: { mime: 'image/gif', exts: ['.gif'] },
  pdf: { mime: 'application/pdf', exts: ['.pdf'] }, zip: { mime: 'application/zip', exts: ['.zip'] },
  text: { mime: 'text/plain; charset=utf-8', exts: ['.txt'] }, csv: { mime: 'text/csv; charset=utf-8', exts: ['.csv'] },
  markdown: { mime: 'text/markdown; charset=utf-8', exts: ['.md'] },
};
const refuse = (code, message, detail) => new GateRefused(code, message, detail);

/** Run a parser tool through the isolated runner (hq-tools.mjs). Files are shipped to the worker; $DIR is its private directory. */
async function tool(cmd, args, { files = [], outputs = [], timeoutMs = 20_000, stdoutMode = 'buffer', stdoutCap = 1 << 20 } = {}) {
  try {
    const r = await runTool({ cmd, args, files, outputs, timeoutMs, stdoutMode, stdoutCap });
    return { code: r.code, stdout: String(r.stdout ?? ''), bytes: r.bytes, over: r.over, outputs: r.outputs ?? {} };
  } catch (e) {
    if (e?.code === 'PARSER_UNAVAILABLE') throw refuse('PARSER_UNAVAILABLE', 'the isolated parser is not available; nothing was processed');
    throw refuse('TOOL_FAILED', 'the file could not be processed safely');
  }
}

const insideRoot = (real, roots) => roots.some((r) => { let rr; try { rr = realpathSync(resolve(r)); } catch { return false; } return real === rr || real.startsWith(rr + sep); });

/** Read the source once (M1 / M2): lstat first, open the REAL path non-blocking without following, verify the opened fd, cap. */
export function readSource(path, roots) {
  if (!Array.isArray(roots) || roots.length === 0) throw refuse('NO_STAGING_ROOTS', 'no staging roots configured');
  let real;
  try { real = realpathSync(resolve(String(path))); } catch { throw refuse('NOT_FOUND', 'source file not found'); }
  if (!insideRoot(real, roots)) throw refuse('PATH_NOT_ALLOWED', 'source is outside the staging roots');
  let st0; try { st0 = lstatSync(resolve(String(path))); } catch { throw refuse('NOT_FOUND', 'source file not found'); }
  if (st0.isSymbolicLink()) throw refuse('PATH_NOT_ALLOWED', 'symlinks are not followed');
  if (!st0.isFile()) throw refuse('NOT_A_FILE', 'source is not a regular file');
  let fd;
  try { fd = openSync(real, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0)); } catch { throw refuse('PATH_NOT_ALLOWED', 'source could not be opened safely'); }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw refuse('NOT_A_FILE', 'source is not a regular file');
    let viaFd = null; try { viaFd = realpathSync(`/proc/self/fd/${fd}`); } catch { /* not Linux */ }
    if (viaFd !== null && !insideRoot(viaFd, roots)) throw refuse('PATH_NOT_ALLOWED', 'the opened file is outside the staging roots');
    const buf = Buffer.alloc(MAX_BYTES + 1); let off = 0;
    for (;;) { const n = readSync(fd, buf, off, buf.length - off, off); if (n <= 0) break; off += n; if (off > MAX_BYTES) throw refuse('TOO_LARGE', `source exceeds ${MAX_BYTES} bytes`); }
    return { buf: buf.subarray(0, off), real };
  } finally { closeSync(fd); }
}

/** Strict ZIP structure check (no extraction): EOCD at the very end, central entries, local headers cross-checked. */
export function inspectZip(buf) {
  const u32 = (o) => buf.readUInt32LE(o); const u16 = (o) => buf.readUInt16LE(o);
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 22 - 0xffff); i--) if (u32(i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw refuse('ZIP_INVALID', 'no end-of-central-directory record (truncated or not a ZIP)');
  if (eocd + 22 + u16(eocd + 20) !== buf.length) throw refuse('ZIP_INVALID', 'data after the archive or a forged end record');
  if (u16(eocd + 4) !== 0 || u16(eocd + 6) !== 0 || u16(eocd + 8) !== u16(eocd + 10)) throw refuse('ZIP_UNSUPPORTED', 'multi-disk archives are not accepted');
  const entries = u16(eocd + 10); const cdSize = u32(eocd + 12); const cdOff = u32(eocd + 16);
  if (entries === 0xffff || cdOff === 0xffffffff) throw refuse('ZIP_UNSUPPORTED', 'ZIP64 archives are not accepted');
  if (entries === 0) throw refuse('ZIP_INVALID', 'empty archive');
  if (entries > ZIP.maxEntries) throw refuse('ZIP_TOO_MANY_ENTRIES', `more than ${ZIP.maxEntries} entries`);
  if (cdOff + cdSize !== eocd) throw refuse('ZIP_INVALID', 'central directory does not end at the end record');
  let p = cdOff; let declared = 0; const names = new Set(); const layout = [];
  for (let n = 0; n < entries; n++) {
    if (p + 46 > eocd || u32(p) !== 0x02014b50) throw refuse('ZIP_INVALID', 'corrupt central directory');
    const flags = u16(p + 8); const method = u16(p + 10); const crc = u32(p + 16); const comp = u32(p + 20); const size = u32(p + 24);
    const nl = u16(p + 28); const xl = u16(p + 30); const cl = u16(p + 32); const extAttr = u32(p + 38); const lho = u32(p + 42);
    const nameBuf = buf.subarray(p + 46, p + 46 + nl); const name = nameBuf.toString('utf8');
    if (flags & 0x1) throw refuse('ZIP_ENCRYPTED', 'encrypted entries are not accepted');
    if (![0, 8].includes(method)) throw refuse('ZIP_UNSUPPORTED', 'only stored / deflate entries are accepted');
    if (!name || nl > ZIP.maxNameLen || name.startsWith('/') || name.includes('\\') || /^[A-Za-z]:/.test(name) || name.split('/').includes('..') || /[\u0000-\u001f‪-‮⁦-⁩]/.test(name)) {
      throw refuse('ZIP_BAD_NAME', 'absolute, traversal, control or bidi-override entry name');
    }
    // second review (finding 6): Windows drops trailing dots and spaces, and NFC / NFD spellings are the same file on macOS
    const canon = name.normalize('NFC').toLowerCase().replace(/[. ]+$/, '').replace(/[. ]+\//g, '/');
    if (names.has(canon)) throw refuse('ZIP_BAD_NAME', 'duplicate entry name');
    names.add(canon);
    if (((extAttr >>> 16) & 0o170000) === 0o120000) throw refuse('ZIP_SYMLINK', 'symlink entries are not accepted');
    if (ZIP_DENY.test(name.replace(/[. ]+$/, ''))) throw refuse('ZIP_ENTRY_TYPE', 'archives, executables, scripts, HTML and SVG are not accepted inside a ZIP');
    // local header must agree with the central entry (no "different extractor, different content")
    if (lho + 30 > cdOff || u32(lho) !== 0x04034b50) throw refuse('ZIP_INVALID', 'local header missing');
    const lnl = u16(lho + 26); const lflags = u16(lho + 6);
    if (u16(lho + 8) !== method || !buf.subarray(lho + 30, lho + 30 + lnl).equals(nameBuf)) throw refuse('ZIP_INCONSISTENT', 'local header does not match the central directory');
    if (method === 0 && ((lflags | flags) & 0x8)) throw refuse('ZIP_INCONSISTENT', 'stored entries must not use a data descriptor (the extractor could read a different archive)');
    if (!(lflags & 0x8) && (u32(lho + 14) !== crc || u32(lho + 18) !== comp || u32(lho + 22) !== size)) throw refuse('ZIP_INCONSISTENT', 'local sizes / CRC do not match the central directory');
    declared += size;
    layout.push({ lho, start: lho + 30 + lnl + u16(lho + 28), comp, desc: !!(lflags & 0x8) });
    p += 46 + nl + xl + cl;
  }
  // second review: the central directory must be exactly the bytes up to the end record, and the entries' local records must tile the
  // file from offset 0 to the central directory with nothing hidden between them (a descriptor adds 12 or 16 bytes)
  if (p !== eocd) throw refuse('ZIP_INVALID', 'bytes between the central directory and the end record');
  layout.sort((a, b) => a.lho - b.lho);
  let expect = 0;
  for (const e of layout) {
    if (e.lho !== expect) throw refuse('ZIP_INCONSISTENT', 'gap, overlap or hidden data between archive entries');
    const end = e.start + e.comp;
    expect = e.desc ? (u32(end) === 0x08074b50 ? end + 16 : end + 12) : end;
  }
  if (expect !== cdOff) throw refuse('ZIP_INCONSISTENT', 'hidden data before the central directory');
  return { entries, declared, names: [...names] };
}

async function sanitizePdf(buf) {
  if (!buf.subarray(0, 5).equals(Buffer.from('%PDF-'))) throw refuse('PDF_INVALID', 'no PDF header at the start of the file');
  const r = await tool('pdfinfo', ['$DIR/in.pdf'], { files: [{ name: 'in.pdf', bytes: buf }] });
  if (r.code !== 0) throw refuse('PDF_INVALID', 'pdfinfo could not parse the PDF');
  const enc = /^Encrypted:\s+(\S+)/m.exec(r.stdout)?.[1]; const pages = Number(/^Pages:\s+(\d+)/m.exec(r.stdout)?.[1]);
  if (enc && enc !== 'no') throw refuse('PDF_ENCRYPTED', 'encrypted PDFs are not accepted');
  if (!(pages >= 1) || pages > PDF_MAX_PAGES) throw refuse('PDF_PAGES', `page count must be 1..${PDF_MAX_PAGES}`);
  // document-level JavaScript: pdfinfo reports `JavaScript: yes`, and `pdfinfo -js` prints only the scripts (empty when none).
  // (Neither sees every /OpenAction or annotation script: the re-render below is the control that removes those.)
  const js = await tool('pdfinfo', ['-js', '$DIR/in.pdf'], { files: [{ name: 'in.pdf', bytes: buf }] });
  if (/^JavaScript:\s+yes/m.test(r.stdout) || js.stdout.trim() !== '') throw refuse('PDF_ACTIVE_CONTENT', 'the PDF carries JavaScript');
  if (/\/(JavaScript|JS|Launch|EmbeddedFile|RichMedia|XFA|SubmitForm|ImportData|GoToR)\b/.test(buf.toString('latin1'))) throw refuse('PDF_ACTIVE_CONTENT', 'the PDF carries scripts, actions or embedded files');
  // H2: whatever the parser above missed (object streams, #xx names, unlisted actions), the delivered copy is RE-RENDERED
  const rr = await tool('pdftocairo', ['-pdf', '$DIR/in.pdf', '$DIR/out.pdf'], { files: [{ name: 'in.pdf', bytes: buf }], outputs: ['out.pdf'], timeoutMs: 60_000 });
  const clean = rr.outputs['out.pdf'];
  if (rr.code !== 0 || !clean || clean.length === 0) throw refuse('PDF_INVALID', 'the PDF could not be re-rendered safely');
  const check = await tool('pdfinfo', ['$DIR/out.pdf'], { files: [{ name: 'out.pdf', bytes: clean }] });
  if (check.code !== 0 || Number(/^Pages:\s+(\d+)/m.exec(check.stdout)?.[1]) !== pages) throw refuse('PDF_INVALID', 're-rendered PDF failed verification');
  verifyCleanPdf(clean);
  return { clean, pages };
}

const PDF_ACTIVE = /\/(JavaScript|JS|Launch|EmbeddedFile|RichMedia|XFA|SubmitForm|ImportData|GoToR|GoToE|OpenAction|AA|URI|Encrypt)\b/;
/** Second review, finding 1: what comes BACK from the parse worker is checked by the broker itself (the worker is not trusted for the verdict). */
export function verifyCleanPdf(clean) {
  if (!Buffer.isBuffer(clean) || clean.length < 64 || clean.length > 100 * 1024 * 1024) throw refuse('PDF_INVALID', 'the re-rendered PDF has an implausible size');
  if (!clean.subarray(0, 5).equals(Buffer.from('%PDF-'))) throw refuse('PDF_INVALID', 'the re-rendered PDF has no PDF header');
  if (!/%%EOF\s*$/.test(clean.subarray(Math.max(0, clean.length - 64)).toString('latin1'))) throw refuse('PDF_INVALID', 'the re-rendered PDF does not end at %%EOF');
  if (PDF_ACTIVE.test(clean.toString('latin1'))) throw refuse('PDF_ACTIVE_CONTENT', 'the re-rendered PDF still carries actions, scripts or links');
}

async function checkZip(buf) {
  const z = inspectZip(buf);
  const t = await tool('unzip', ['-tqq', '$DIR/z.zip'], { files: [{ name: 'z.zip', bytes: buf }] });
  if (t.code !== 0) throw refuse('ZIP_CORRUPT', 'CRC / structure check failed (corrupt or truncated archive)');
  // H3: the TRUE uncompressed size, by inflating (streamed and capped), never the sizes the archive declares
  const c = await tool('unzip', ['-p', '-qq', '$DIR/z.zip'], { files: [{ name: 'z.zip', bytes: buf }], stdoutMode: 'count', stdoutCap: ZIP.maxTotal, timeoutMs: 30_000 });
  if (c.over) throw refuse('ZIP_BOMB', 'uncompressed size over the cap');
  if (c.code !== 0) throw refuse('ZIP_CORRUPT', 'the archive could not be inflated');
  if (c.bytes !== z.declared) throw refuse('ZIP_INCONSISTENT', 'declared sizes do not match the inflated content');
  if (c.bytes > buf.length * ZIP.maxRatio) throw refuse('ZIP_BOMB', 'compression ratio over the cap');
  return { entries: z.entries, uncompressed: c.bytes };
}

function textKind(ext) { return ext === '.csv' ? 'csv' : ext === '.md' ? 'markdown' : ext === '.txt' ? 'text' : null; }

/** Stage `path` (broker-local staging roots). */
export async function stage({ path, name, roots, store, tmpDir }) {
  const { buf } = readSource(path, roots);
  return stageBytes({ buf, name: name ?? path, store, tmpDir });
}

/**
 * Stage bytes the broker received in an ATTESTED request (the attestation covers the body hash). Returns the manifest of the SANITISED
 * copy that was sealed (its sha256 is what gets delivered), plus `source_sha256` of the bytes received.
 */
export async function stageBytes({ buf, name, store, tmpDir, quotaBytes = null }) {
  if (!Buffer.isBuffer(buf) || buf.length === 0) throw refuse('EMPTY', 'no content');
  if (buf.length > MAX_BYTES) throw refuse('TOO_LARGE', `content exceeds ${MAX_BYTES} bytes`);
  let display = basename(String(name ?? 'attachment')).replace(/[\u0000-\u001f‪-‮⁦-⁩]/g, '').replace(/[^\p{L}\p{N} ._()-]/gu, '_').slice(0, 120);
  let ext = extname(display).toLowerCase();
  if (ext === '.svg' || /<svg[\s>]/i.test(buf.subarray(0, 4096).toString('latin1'))) {
    throw refuse('SVG_NOT_DELIVERABLE', 'SVG is not delivered externally (scripts / external references): export it to PNG first');
  }
  let kind = sniff(buf);
  if (!kind && buf.subarray(0, 4).equals(Buffer.from([0x50, 0x4b, 0x03, 0x04]))) kind = 'zip';
  if (!kind && buf.subarray(0, 5).equals(Buffer.from('%PDF-'))) kind = 'pdf';
  if (!kind) kind = textKind(ext);
  if (!kind) throw refuse('UNSUPPORTED_TYPE', 'type not recognised from content');
  if (!TYPES[kind].exts.includes(ext)) throw refuse('EXTENSION_MISMATCH', `content is ${kind} but the name ends with ${ext || '(none)'}`);
  if (tmpDir) { mkdirSync(tmpDir, { recursive: true, mode: 0o700 }); sweepStore(tmpDir); }   // parser temp copies now live in the worker's private dirs; sweep legacy leftovers
  const extra = {}; let out = buf; let mimeKind = kind;
  if (['png', 'jpeg', 'webp', 'gif'].includes(kind)) {
    const d = await decode(buf, 'attachment');
    if (kind === 'jpeg') out = await canonicalJpeg(d.rgba, d.width, d.height);
    else { out = await canonicalPng(d.rgba, d.width, d.height); mimeKind = 'png'; if (ext !== '.png') { display = display.slice(0, -ext.length) + '.png'; ext = '.png'; } }
    Object.assign(extra, { width: d.width, height: d.height, reencoded: true });
  } else if (kind === 'pdf') {
    const r = await sanitizePdf(buf); out = r.clean; Object.assign(extra, { pages: r.pages, rerendered: true });
  } else if (kind === 'zip') {
    Object.assign(extra, await checkZip(buf));
  } else {
    try { new TextDecoder('utf-8', { fatal: true }).decode(buf); } catch { throw refuse('TEXT_INVALID', 'not valid UTF-8'); }
    if (buf.includes(0)) throw refuse('TEXT_INVALID', 'NUL byte in text');
    if (kind === 'csv' && /(^|[,;\t\n\r]|")\s*[=+\-@\t\r][^,\n]*/.test(buf.toString('utf8').replace(/(^|[,;\t\n])-?\d+([.,]\d+)?(?=[,;\t\r\n]|$)/g, '$1'))) {
      throw refuse('CSV_FORMULA', 'CSV cells starting with = + - @ are refused (spreadsheet formula injection); quote them as text');
    }
  }
  if (ext === '.jpeg') { display = display.slice(0, -5) + '.jpg'; ext = '.jpg'; }
  const sealed = seal(store, out, ext, { quotaBytes });
  return { stage: STAGE_VERSION, sha256: sealed.sha256, source_sha256: sha256(buf), mime: TYPES[mimeKind].mime, kind: mimeKind, bytes: out.length, name: display, ext, ...extra };
}

export { sha256 };
