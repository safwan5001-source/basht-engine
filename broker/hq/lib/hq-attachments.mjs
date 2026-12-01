// BASHT HQ — attachment staging (Phase 4, track V3; DEC-42): the ONLY way a file becomes an outbound attachment. A producing agent
// never hands the channel a path; the broker stages the file into its own sealed store and the delivery step sends the sealed copy.
// Closes the review's issues 5, 6, V-10, V-11, V-12 and V-7 (with hq-visual-gate.mjs seal / readSealed):
//
//   * source:   a regular file (no symlink at the last component, O_NOFOLLOW) whose REAL path is inside one of the configured staging
//               roots (the agents' workspaces / export dirs), read ONCE with a size cap; everything after works on those bytes.
//   * type:     from content (magic bytes) and a REAL parser, never from the extension; the name's extension must match the type.
//       images  PNG / JPEG / WebP / GIF fully decoded under the restrictive ImageMagick policy (hq-visual-gate.mjs decode)
//       PDF     pdfinfo (poppler) must parse it; encrypted PDFs, > page cap, or JavaScript / launch / embedded-file actions refused
//       ZIP     central directory parsed here (entry / size / ratio caps, no absolute or `..` names, no nested archives, no
//               symlink entries) AND `unzip -tqq` must verify every CRC (a corrupt or truncated archive is refused — issue 5)
//       text    .txt / .csv / .md: valid UTF-8, no NUL
//       SVG     refused for external delivery (V-11: scripts / external references); export it to PNG first
//   * output:   sealed copy <store>/<sha256><ext> (0444, broker-owned 0700 dir), plus a manifest { sha256, mime, bytes, name } that the
//               control plane records with the task; the channel adapter sends readSealed(...) bytes only.
import { execFile } from 'node:child_process';
import { closeSync, constants, fstatSync, openSync, readSync, realpathSync } from 'node:fs';
import { basename, extname, resolve, sep } from 'node:path';
import { decode, GateRefused, seal, sha256, sniff } from './hq-visual-gate.mjs';

export const STAGE_VERSION = 'hq-attachments/1';
const MAX_BYTES = 25 * 1024 * 1024;
const ZIP = { maxEntries: 500, maxTotal: 200 * 1024 * 1024, maxRatio: 100, maxNameLen: 255 };
const PDF_MAX_PAGES = 500;
const TYPES = {
  png: { mime: 'image/png', exts: ['.png'] }, jpeg: { mime: 'image/jpeg', exts: ['.jpg', '.jpeg'] },
  webp: { mime: 'image/webp', exts: ['.webp'] }, gif: { mime: 'image/gif', exts: ['.gif'] },
  pdf: { mime: 'application/pdf', exts: ['.pdf'] }, zip: { mime: 'application/zip', exts: ['.zip'] },
  text: { mime: 'text/plain; charset=utf-8', exts: ['.txt'] }, csv: { mime: 'text/csv; charset=utf-8', exts: ['.csv'] },
  markdown: { mime: 'text/markdown; charset=utf-8', exts: ['.md'] },
};

const refuse = (code, message, detail) => new GateRefused(code, message, detail);

function run(cmd, args, timeout = 20_000) {
  return new Promise((res) => {
    execFile(cmd, args, { timeout, maxBuffer: 1 << 20, killSignal: 'SIGKILL', env: { PATH: '/usr/bin:/bin', HOME: '/nonexistent', LC_ALL: 'C' } },
      (err, stdout, stderr) => res({ code: err ? (typeof err.code === 'number' ? err.code : -1) : 0, stdout: String(stdout ?? ''), stderr: String(stderr ?? '') }));
  });
}

/** Read the source once: regular file, no symlink at the last component, real path inside a staging root, size cap. */
export function readSource(path, roots) {
  if (!Array.isArray(roots) || roots.length === 0) throw refuse('NO_STAGING_ROOTS', 'no staging roots configured');
  let real;
  try { real = realpathSync(resolve(String(path))); } catch { throw refuse('NOT_FOUND', 'source file not found'); }
  const okRoot = roots.some((r) => { let rr; try { rr = realpathSync(resolve(r)); } catch { return false; } return real === rr || real.startsWith(rr + sep); });
  if (!okRoot) throw refuse('PATH_NOT_ALLOWED', 'source is outside the staging roots');
  let fd;
  try { fd = openSync(resolve(String(path)), constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0)); } catch { throw refuse('PATH_NOT_ALLOWED', 'source is a symlink or unreadable'); }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw refuse('NOT_A_FILE', 'source is not a regular file');
    if (st.size > MAX_BYTES) throw refuse('TOO_LARGE', `source exceeds ${MAX_BYTES} bytes`);
    const buf = Buffer.alloc(st.size); let off = 0;
    while (off < st.size) { const n = readSync(fd, buf, off, st.size - off, off); if (n <= 0) break; off += n; }
    if (off !== st.size) throw refuse('CHANGED_WHILE_READING', 'source changed while being read');
    return { buf, real };
  } finally { closeSync(fd); }
}

/** Minimal, strict ZIP central-directory parser (no extraction). */
export function inspectZip(buf) {
  const sig = (o) => buf.readUInt32LE(o);
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 22 - 0xffff); i--) if (sig(i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw refuse('ZIP_INVALID', 'no end-of-central-directory record (truncated or not a ZIP)');
  const entries = buf.readUInt16LE(eocd + 10); const cdSize = buf.readUInt32LE(eocd + 12); const cdOff = buf.readUInt32LE(eocd + 16);
  if (entries === 0xffff || cdOff === 0xffffffff) throw refuse('ZIP_UNSUPPORTED', 'ZIP64 archives are not accepted');
  if (entries > ZIP.maxEntries) throw refuse('ZIP_TOO_MANY_ENTRIES', `more than ${ZIP.maxEntries} entries`);
  if (cdOff + cdSize > eocd) throw refuse('ZIP_INVALID', 'central directory outside the file');
  let p = cdOff; let total = 0; const names = [];
  for (let n = 0; n < entries; n++) {
    if (p + 46 > buf.length || sig(p) !== 0x02014b50) throw refuse('ZIP_INVALID', 'corrupt central directory');
    const flags = buf.readUInt16LE(p + 8); const comp = buf.readUInt32LE(p + 20); const size = buf.readUInt32LE(p + 24);
    const nl = buf.readUInt16LE(p + 28); const xl = buf.readUInt16LE(p + 30); const cl = buf.readUInt16LE(p + 32);
    const extAttr = buf.readUInt32LE(p + 38); const name = buf.toString('utf8', p + 46, p + 46 + nl);
    if (flags & 0x1) throw refuse('ZIP_ENCRYPTED', 'encrypted entries are not accepted');
    if (!name || nl > ZIP.maxNameLen || name.startsWith('/') || name.includes('\\') || /^[A-Za-z]:/.test(name) || name.split('/').includes('..')) {
      throw refuse('ZIP_BAD_NAME', 'absolute, traversal or invalid entry name');
    }
    if (((extAttr >>> 16) & 0o170000) === 0o120000) throw refuse('ZIP_SYMLINK', 'symlink entries are not accepted');
    if (/\.(zip|jar|7z|rar|tar|gz|tgz|xz|bz2)$/i.test(name)) throw refuse('ZIP_NESTED', 'nested archives are not accepted');
    total += size;
    if (total > ZIP.maxTotal) throw refuse('ZIP_BOMB', 'uncompressed size over the cap');
    if (comp > 0 && size / comp > ZIP.maxRatio) throw refuse('ZIP_BOMB', 'compression ratio over the cap');
    if (comp === 0 && size > 0) throw refuse('ZIP_BOMB', 'compression ratio over the cap');
    names.push(name); p += 46 + nl + xl + cl;
  }
  return { entries, uncompressed: total, names };
}

async function checkPdf(tmpPath, buf) {
  if (!buf.subarray(0, 1024).toString('latin1').includes('%PDF-')) throw refuse('PDF_INVALID', 'no PDF header');
  if (!/%%EOF\s*$/.test(buf.subarray(Math.max(0, buf.length - 1024)).toString('latin1'))) throw refuse('PDF_INVALID', 'no end-of-file marker (truncated)');
  const r = await run('pdfinfo', [tmpPath]);
  if (r.code !== 0) throw refuse('PDF_INVALID', 'pdfinfo could not parse the PDF');
  const enc = /^Encrypted:\s+(\S+)/m.exec(r.stdout)?.[1]; const pages = Number(/^Pages:\s+(\d+)/m.exec(r.stdout)?.[1]);
  if (enc && enc !== 'no') throw refuse('PDF_ENCRYPTED', 'encrypted PDFs are not accepted');
  if (!(pages >= 1) || pages > PDF_MAX_PAGES) throw refuse('PDF_PAGES', `page count must be 1..${PDF_MAX_PAGES}`);
  const s = buf.toString('latin1');
  if (/\/(JavaScript|JS|Launch|EmbeddedFile|RichMedia|XFA)\b/.test(s)) throw refuse('PDF_ACTIVE_CONTENT', 'PDFs with scripts, launch actions or embedded files are not accepted');
  return { pages };
}

function textKind(ext) { return ext === '.csv' ? 'csv' : ext === '.md' ? 'markdown' : ext === '.txt' ? 'text' : null; }

/**
 * Stage `path` for outbound delivery. `roots`: allowed source roots; `store`: the broker's sealed store; `tmpDir`: a broker-owned dir
 * where the in-memory bytes are written for the external parsers (never the source path, so a swapped source cannot be parsed).
 * Returns the manifest; throws GateRefused with a stable code otherwise.
 */
export async function stage({ path, name, roots, store, tmpDir }) {
  const { buf } = readSource(path, roots);
  return stageBytes({ buf, name: name ?? path, store, tmpDir });
}

/** Stage bytes the broker received in an ATTESTED request (the attestation covers the body hash, so these are exactly the bytes the
 *  agent's tool call sent). Same checks as stage(). */
export async function stageBytes({ buf, name, store, tmpDir }) {
  if (!Buffer.isBuffer(buf)) throw refuse('EMPTY', 'no content');
  if (buf.length > MAX_BYTES) throw refuse('TOO_LARGE', `content exceeds ${MAX_BYTES} bytes`);
  const display = basename(String(name ?? 'attachment')).replace(/[^\p{L}\p{N} ._()-]/gu, '_').slice(0, 120);
  const ext = extname(display).toLowerCase();
  if (buf.length === 0) throw refuse('EMPTY', 'empty file');
  const head = buf.subarray(0, 512).toString('utf8').trimStart().toLowerCase();
  if (ext === '.svg' || head.startsWith('<svg') || (head.startsWith('<?xml') && head.includes('<svg'))) {
    throw refuse('SVG_NOT_DELIVERABLE', 'SVG is not delivered externally (scripts / external references): export it to PNG first');
  }
  let kind = sniff(buf); const extra = {};
  if (!kind && buf.subarray(0, 4).equals(Buffer.from([0x50, 0x4b, 0x03, 0x04]))) kind = 'zip';
  if (!kind && buf.subarray(0, 1024).toString('latin1').includes('%PDF-')) kind = 'pdf';
  if (!kind) kind = textKind(ext);
  if (!kind) throw refuse('UNSUPPORTED_TYPE', 'type not recognised from content');
  if (!TYPES[kind].exts.includes(ext)) throw refuse('EXTENSION_MISMATCH', `content is ${kind} but the name ends with ${ext || '(none)'}`);
  const tmp = seal(tmpDir, buf, ext);           // parsers read the broker's own copy, never the source path
  if (['png', 'jpeg', 'webp', 'gif'].includes(kind)) {
    const d = await decode(buf, 'attachment').catch((e) => { if (e.code === 'MULTI_FRAME' && kind === 'gif') return { width: 0, height: 0, animated: true }; throw e; });
    Object.assign(extra, { width: d.width, height: d.height });
  } else if (kind === 'pdf') {
    Object.assign(extra, await checkPdf(tmp.path, buf));
  } else if (kind === 'zip') {
    const z = inspectZip(buf);
    const t = await run('unzip', ['-tqq', tmp.path]);
    if (t.code !== 0) throw refuse('ZIP_CORRUPT', 'CRC / structure check failed (corrupt or truncated archive)');
    Object.assign(extra, { entries: z.entries, uncompressed: z.uncompressed });
  } else {
    const s = new TextDecoder('utf-8', { fatal: true });
    try { s.decode(buf); } catch { throw refuse('TEXT_INVALID', 'not valid UTF-8'); }
    if (buf.includes(0)) throw refuse('TEXT_INVALID', 'NUL byte in text');
  }
  const sealed = seal(store, buf, ext);
  return { stage: STAGE_VERSION, sha256: sealed.sha256, mime: TYPES[kind].mime, kind, bytes: buf.length, name: display, ext, ...extra };
}

export { sha256 };
