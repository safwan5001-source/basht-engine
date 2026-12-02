// P4 tracks V1 + V3: the deterministic visual gate and attachment staging. Every issue of the v0.4 review has a NEGATIVE test here
// (the engine's 29 tests had none). Fixtures are generated locally with ImageMagick (no network, no model).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { chmodSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync, statSync, mkdirSync, utimesSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gate, seal, readSealed, sha256, decode, GateRefused, sweepStore } from '../lib/hq-visual-gate.mjs';
import { stage, inspectZip } from '../lib/hq-attachments.mjs';

const require_ = createRequire(import.meta.url);
const dir = mkdtempSync(join(tmpdir(), 'hq-visual-'));
const ws = join(dir, 'workspace'); mkdirSync(ws);
const store = join(dir, 'sealed'); const tmpd = join(dir, 'tmp');
const im = (...args) => execFileSync('convert', args);
const f = (name) => join(ws, name);
const buf = (name) => readFileSync(f(name));

// 200x100 poster: navy background, a gold "logo" block at top-left (protected), an editable price panel at bottom-right
im('-size', '200x100', 'xc:#0B1F3A', '-fill', '#C8A24B', '-draw', 'rectangle 0,0 39,19', '-fill', 'white', '-draw', 'rectangle 140,60 199,99', f('orig.png'));
const asset = { sha256: sha256(buf('orig.png')), protected_regions: [{ x: 0, y: 0, w: 0.2, h: 0.2, label: 'logo' }] };
const MASK = [{ x: 0.7, y: 0.6, w: 0.3, h: 0.4 }];
im(f('orig.png'), '-fill', 'red', '-draw', 'rectangle 150,70 180,90', f('good.png'));                           // edit inside the mask
im(f('orig.png'), '-fill', 'red', '-draw', 'rectangle 60,40 70,50', f('outside.png'));                          // edit outside
im(f('orig.png'), '-fill', 'black', '-draw', 'rectangle 5,5 10,10', f('logo.png'));                             // logo touched
im(f('orig.png'), '-alpha', 'on', '-channel', 'A', '-evaluate', 'set', '50%', '+channel', f('alpha.png'));      // issue 1
im(f('orig.png'), '-set', 'comment', 'metadata only', f('meta.png'));                                           // issue 2
im(f('good.png'), '-quality', '80', f('good.jpg'));
im('-size', '300x100', 'xc:#0B1F3A', f('bigger.png'));

/** A valid one-page PDF with a correct xref table (optionally extra catalog entries / an Encrypt reference). */
function minimalPdf(catalogExtra = '', encrypt = false) {
  const objs = [`<< /Type /Catalog /Pages 2 0 R ${catalogExtra}>>`, '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] >>'];
  if (encrypt) objs.push('<< /Filter /Standard /V 1 /R 2 /O <00> /U <00> /P -4 >>');
  let out = '%PDF-1.4\n'; const offs = [];
  objs.forEach((o, i) => { offs.push(Buffer.byteLength(out, 'latin1')); out += `${i + 1} 0 obj\n${o}\nendobj\n`; });
  const x = Buffer.byteLength(out, 'latin1');
  out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n` + offs.map((o) => String(o).padStart(10, '0') + ' 00000 n \n').join('');
  out += `trailer\n<< /Size ${objs.length + 1} /Root 1 0 R ${encrypt ? '/Encrypt 4 0 R /ID [<01> <01>] ' : ''}>>\nstartxref\n${x}\n%%EOF\n`;
  return Buffer.from(out, 'latin1');
}

const check = (r, id) => r.checks.find((c) => c.id === id);

test('V1: a correct edit inside the mask passes every check', async () => {
  const r = await gate({ original: buf('orig.png'), candidate: buf('good.png'), masks: MASK, asset });
  assert.equal(r.pass, true, JSON.stringify(r.checks));
  assert.ok(check(r, 'visible_change_inside_mask').changed_pixels > 100);
});

test('V1 issue 1: a transparency-only change over the whole image is caught (RGBA compare)', async () => {
  const r = await gate({ original: buf('orig.png'), candidate: buf('alpha.png'), masks: MASK, asset });
  assert.equal(r.pass, false);
  assert.equal(check(r, 'no_change_outside_mask').ok, false);
  assert.ok(check(r, 'no_change_outside_mask').alpha_only_changes > 1000);
});

test('V1 issue 2: a metadata-only change (different bytes, same pixels) is NO visible change', async () => {
  assert.notEqual(sha256(buf('orig.png')), sha256(buf('meta.png')));
  const r = await gate({ original: buf('orig.png'), candidate: buf('meta.png'), masks: MASK, asset });
  assert.equal(r.pass, false);
  assert.equal(check(r, 'bytes_differ').ok, true);
  assert.equal(check(r, 'visible_change_inside_mask').ok, false);
});

test('V1 issue 4: protected regions come from the approved asset; a mask over the logo or a touched logo fails', async () => {
  const r1 = await gate({ original: buf('orig.png'), candidate: buf('good.png'), masks: [{ x: 0, y: 0, w: 0.5, h: 0.5 }], asset });
  assert.equal(check(r1, 'mask_clear_of_protected_regions').ok, false); assert.equal(r1.pass, false);
  const r2 = await gate({ original: buf('orig.png'), candidate: buf('logo.png'), masks: MASK, asset });
  assert.equal(check(r2, 'protected_regions_untouched').ok, false); assert.equal(r2.pass, false);
  // the original must BE the approved version: a look-alike base is refused
  const r3 = await gate({ original: buf('outside.png'), candidate: buf('good.png'), masks: MASK, asset });
  assert.equal(check(r3, 'original_is_approved_version').ok, false);
  await assert.rejects(gate({ original: buf('orig.png'), candidate: buf('good.png'), masks: MASK, asset: null }), (e) => e.code === 'NO_APPROVED_ASSET');
});

test('V1: change outside the mask, lossy output, and size change all fail', async () => {
  assert.equal((await gate({ original: buf('orig.png'), candidate: buf('outside.png'), masks: MASK, asset })).pass, false);
  const lossy = await gate({ original: buf('orig.png'), candidate: buf('good.jpg'), masks: MASK, asset });
  assert.equal(check(lossy, 'lossless_output').ok, false);
  const big = await gate({ original: buf('orig.png'), candidate: buf('bigger.png'), masks: MASK, asset });
  assert.equal(check(big, 'same_dimensions').ok, false); assert.equal(big.pass, false);
});

test('V1 / V-12: content decides the format; fake, truncated and SVG inputs never reach a permissive decoder', async () => {
  await assert.rejects(decode(Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>x</script></svg>')), (e) => e.code === 'UNSUPPORTED_FORMAT');
  await assert.rejects(decode(Buffer.from('push graphic-context\nimage over 0,0 0,0 "/etc/passwd"')), (e) => e.code === 'UNSUPPORTED_FORMAT');
  const png = buf('orig.png');
  await assert.rejects(decode(png.subarray(0, Math.floor(png.length / 2))), (e) => e.code === 'DECODE_FAILED');
  await assert.rejects(decode(Buffer.concat([png.subarray(0, 8), Buffer.alloc(64)])), (e) => e.code === 'DECODE_FAILED');
});

test('V-7: sealed copies are read-only, content-addressed, and tampering is detected before delivery', () => {
  const own = join(dir, 'sealed-tamper');
  const s = seal(own, buf('good.png'), '.png');
  assert.equal(statSync(s.path).mode & 0o777, 0o444);
  assert.deepEqual(readSealed(own, s.sha256, '.png'), buf('good.png'));
  assert.equal(seal(own, buf('good.png'), '.png').path, s.path);                          // idempotent
  chmodSync(s.path, 0o644); writeFileSync(s.path, 'swapped'); chmodSync(s.path, 0o444);
  assert.throws(() => readSealed(own, s.sha256, '.png'), (e) => e.code === 'SEALED_TAMPERED');
  assert.throws(() => seal(own, buf('good.png'), '.png'), (e) => e.code === 'SEALED_TAMPERED');   // never silently re-used
});

// ---- V3: attachment staging -------------------------------------------------------------------------------------------------
const roots = [ws];
const st = (name, extra = {}) => stage({ path: f(name), name, roots, store, tmpDir: tmpd, ...extra });

test('V3: images and a valid PDF / ZIP / CSV stage into the sealed store with content-derived MIME', async () => {
  const p = await st('good.png');
  assert.equal(p.mime, 'image/png'); assert.equal(p.width, 200); assert.equal(p.reencoded, true);
  const sealedPng = readSealed(store, p.sha256, '.png');                                   // the canonical re-encode, same pixels
  assert.deepEqual((await decode(sealedPng)).rgba, (await decode(buf('good.png'))).rgba);
  writeFileSync(f('ok.pdf'), minimalPdf());
  const d = await st('ok.pdf'); assert.equal(d.mime, 'application/pdf'); assert.equal(d.pages, 1);
  execFileSync('zip', ['-qj', f('ok.zip'), f('good.png'), f('orig.png')]);
  const z = await st('ok.zip'); assert.equal(z.entries, 2);
  writeFileSync(f('prices.csv'), 'item,price\nديزل,0.75\n'); assert.equal((await st('prices.csv')).mime, 'text/csv; charset=utf-8');
});

test('V3 issue 5: a corrupt or truncated ZIP is refused (CRC and structure, not the first 4 bytes)', async () => {
  const z = readFileSync(f('ok.zip'));
  writeFileSync(f('trunc.zip'), z.subarray(0, z.length - 30));
  await assert.rejects(st('trunc.zip'), (e) => e.code === 'ZIP_INVALID' || e.code === 'ZIP_CORRUPT');
  const bad = Buffer.from(z); const data = 30 + bad.readUInt16LE(26) + bad.readUInt16LE(28);   // first entry's compressed data
  for (let k = 0; k < 8; k++) bad[data + 20 + k] ^= 0xff;
  writeFileSync(f('crc.zip'), bad);
  await assert.rejects(st('crc.zip'), (e) => /^ZIP_/.test(e.code));
  writeFileSync(f('fake.zip'), Buffer.concat([Buffer.from('PK\x03\x04'), Buffer.alloc(100)]));
  await assert.rejects(st('fake.zip'), (e) => /^ZIP_/.test(e.code));
});

test('V3 / V-12: zip bombs, traversal names and nested archives are refused from the central directory', async () => {
  writeFileSync(f('zeros.bin'), Buffer.alloc(5 * 1024 * 1024));
  execFileSync('zip', ['-qj', f('bomb.zip'), f('zeros.bin')]);
  await assert.rejects(st('bomb.zip'), (e) => e.code === 'ZIP_BOMB');
  const z = Buffer.from(readFileSync(f('ok.zip')));
  const i = z.lastIndexOf(Buffer.from('good.png')); z.write('../x.png', i, 'latin1');          // same length, rewritten in the CD
  assert.throws(() => inspectZip(z), (e) => e.code === 'ZIP_BAD_NAME');
  execFileSync('zip', ['-qj', f('nested.zip'), f('ok.zip')]);
  await assert.rejects(st('nested.zip'), (e) => e.code === 'ZIP_ENTRY_TYPE');
  writeFileSync(f('page.html'), '<script>x</script>'); execFileSync('zip', ['-qj', f('html.zip'), f('page.html')]);
  await assert.rejects(st('html.zip'), (e) => e.code === 'ZIP_ENTRY_TYPE');
});

test('V3 issue 6: a corrupt / truncated / scripted PDF is refused', async () => {
  writeFileSync(f('fake.pdf'), '%PDF-1.7\nthis is not a pdf\n%%EOF\n');
  await assert.rejects(st('fake.pdf'), (e) => e.code === 'PDF_INVALID');
  writeFileSync(f('cut.pdf'), '%PDF-1.7\n1 0 obj\n<<>>\n');
  await assert.rejects(st('cut.pdf'), (e) => e.code === 'PDF_INVALID');
  writeFileSync(f('js.pdf'), minimalPdf('/OpenAction << /S /JavaScript /JS (app.alert(1)) >>'));
  await assert.rejects(st('js.pdf'), (e) => e.code === 'PDF_ACTIVE_CONTENT');
  writeFileSync(f('enc.pdf'), minimalPdf('', true));
  await assert.rejects(st('enc.pdf'), (e) => e.code === 'PDF_ENCRYPTED' || e.code === 'PDF_INVALID');
});

test('V3 V-11 / V-12: SVG is not deliverable; the extension must match the content; symlinks and outside paths refused', async () => {
  writeFileSync(f('card.svg'), '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>');
  await assert.rejects(st('card.svg'), (e) => e.code === 'SVG_NOT_DELIVERABLE');
  writeFileSync(f('card.png'), readFileSync(f('card.svg')));
  await assert.rejects(st('card.png'), (e) => e.code === 'SVG_NOT_DELIVERABLE');
  writeFileSync(f('photo.pdf'), buf('good.png'));
  await assert.rejects(st('photo.pdf'), (e) => e.code === 'EXTENSION_MISMATCH');
  symlinkSync('/etc/hostname', f('link.txt'));
  await assert.rejects(st('link.txt'), (e) => e.code === 'PATH_NOT_ALLOWED');
  await assert.rejects(stage({ path: '/etc/hostname', name: 'h.txt', roots, store, tmpDir: tmpd }), (e) => e.code === 'PATH_NOT_ALLOWED');
  writeFileSync(f('bin.txt'), Buffer.from([0x41, 0x00, 0x42]));
  await assert.rejects(st('bin.txt'), (e) => e.code === 'TEXT_INVALID');
});

test('the gate error type is stable', () => { assert.ok(new GateRefused('X', 'y') instanceof Error); });

// ---- P4 independent review: regression tests ---------------------------------------------------------------------------------
import { crc32 } from 'node:zlib';
const chunk = (type, data = Buffer.alloc(0)) => { const len = Buffer.alloc(4); len.writeUInt32BE(data.length); const td = Buffer.concat([Buffer.from(type, 'latin1'), data]);
  const c = Buffer.alloc(4); c.writeUInt32BE(crc32(td) >>> 0); return Buffer.concat([len, td, c]); };
/** insert a chunk right after IHDR (8-byte signature + 25-byte IHDR chunk) */
const withChunk = (png, type, data) => Buffer.concat([png.subarray(0, 33), chunk(type, data), png.subarray(33)]);

test('review H1: APNG / gAMA / iCCP / trailing-data candidates are never delivered as sent: the sealed copy is canonical', async () => {
  const g = Buffer.alloc(4); g.writeUInt32BE(10000);                                    // gamma 0.1: recolours the whole image in browsers
  const ac = Buffer.alloc(8); ac.writeUInt32BE(2, 0);                                   // acTL: 2 frames (APNG)
  const evil = Buffer.concat([withChunk(withChunk(buf('good.png'), 'gAMA', g), 'acTL', ac), Buffer.from('<html><script>x</script></html>')]);
  const r = await gate({ original: buf('orig.png'), candidate: evil, masks: MASK, asset });
  assert.equal(r.pass, true);                                                           // same checked pixels as good.png ...
  assert.notEqual(r.canonical_sha256, r.candidate_sha256);                              // ... but what is sealed is NOT the sent file
  for (const bad of ['gAMA', 'acTL', 'iCCP', 'tEXt', 'eXIf', '<html']) assert.equal(r.canonical.includes(Buffer.from(bad, 'latin1')), false, bad);
  assert.deepEqual((await decode(r.canonical)).rgba, (await decode(buf('good.png'))).rgba);
  assert.equal(JSON.stringify(r).includes('canonical"'), false);                         // the bytes never travel in a JSON reply
  const s1 = await st('good.png'); writeFileSync(f('evil.png'), evil); const s2 = await st('evil.png');
  assert.equal(s1.sha256, s2.sha256);                                                   // staging an image also re-encodes it
});

test('review H3: a ZIP that lies about its sizes, or carries data after its end record, is refused', async () => {
  writeFileSync(f('zeros2.bin'), Buffer.alloc(3 * 1024 * 1024)); execFileSync('zip', ['-qj', f('lie.zip'), f('zeros2.bin')]);
  const z = Buffer.from(readFileSync(f('lie.zip')));
  const cd = z.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02])); z.writeUInt32LE(1000, cd + 24); z.writeUInt32LE(1000, 22);   // central + local "size"
  writeFileSync(f('lie2.zip'), z);
  await assert.rejects(st('lie2.zip'), (e) => e.code === 'ZIP_INCONSISTENT' || e.code === 'ZIP_BOMB' || e.code === 'ZIP_CORRUPT');
  writeFileSync(f('tail.zip'), Buffer.concat([readFileSync(f('ok.zip')), Buffer.from('<html>polyglot</html>')]));
  await assert.rejects(st('tail.zip'), (e) => e.code === 'ZIP_INVALID');
});

test('review H2: a PDF is delivered as a re-rendered copy (no script survives); document JavaScript is refused', async () => {
  writeFileSync(f('plain.pdf'), minimalPdf());
  const m = await st('plain.pdf'); assert.equal(m.rerendered, true); assert.notEqual(m.sha256, m.source_sha256);
  assert.match(readSealed(store, m.sha256, '.pdf').subarray(0, 5).toString('latin1'), /^%PDF-/);
  // escaped names (/J#53) slip past a keyword scan: the re-render is the control
  writeFileSync(f('esc.pdf'), minimalPdf('/OpenAction << /S /Java#53cript /J#53 (app.alert(1)) >>'));
  const e = await st('esc.pdf').catch((x) => x);
  if (!(e instanceof Error)) assert.equal(readSealed(store, e.sha256, '.pdf').includes(Buffer.from('alert')), false);
  else assert.match(e.code, /^PDF_/);
});

test('review M1 / L: a FIFO never blocks staging; CSV formula cells and RTL-override names are handled', async () => {
  execFileSync('mkfifo', [f('pipe.png')]);
  const t0 = Date.now();
  await assert.rejects(stage({ path: f('pipe.png'), name: 'pipe.png', roots, store, tmpDir: tmpd }), (e) => e.code === 'NOT_A_FILE');
  assert.ok(Date.now() - t0 < 2000);
  writeFileSync(f('inj.csv'), 'item,price\n=HYPERLINK("http://x"),1\n');
  await assert.rejects(st('inj.csv'), (e) => e.code === 'CSV_FORMULA');
  writeFileSync(f('neg.csv'), 'item,delta\nديزل,-0.25\n'); assert.equal((await st('neg.csv')).kind, 'csv');   // negative numbers are fine
  writeFileSync(f('rtl.csv'), 'a\n1\n'); const m = await stage({ path: f('rtl.csv'), name: 'invoice‮txt.csv', roots, store, tmpDir: tmpd });
  assert.equal(/[‪-‮]/.test(m.name), false);
});

test('review (CI): the restrictive ImageMagick policy is in force on this runner: vector / script / remote coders are refused, PNG still decodes', () => {
  const { spawnSync } = require_('node:child_process');
  const policyDir = join(new URL('../lib/magick-policy', import.meta.url).pathname);
  const env = { PATH: '/usr/bin:/bin', MAGICK_CONFIGURE_PATH: policyDir, HOME: '/nonexistent' };
  const run = (input, args) => spawnSync('convert', args, { input, env, encoding: 'buffer', timeout: 20000 });
  const png = spawnSync('convert', ['-size', '2x2', 'xc:red', 'png:-'], { encoding: 'buffer', timeout: 20000 });   // fixture: unrestricted
  assert.equal(png.status, 0);
  const dec = run(png.stdout, ['png:-', '-depth', '8', 'rgba:-']);                                                  // the gate's own decode form
  assert.equal(dec.status, 0, 'a PNG must still decode under the policy'); assert.equal(dec.stdout.length, 16);
  assert.notEqual(run(Buffer.alloc(0), ['-size', '2x2', 'xc:red', 'png:-']).status, 0, 'xc: (a generator coder) is outside the allowlist');
  for (const [name, input, coder] of [['SVG', '<svg xmlns="http://www.w3.org/2000/svg" width="2" height="2"/>', 'svg:-'],
    ['MVG', 'push graphic-context\nviewbox 0 0 2 2\nfill red\nrectangle 0,0 2,2\npop graphic-context\n', 'mvg:-'],
    ['MSL', '<?xml version="1.0"?><image><read filename="xc:red"/></image>', 'msl:-'],
    ['URL', 'http://127.0.0.1:9/x.png', 'url:http://127.0.0.1:9/x.png'], ['PDF', '%PDF-1.4\n', 'pdf:-'], ['PS', '%!PS\n', 'ps:-'],
    ['EPHEMERAL', 'x', 'ephemeral:/etc/passwd'], ['TEXT-from-file', 'x', '@/etc/passwd']]) {
    const r = run(Buffer.from(input), [coder, 'png:-']);
    assert.notEqual(r.status, 0, `${name}: the policy must refuse this coder`);
    assert.equal(r.stdout.length === 0 || !r.stdout.subarray(0, 4).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47])), true, `${name}: no image may come out`);
  }
});

// ---- second independent review: ZIP layout and names ------------------------------------------------------------------------
test('second review: Windows-equivalent names, macro types and duplicates under NFC are refused; the zip tool\'s own archives still pass', async () => {
  writeFileSync(f('one.txt'), 'a');
  for (const [nm, code] of [['a.exe   ', 'ZIP_ENTRY_TYPE'], ['m.docm  ', 'ZIP_ENTRY_TYPE'], ['x.pif   ', 'ZIP_ENTRY_TYPE'], ['run.exe.', 'ZIP_ENTRY_TYPE']]) {
    const z = Buffer.from(readFileSync(f('ok.zip'))); // rename the first entry in place (same length) in both headers
    const first = Buffer.from('good.png'); const repl = Buffer.from(nm);
    assert.equal(repl.length, first.length);
    let i = -1; while ((i = z.indexOf(first, i + 1)) >= 0) repl.copy(z, i);
    assert.throws(() => inspectZip(z), (e) => e.code === code || e.code === 'ZIP_BAD_NAME', nm);
  }
  assert.equal(inspectZip(readFileSync(f('ok.zip'))).entries, 2);                       // the legitimate archive is unaffected
});

test('second review: hidden bytes between the entries and the central directory, and stored entries with a data descriptor, are refused', () => {
  const z = readFileSync(f('ok.zip')); const eocd = z.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06])); const cdOff = z.readUInt32LE(eocd + 16);
  const junk = Buffer.from('<hidden>');
  const padded = Buffer.concat([z.subarray(0, cdOff), junk, z.subarray(cdOff)]); padded.writeUInt32LE(cdOff + junk.length, eocd + junk.length + 16);
  // central entries' local offsets are unchanged (they all precede the junk), so only the tiling check can see it
  assert.throws(() => inspectZip(padded), (e) => e.code === 'ZIP_INCONSISTENT');
  // a STORED entry flagged with a data descriptor (the "two archives in one" trick)
  const name = Buffer.from('a.txt'); const data = Buffer.from('hello'); const crc = require_('node:zlib').crc32?.(data) ?? 0;
  const lh = Buffer.alloc(30); lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(0x8, 6); lh.writeUInt16LE(0, 8); lh.writeUInt16LE(name.length, 26);
  const dd = Buffer.alloc(16); dd.writeUInt32LE(0x08074b50, 0); dd.writeUInt32LE(crc, 4); dd.writeUInt32LE(data.length, 8); dd.writeUInt32LE(data.length, 12);
  const local = Buffer.concat([lh, name, data, dd]);
  const ch = Buffer.alloc(46); ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(0x8, 8); ch.writeUInt16LE(0, 10);
  ch.writeUInt32LE(crc, 16); ch.writeUInt32LE(data.length, 20); ch.writeUInt32LE(data.length, 24); ch.writeUInt16LE(name.length, 28); ch.writeUInt32LE(0, 42);
  const cd = Buffer.concat([ch, name]); const end = Buffer.alloc(22); end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(1, 8); end.writeUInt16LE(1, 10); end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(local.length, 16);
  assert.throws(() => inspectZip(Buffer.concat([local, cd, end])), (e) => e.code === 'ZIP_INCONSISTENT' && /stored entries/.test(e.message));
});

test('second review: the sealed store enforces its byte quota and sweeps only stale temp files, never sealed content', () => {
  const d = mkdtempSync(join(tmpdir(), 'hq-quota-')); const s1 = join(d, 'store');
  const a = seal(s1, Buffer.from('first-attachment'), '.png', { quotaBytes: 40 });
  assert.throws(() => seal(s1, Buffer.from('second-attachment-that-is-longer'), '.png', { quotaBytes: 40 }), (e) => e.code === 'STORE_FULL');
  assert.equal(seal(s1, Buffer.from('first-attachment'), '.png', { quotaBytes: 40 }).sha256, a.sha256);       // an existing file is still served
  writeFileSync(join(s1, '.tmp-old'), 'x'); utimesSync(join(s1, '.tmp-old'), new Date(0), new Date(0));
  writeFileSync(join(s1, '.tmp-new'), 'x');
  const r = sweepStore(s1);
  assert.equal(r.removed, 1); assert.equal(existsSync(join(s1, '.tmp-old')), false); assert.equal(existsSync(join(s1, '.tmp-new')), true); assert.equal(existsSync(a.path), true);
});
