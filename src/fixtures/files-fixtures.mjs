// B7 test fixtures, built at run time (no binary fixtures in the repo): a minimal multi-page PDF, a stored (uncompressed) zip with
// chosen entry names (OOXML shapes, macro parts, plain archives), and an OLE-headed blob carrying chosen stream names.
import zlib from "node:zlib";

const crcTable = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
const crc32 = (buf) => (typeof zlib.crc32 === "function" ? zlib.crc32(buf) : (() => { let c = 0xffffffff; for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; })());

/** A valid PDF: one page per entry of `pages`; "" = a page with no text at all (what a scan looks like to a text extractor). */
export function makePdf(pages) {
  const objs = [];
  const add = (s) => { objs.push(s); return objs.length; };
  const catalog = add(null); const tree = add(null); const font = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
  const kids = [];
  for (const text of pages) {
    const ops = text ? text.split("\n").map((l, i) => `BT /F1 10 Tf 40 ${780 - i * 12} Td (${l.replace(/[\\()]/g, (c) => `\\${c}`)}) Tj ET`).join("\n") : "";
    const content = add(`<< /Length ${Buffer.byteLength(ops)} >>\nstream\n${ops}\nendstream`);
    kids.push(add(`<< /Type /Page /Parent ${tree} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 ${font} 0 R >> >> /Contents ${content} 0 R >>`));
  }
  objs[catalog - 1] = `<< /Type /Catalog /Pages ${tree} 0 R >>`;
  objs[tree - 1] = `<< /Type /Pages /Kids [${kids.map((k) => `${k} 0 R`).join(" ")}] /Count ${kids.length} >>`;
  let out = "%PDF-1.4\n";
  const offs = [];
  objs.forEach((o, i) => { offs.push(Buffer.byteLength(out)); out += `${i + 1} 0 obj\n${o}\nendobj\n`; });
  const xref = Buffer.byteLength(out);
  out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n${offs.map((o) => `${String(o).padStart(10, "0")} 00000 n \n`).join("")}`;
  out += `trailer\n<< /Size ${objs.length + 1} /Root ${catalog} 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  return Buffer.from(out, "latin1");
}

/** A stored zip of {name: content}. */
export function makeZip(entries) {
  const locals = []; const central = []; let off = 0;
  for (const [name, content] of Object.entries(entries)) {
    const n = Buffer.from(name, "latin1"); const data = Buffer.from(content);
    const crc = crc32(data);
    const lh = Buffer.alloc(30); lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt32LE(crc, 14); lh.writeUInt32LE(data.length, 18); lh.writeUInt32LE(data.length, 22); lh.writeUInt16LE(n.length, 26);
    const ch = Buffer.alloc(46); ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt32LE(crc, 16); ch.writeUInt32LE(data.length, 20); ch.writeUInt32LE(data.length, 24); ch.writeUInt16LE(n.length, 28); ch.writeUInt32LE(off, 42);
    locals.push(lh, n, data); central.push(ch, n);
    off += 30 + n.length + data.length;
  }
  const cd = Buffer.concat(central);
  const eocd = Buffer.alloc(22); eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(Object.keys(entries).length, 8); eocd.writeUInt16LE(Object.keys(entries).length, 10); eocd.writeUInt32LE(cd.length, 12); eocd.writeUInt32LE(off, 16);
  return Buffer.concat([...locals, cd, eocd]);
}
export const docx = (extra = {}) => makeZip({ "[Content_Types].xml": "<Types/>", "word/document.xml": "<w:document/>", ...extra });
export const xlsx = (extra = {}) => makeZip({ "[Content_Types].xml": "<Types/>", "xl/workbook.xml": "<workbook/>", ...extra });
export const pptx = (extra = {}) => makeZip({ "[Content_Types].xml": "<Types/>", "ppt/presentation.xml": "<p:presentation/>", ...extra });

/** An OLE (compound file) header followed by UTF-16LE stream names: enough for the byte sniff (the extractor parses for real). */
export function makeOle(streams) {
  const head = Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
  return Buffer.concat([head, Buffer.alloc(504), ...streams.map((s) => Buffer.concat([Buffer.from(s, "utf16le"), Buffer.alloc(64 - Buffer.byteLength(s, "utf16le"))]))]);
}
