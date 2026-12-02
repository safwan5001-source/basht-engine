// BASHT app files (B7, CONTRACT §1 and §2.3): what an uploaded document IS (by its bytes, never by its name or declared type) and how
// much of it the engine will read (the pre-check), as the closed `Extract` shape. Pure helpers over a file path; no network, no
// child process, no logging. A PDF is NOT parsed here (owner decision, 2026-12-02: no untrusted document is analysed outside the
// confined extractor): it is only recognised by its magic bytes; its pages, text layer and text come from the extractor (tools/office),
// which refuses to open anything unless the required isolation is proven.
import fs from "node:fs";
import { KINDS, OFFICE_KINDS } from "./files-store.js";

/** The engine's caps (OpenClaw 2026.11.10: DEFAULT_INPUT_FILE_MAX_CHARS, INBOUND_FILE_EXTRACTION_DEFAULT_MAX_PAGES). */
export const ENGINE_MAX_CHARS = 60_000;
/** The engine's text counting is generous (lab L3): from this many characters on, a text MAY be cut. */
export const TEXT_WARN_CHARS = 55_000;
export const WARNING_CODES = Object.freeze(["text_truncated", "pages_truncated", "rows_truncated", "sheets_truncated", "scanned_unreadable", "scanned_images_only",
  "ocr_used", "not_utf8_text", "formulas_uncached", "hidden_content", "external_links_ignored", "dde_neutralised",
  // review fix (B7): a text document saved as UTF-16 (BOM) or Windows-1256 (Excel's Arabic CSV) is accepted and sent to the engine
  // re-encoded as UTF-8 (the original bytes are kept for download); not a loss of coverage
  "transcoded"]);
const ZIP_MAX_ENTRIES = 5000; // CONTRACT §1 (the extractor applies the full zip limits)
const OLE_MAGIC = Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
const utf16 = (s) => Buffer.from(s, "utf16le");

const refuse = (code) => ({ error: code });

/** The bytes of a file this module was given (a store-owned path; read once, O_NOFOLLOW). */
export function readAll(file) {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
  try { return fs.readFileSync(fd); } finally { fs.closeSync(fd); }
}

/**
 * The text of a text document and how it was encoded: a BOM decides (UTF-8, UTF-16LE/BE); else strict UTF-8; else Windows-1256 when
 * the result is plausible Arabic text (most non-ASCII characters Arabic letters, no control characters); else {error:"unsupported_type"}.
 * NUL bytes (outside UTF-16) are binary. Returns {text, encoding, transcoded}.
 */
export function decodeText(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  if (b.length >= 2 && b[0] === 0xff && b[1] === 0xfe) return utf16Text(b.subarray(2), "utf-16le");
  if (b.length >= 2 && b[0] === 0xfe && b[1] === 0xff) return utf16Text(b.subarray(2), "utf-16be");
  if (b.includes(0)) return refuse("unsupported_type");
  try { return { text: new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(b), encoding: "utf-8", transcoded: false }; } catch { /* not UTF-8 */ }
  let t;
  try { t = new TextDecoder("windows-1256", { fatal: true }).decode(b); } catch { return refuse("unsupported_type"); }
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u0080-\u009f]/.test(t)) return refuse("unsupported_type");
  const nonAscii = [...t].filter((c) => c.charCodeAt(0) > 0x7f);
  const arabic = nonAscii.filter((c) => /[\u0600-\u06ff]/.test(c)).length;
  if (!arabic || arabic / nonAscii.length < 0.6) return refuse("unsupported_type");
  return { text: t, encoding: "windows-1256", transcoded: true };
}
function utf16Text(body, enc) {
  if (body.length % 2) return refuse("unsupported_type");
  let t;
  try { t = new TextDecoder(enc, { fatal: true }).decode(body); } catch { return refuse("unsupported_type"); }
  if (t.includes("\u0000")) return refuse("unsupported_type");
  return { text: t, encoding: enc, transcoded: true };
}
/** The bytes a native text document is SENT to the engine as: UTF-8 (transcoded when needed; the stored original is never changed). */
export function textForSend(buf) {
  const d = decodeText(buf);
  if (d.error) return d;
  return { buf: d.transcoded ? Buffer.from(d.text, "utf8") : buf, transcoded: d.transcoded };
}

/** Names in a zip's central directory (bounded), or null when there is none to read. Never decompresses anything. */
export function zipNames(buf) {
  const min = Math.max(0, buf.length - 65_557);
  let eocd = -1;
  for (let i = buf.length - 22; i >= min; i--) if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) return null;
  const entries = buf.readUInt16LE(eocd + 10);
  const size = buf.readUInt32LE(eocd + 12);
  const off = buf.readUInt32LE(eocd + 16);
  if (entries > ZIP_MAX_ENTRIES || off + size > eocd) return entries > ZIP_MAX_ENTRIES ? { tooMany: true, names: [] } : null;
  const names = [];
  let at = off;
  for (let n = 0; n < entries; n++) {
    if (at + 46 > buf.length || buf.readUInt32LE(at) !== 0x02014b50) return null;
    const nl = buf.readUInt16LE(at + 28); const xl = buf.readUInt16LE(at + 30); const cl = buf.readUInt16LE(at + 32);
    if (at + 46 + nl > buf.length) return null;
    names.push(buf.subarray(at + 46, at + 46 + nl).toString("latin1"));
    at += 46 + nl + xl + cl;
  }
  return { names };
}

const HTML_RE = /^\s*(?:<!doctype\s+html|<html[\s>]|<head[\s>]|<body[\s>]|<script[\s>]|<svg[\s>]|<\?xml[^>]*>\s*(?:<!--[\s\S]*?-->\s*)*<svg[\s>])/i;

/**
 * What a document IS, from its bytes: { kind } (one of KINDS) or { error } from the closed list (unsupported_type, macro_rejected,
 * encrypted, corrupt, empty). `hint` (optional, from the caller: txt | md | csv | json | pdf | docx | xlsx | pptx | xls) only chooses
 * among kinds the bytes cannot tell apart (txt / md / csv) and must AGREE with the bytes otherwise.
 */
export function sniffKind(buf, hint = null) {
  if (!buf.length) return refuse("empty");
  if (hint !== null && !Object.hasOwn(KINDS, hint)) return refuse("unsupported_type");
  const at = (s) => buf.subarray(0, s.length).equals(Buffer.from(s, "latin1"));
  const agree = (kind) => (hint === null || hint === kind ? { kind } : refuse("unsupported_type"));
  if (at("%PDF-")) return agree("pdf");
  if (at("PK\x03\x04")) {
    const z = zipNames(buf);
    if (!z) return refuse("corrupt");
    if (z.tooMany) return refuse("unsafe");
    const has = (n) => z.names.includes(n);
    if (z.names.some((n) => /(^|\/)vbaProject\.bin$/i.test(n) || /(^|\/)activeX\//i.test(n) || /\.bin$/i.test(n) && /(^|\/)(?:embeddings|activeX)\//i.test(n))) return refuse("macro_rejected");
    if (z.names.some((n) => n.includes("..") || n.startsWith("/") || n.includes("\\"))) return refuse("unsafe");
    if (has("word/document.xml")) return agree("docx");
    if (has("xl/workbook.xml")) return agree("xlsx");
    if (has("ppt/presentation.xml")) return agree("pptx");
    return refuse("unsupported_type"); // a plain archive, xlsb, odf, …
  }
  if (buf.length >= 8 && buf.subarray(0, 8).equals(OLE_MAGIC)) {
    if (buf.includes(utf16("EncryptedPackage"))) return refuse("encrypted"); // a password-protected OOXML file
    if (buf.includes(utf16("_VBA_PROJECT")) || buf.includes(utf16("Macros"))) return refuse("macro_rejected");
    if (buf.includes(utf16("Workbook")) || buf.includes(utf16("Book"))) return agree("xls");
    return refuse("unsupported_type"); // doc, ppt, msg, … (never, CONTRACT §1)
  }
  // text: UTF-8, or UTF-16 with a BOM, or plausible Windows-1256 Arabic (decodeText); NUL bytes elsewhere = a binary renamed .txt;
  // not markup the contract refuses (html, svg), not rtf
  const dec = decodeText(buf);
  if (dec.error) return dec;
  const head = dec.text.slice(0, 4096).replace(/^\ufeff/, "");
  if (HTML_RE.test(head) || head.startsWith("{\\rtf")) return refuse("unsupported_type");
  if (hint === "pdf" || (hint !== null && OFFICE_KINDS.includes(hint))) return refuse("unsupported_type");
  if (hint === "json") return { kind: "json" };
  if (hint) return { kind: hint };
  // no hint: well-formed JSON (an object or an array) is json, anything else is plain text
  if (/^\s*[[{]/.test(head)) { try { JSON.parse(dec.text.replace(/^\ufeff/, "")); return { kind: "json" }; } catch { /* text */ } }
  return { kind: "txt" };
}

/** Keep only the closed Extract fields with the right types (anything an extractor adds beyond the contract is dropped). */
export function cleanExtract(raw, kind) {
  const r = raw && typeof raw === "object" ? raw : {};
  const nat = (v) => (Number.isSafeInteger(v) && v >= 0 ? v : undefined);
  const warnings = [...new Set((Array.isArray(r.warnings) ? r.warnings : []).map((w) => (typeof w === "string" ? w : w?.code)).filter((c) => WARNING_CODES.includes(c)))];
  const out = { kind, truncated: r.truncated === true || warnings.some((w) => /_truncated$/.test(w)), warnings };
  for (const k of ["pages", "pagesRead", "chars", "charsRead", "sheets", "rows", "slides"]) { const v = nat(r[k]); if (v !== undefined) out[k] = v; }
  if (["full", "partial", "none"].includes(r.textLayer)) out.textLayer = r.textLayer;
  if (typeof r.nextCursor === "string" && /^[A-Za-z0-9_.:-]{1,200}$/.test(r.nextCursor)) out.nextCursor = r.nextCursor;
  return out;
}

/**
 * The text pre-check (txt/md/csv/json): encoding (decodeText), character count, JSON well-formedness. Returns {extract} or {error}.
 * A JSON hint that does not parse is refused (corrupt); UTF-16 / Windows-1256 text is accepted with `transcoded`; anything else that
 * is not UTF-8 is refused (unsupported_type).
 */
export function precheckText(buf, kind) {
  const d = decodeText(buf);
  if (d.error) return d;
  const text = d.text;
  if (kind === "json") { try { JSON.parse(text.replace(/^\ufeff/, "")); } catch { return refuse("corrupt"); } }
  const chars = text.length;
  const warnings = [];
  if (d.transcoded) warnings.push("transcoded");
  if (chars >= TEXT_WARN_CHARS) warnings.push("text_truncated");
  return { extract: cleanExtract({ warnings, chars, charsRead: Math.min(chars, ENGINE_MAX_CHARS) }, kind) };
}
