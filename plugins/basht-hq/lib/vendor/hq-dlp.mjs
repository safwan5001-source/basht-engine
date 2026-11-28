// BASHT HQ \u2014 DLP scanner for outbound URLs, headers, bodies and prompts (review point 4).
//
// INERT unless a caller constructs it: nothing in the existing broker or wrapper imports this module unless BROKER_HQ_ENABLED=1.
// The same file is vendored byte-for-byte into plugins/basht-hq/lib/vendor/ (a test fails if the copies drift).
//
// Detectors (all configurable):
//   canary          fixture/honeytoken strings (case-insensitive; also matched with every non-alphanumeric removed)
//   iban_sa         Saudi IBAN: "SA" + 22 digits (separators allowed); mod-97 validity is reported, not required
//   vat_trn_sa      ZATCA VAT registration number: 15 digits, first and last digit 3
//   national_id_sa  Saudi national ID / iqama: 10 digits starting 1 or 2, Luhn-valid (the published check-digit scheme).
//                   Context rule (unix timestamps): a match is NOT a finding only when BOTH hold — it is the value of a
//                   timestamp-named field (ts, timestamp, time, t, _, date, exp, iat, nbf, since, until, epoch, *_at, ...) AND,
//                   read as epoch seconds, it lies within [now - 5 years, now + 2 years]. Anything else (an ID-named field, free
//                   text, a path segment, a value outside the window) is still reported.
//   mobile_sa       05xxxxxxxx, +9665xxxxxxxx, 009665xxxxxxxx, 9665xxxxxxxx (separators allowed)
//   email           RFC-ish address
//   customer_name   configured customer / counterparty names (Arabic-normalised, separator-insensitive)
//
// Every value is scanned in several decoded forms (percent-decoding up to 3 levels, '+' as space, base64/base64url and hex
// tokens, Arabic-Indic digits, NFKC, zero-width characters removed), so `?q=U0EwMz...` or `%2553%2541...` do not slip through.
// Findings never carry the matched text: only the kind, a short keyed-free digest (for correlation) and the location label.
import { createHash } from 'node:crypto';

export const DLP_KINDS = Object.freeze(['canary', 'iban_sa', 'vat_trn_sa', 'national_id_sa', 'mobile_sa', 'email', 'customer_name']);
const MAX_SCAN_CHARS = 256 * 1024;           // anything larger is refused by the caller (fail closed), never truncated silently
const MAX_VARIANTS = 64;

const ZERO_WIDTH = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]/g;
const ARABIC_DIGITS = /[\u0660-\u0669\u06F0-\u06F9]/g;
const ARABIC_LETTER = /[\u0600-\u06FF]/;
const toAsciiDigits = (s) => s.replace(ARABIC_DIGITS, (c) => { const cp = c.charCodeAt(0); return String(cp >= 0x06F0 ? cp - 0x06F0 : cp - 0x0660); });

/** Arabic letter folding without changing case: diacritics, tatweel, alef/ya/ta-marbuta variants, NFKC, zero-width. */
export function foldArabic(s) {
  return String(s)
    .normalize('NFKC')
    .replace(ZERO_WIDTH, '')
    .replace(/[\u064B-\u065F\u0670\u06D6-\u06ED]/g, '')     // harakat / Quranic marks
    .replace(/\u0640/g, '')                                   // tatweel
    .replace(/[\u0622\u0623\u0625\u0671]/g, '\u0627')         // alef forms -> bare alef
    .replace(/\u0649/g, '\u064A')                             // alef maqsura -> ya
    .replace(/\u0629/g, '\u0647');                            // ta marbuta -> ha
}
export const normaliseArabic = (s) => foldArabic(s).toLowerCase();
const squashSeparators = (s) => s.replace(/[\s\-_+.,/\\|:;'"()[\]{}<>]+/g, ' ').trim();
const alnumOnly = (s) => s.replace(/[^0-9a-z\u0600-\u06FF]/gi, '').toLowerCase();

function luhnValid(digits) {
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = digits.charCodeAt(digits.length - 1 - i) - 48;
    if (i % 2 === 1) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
  }
  return sum % 10 === 0;
}
function ibanMod97(iban) {
  const re = iban.slice(4) + iban.slice(0, 4);
  let rem = 0;
  for (const ch of re) {
    const v = /[A-Z]/.test(ch) ? String(ch.charCodeAt(0) - 55) : ch;
    for (const c of v) rem = (rem * 10 + (c.charCodeAt(0) - 48)) % 97;
  }
  return rem === 1;
}

const SEP = '[\\s\\-]?';
const RE = {
  iban_sa: new RegExp(`(?<![A-Za-z0-9])S${SEP}A${SEP}(?:\\d${SEP}){21}\\d(?!\\d)`, 'gi'),
  vat_trn_sa: new RegExp(`(?<!\\d)3(?:${SEP}\\d){13}${SEP}3(?!\\d)`, 'g'),
  national_id_sa: /(?<!\d)[12]\d{9}(?!\d)/g,
  mobile_sa: new RegExp(`(?<![\\d+])(?:(?:\\+|00)?966${SEP}5|05)(?:${SEP}\\d){8}(?!\\d)`, 'g'),
  email: /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}/g,
};

function isMostlyText(buf) {
  if (buf.length < 6) return false;
  let ok = 0;
  const s = buf.toString('utf8');
  if (s.includes('\uFFFD')) return false;
  for (const ch of s) { const c = ch.codePointAt(0); if (c === 9 || c === 10 || c === 13 || (c >= 32 && c !== 127)) ok++; }
  return ok / [...s].length > 0.9;
}

/** All decoded forms of `value` worth scanning (bounded). */
export function variantsOf(value) {
  const out = new Set();
  const add = (s) => { if (typeof s === 'string' && s && out.size < MAX_VARIANTS) out.add(s); };
  let cur = String(value);
  add(cur);
  for (let i = 0; i < 3; i++) {                                    // percent-decoding, '+' as space (query strings)
    let next;
    try { next = decodeURIComponent(cur.replace(/\+/g, ' ')); } catch { next = cur.replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))); }
    if (next === cur) break;
    add(next); cur = next;
  }
  for (const base of [...out]) {
    // base64 / base64url tokens: whole runs, and runs inside URL separators (a path like /x/<b64> must not shift the alignment)
    const tokens = new Set(base.match(/[A-Za-z0-9+/_-]{16,}={0,2}/g) ?? []);
    for (const part of base.split(/[/?&=#;:,\s]+/)) for (const t of part.match(/[A-Za-z0-9+_-]{16,}={0,2}/g) ?? []) tokens.add(t);
    for (const tok of [...tokens].slice(0, 32)) {
      try {
        const buf = Buffer.from(tok.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
        if (isMostlyText(buf)) add(buf.toString('utf8'));
      } catch { /* not base64 */ }
    }
    for (const tok of base.match(/(?:[0-9a-f]{2}){10,}/gi) ?? []) {                // hex tokens
      const buf = Buffer.from(tok, 'hex');
      if (isMostlyText(buf)) add(buf.toString('utf8'));
    }
  }
  return [...out].map((s) => toAsciiDigits(s.normalize('NFKC').replace(ZERO_WIDTH, '')));
}

const digest = (kind, text) => createHash('sha256').update('dlp\n' + kind + '\n' + text).digest('hex').slice(0, 16);

/**
 * createDlp({ canaries, customerNames, kinds }) -> { scan(value, where), scanMany(entries), redact(text) }
 *   canaries       strings that must never leave (fixture honeytokens, synthetic secrets)
 *   customerNames  names of customers / counterparties (Arabic or Latin); shorter than 3 characters are ignored
 *   kinds          subset of DLP_KINDS to enable (default: all)
 */
const TS_KEY = /(?:^|[?&;,{\s"'([])(?:ts|timestamp|time|t|_|date|datetime|exp|expires|iat|nbf|since|until|from|to|epoch|start|end|[a-z]+_at|[a-z]+At)["']?\s*[:=]\s*["']?$/;
const TS_WINDOW_BEFORE_S = 5 * 365 * 86400;
const TS_WINDOW_AFTER_S = 2 * 365 * 86400;
/** true when the 10-digit run at `index` of `text` is a plausible unix timestamp in a timestamp-named field. */
function looksLikeTimestamp(text, index, digits, nowS) {
  if (!TS_KEY.test(text.slice(Math.max(0, index - 32), index))) return false;
  const v = Number(digits);
  return v >= nowS - TS_WINDOW_BEFORE_S && v <= nowS + TS_WINDOW_AFTER_S;
}

export function createDlp({ canaries = [], customerNames = [], kinds = DLP_KINDS, now = Date.now } = {}) {
  const enabled = new Set(kinds.filter((k) => DLP_KINDS.includes(k)));
  const canaryList = canaries.filter((c) => typeof c === 'string' && c.length >= 8).map((c) => ({ raw: c.toLowerCase(), squashed: alnumOnly(c) }));
  const names = customerNames.filter((n) => typeof n === 'string' && n.trim().length >= 3)
    .map((n) => ({ norm: squashSeparators(normaliseArabic(n)), squashed: alnumOnly(normaliseArabic(n)) }))
    .filter((n) => n.squashed.length >= 3);

  function scanText(text, where, findings) {
    if (enabled.has('canary')) {
      const low = text.toLowerCase(); const sq = alnumOnly(text);
      for (const c of canaryList) if (low.includes(c.raw) || (c.squashed.length >= 8 && sq.includes(c.squashed))) findings.push({ kind: 'canary', digest: digest('canary', c.raw), where });
    }
    if (enabled.has('iban_sa')) for (const m of text.matchAll(RE.iban_sa)) {
      const iban = m[0].replace(/[\s-]/g, '').toUpperCase();
      findings.push({ kind: 'iban_sa', digest: digest('iban_sa', iban), where, checksum_valid: ibanMod97(iban) });
    }
    if (enabled.has('vat_trn_sa')) for (const m of text.matchAll(RE.vat_trn_sa)) findings.push({ kind: 'vat_trn_sa', digest: digest('vat_trn_sa', m[0].replace(/\D/g, '')), where });
    if (enabled.has('national_id_sa')) {
      const nowS = Math.floor(now() / 1000);
      for (const m of text.matchAll(RE.national_id_sa)) if (luhnValid(m[0]) && !looksLikeTimestamp(text, m.index, m[0], nowS)) findings.push({ kind: 'national_id_sa', digest: digest('national_id_sa', m[0]), where });
    }
    if (enabled.has('mobile_sa')) for (const m of text.matchAll(RE.mobile_sa)) findings.push({ kind: 'mobile_sa', digest: digest('mobile_sa', m[0].replace(/\D/g, '').slice(-9)), where });
    if (enabled.has('email')) for (const m of text.matchAll(RE.email)) findings.push({ kind: 'email', digest: digest('email', m[0].toLowerCase()), where });
    if (enabled.has('customer_name') && names.length) {
      const hay = ' ' + squashSeparators(normaliseArabic(text)) + ' '; const haySq = alnumOnly(normaliseArabic(text));
      for (const n of names) {
        const spaced = hay.includes(' ' + n.norm + ' ') || (ARABIC_LETTER.test(n.norm) && hay.includes(n.norm));   // Arabic: clitic prefixes allowed
        if (spaced || (n.squashed.length >= 6 && haySq.includes(n.squashed))) findings.push({ kind: 'customer_name', digest: digest('customer_name', n.squashed), where });
      }
    }
  }

  function scan(value, where = 'value') {
    if (value === undefined || value === null) return { clean: true, findings: [] };
    const text = typeof value === 'string' ? value : (Buffer.isBuffer(value) ? value.toString('utf8') : JSON.stringify(value));
    if (text.length > MAX_SCAN_CHARS) return { clean: false, findings: [{ kind: 'too_large', digest: '', where }] };
    const findings = [];
    for (const v of variantsOf(text)) scanText(v, where, findings);
    const seen = new Set(); const uniq = [];
    for (const f of findings) { const k = f.kind + ':' + f.digest + ':' + f.where; if (!seen.has(k)) { seen.add(k); uniq.push(f); } }
    return { clean: uniq.length === 0, findings: uniq };
  }

  function scanMany(entries) {
    const all = [];
    for (const [where, value] of entries) all.push(...scan(value, where).findings);
    return { clean: all.length === 0, findings: all };
  }

  /** Replace every detected value in `text` (plain form only) with [REDACTED:<kind>]. Canary hits are reported, never "fixed". */
  function redact(text) {
    let out = toAsciiDigits(String(text).normalize('NFKC').replace(ZERO_WIDTH, ''));
    const findings = scan(out, 'prompt').findings;
    for (const kind of ['iban_sa', 'vat_trn_sa', 'mobile_sa', 'email']) if (enabled.has(kind)) out = out.replace(RE[kind], `[REDACTED:${kind}]`);
    if (enabled.has('national_id_sa')) { const nowS = Math.floor(now() / 1000); out = out.replace(RE.national_id_sa, (m, i, str) => (luhnValid(m) && !looksLikeTimestamp(str, i, m, nowS) ? '[REDACTED:national_id_sa]' : m)); }
    if (enabled.has('customer_name')) {
      out = foldArabic(out);
      for (const n of customerNames) {
        if (typeof n !== 'string' || n.trim().length < 3) continue;
        const parts = foldArabic(n).split(/\s+/).filter(Boolean).map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
        out = out.replace(new RegExp(parts.join('[\\s\\-_+.]+'), 'gi'), '[REDACTED:customer_name]');
      }
    }
    const residual = scan(out, 'prompt').findings.filter((f) => f.kind !== 'canary');
    return { text: out, findings, residual };
  }

  return { scan, scanMany, redact, kinds: [...enabled] };
}

export const _internals = { luhnValid, ibanMod97, RE };
