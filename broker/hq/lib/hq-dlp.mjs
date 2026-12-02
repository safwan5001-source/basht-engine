// BASHT HQ \u2014 DLP scanner for outbound URLs, headers, bodies and prompts (review point 4).
//
// INERT unless a caller constructs it: nothing in the existing broker or wrapper imports this module unless BROKER_HQ_ENABLED=1.
// The same file is vendored byte-for-byte into plugins/basht-hq/lib/vendor/ (a test fails if the copies drift).
//
// THIS IS DEFENCE IN DEPTH, NOT THE CONTROL (R4 M1, R5 M1/N5). The PRIMARY control is the per-agent host allowlist (hq-egress.mjs:
// every new agent is in allowlist mode by default; open-with-DLP is a time-boxed owner decision). Pattern DLP can never see free-text
// company data and can always be evaded by a determined encoder (R5: a digit shift, a hex integer, an ID inside the timestamp
// window are accepted residuals); it exists to catch careless or scripted exfiltration of structured identifiers and of planted
// canaries, and to make an attempt audited.
//
// Detectors (all configurable):
//   canary          fixture/honeytoken strings: case-insensitive, separator-insensitive, ROT13, reversed, leetspeak-folded and fuzzy
//                   (edit distance <= max(1, floor(len/8)) on the alphanumeric squash of short values)
//   iban_sa         Saudi IBAN: "SA" + 22 digits (separators allowed); mod-97 validity is reported, not required
//   vat_trn_sa      ZATCA VAT registration number: 15 digits, first and last digit 3
//   national_id_sa  Saudi national ID / iqama: 10 digits starting 1 or 2, Luhn-valid (the published check-digit scheme).
//                   Context rule (unix timestamps): a match is NOT a finding only when BOTH hold — it is the value of a
//                   timestamp-named field (ts, timestamp, time, t, _, date, exp, iat, nbf, since, until, epoch, *_at, ...) AND,
//                   read as epoch seconds, it lies within [now - 30 days, now + 1 day] (configurable `timestampWindowS`). Anything
//                   else (an ID-named field, free text, a path segment, a value outside the window) is still reported. (R2.2: the
//                   R2.1 window of [now - 5 y, now + 2 y] let an ID such as 170000000x through as `ts=`.)
//   mobile_sa       05xxxxxxxx, +9665xxxxxxxx, 009665xxxxxxxx, 9665xxxxxxxx (separators allowed)
//   email           RFC-ish address, also spelled out ("ali at example dot com", "ali [at] example (dot) com")
//   customer_name   configured customer / counterparty names (Arabic-normalised, separator-insensitive)
//
// Every value is scanned in several decoded forms, breadth-first up to `maxDepth` (4) layers of percent / base64 / base64url / hex /
// base32 decoding, with gzip / zlib payloads inflated (bounded) inside a base64 or hex layer (so base64-inside-base64, gzip+base64
// and %25-inside-base64 are seen), and each form is also scanned: NFKC-normalised, zero-width
// characters removed, EVERY Unicode decimal digit (\p{Nd}: Arabic-Indic, Devanagari, Bengali, fullwidth, ...) mapped to ASCII,
// separators between digits removed (`170-000-0008`, `1700.000008`, `17000=00001`), a single letter repeated between digits removed
// (`1x7x0x0...`), runs of 10+ English or Arabic digit WORDS turned into digits ("one seven zero ...", "واحد سبعة صفر ..."), and
// reversed. Canaries are also matched after folding Cyrillic / Greek homoglyphs to Latin (R2.3). Callers (hq-egress.mjs) also scan the
// concatenation of all query values / headers / body, so an identifier split across parameters is seen.
// Findings never carry the matched text: only the kind, a short keyed-free digest (for correlation) and the location label.
import { createHash } from 'node:crypto';
import { gunzipSync, inflateSync } from 'node:zlib';

export const DLP_KINDS = Object.freeze(['canary', 'iban_sa', 'vat_trn_sa', 'national_id_sa', 'mobile_sa', 'email', 'customer_name']);
const MAX_SCAN_CHARS = 256 * 1024;           // anything larger is refused by the caller (fail closed), never truncated silently
const MAX_VARIANTS = 256;
const MAX_DEPTH = 4;                         // decoding layers (percent / base64 / base64url / hex / base32), breadth first (R5 N07)
const MAX_INFLATE = 64 * 1024;               // gzip / zlib output cap per token
const FUZZY_MAX_CHARS = 2048;                // fuzzy canary matching runs on values up to this size (URLs, queries, headers)

const ZERO_WIDTH = /[\u00AD\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]/g;
const ND = /\p{Nd}/u;
const ND_G = /\p{Nd}/gu;
const ARABIC_LETTER = /[\u0600-\u06FF]/;
/** Value of a Unicode decimal digit: every \p{Nd} block is a contiguous, aligned run of 10 (asserted in the tests). */
function digitValue(ch) {
  const cp = ch.codePointAt(0);
  if (cp >= 48 && cp <= 57) return cp - 48;
  let k = 0;
  while (k < 60 && ND.test(String.fromCodePoint(cp - k - 1))) k++;
  return k % 10;
}
/** Every Unicode decimal digit (Nd) -> ASCII. */
export const toAsciiDigits = (s) => String(s).replace(ND_G, (c) => (c.length === 1 && c >= '0' && c <= '9' ? c : String(digitValue(c))));
const DIGIT_SEP = /(?<=\d)[\s\u00A0\-\u2010-\u2015\u2212._,/\\|:;'"()+*#~=]+(?=\d)/g;
/** Separators between digits removed: `170-000-0008` / `1700.000008` / `1 7 0 0` -> one digit run. */
export const stripDigitSeparators = (s) => s.replace(DIGIT_SEP, '');
const reverse = (s) => [...s].reverse().join('');
/** `1x7x0x0x0x0x0x0x0x1` -> digits: ONE letter, the same letter each time, between single digits, 10+ digits (R5 N03). */
const INTERLEAVED = /(?<![0-9A-Za-z])\d(?:([A-Za-z])\d)(?:\1\d){8,}(?![0-9A-Za-z])/g;
const deinterleave = (s) => s.replace(INTERLEAVED, (m) => m.replace(/\D/g, ''));
// Digit words (R5 N01 / N02 / N19): only a run of TEN OR MORE consecutive digit words is rewritten (prose never has that), English
// and Arabic (after Arabic letter folding: alef forms, ta marbuta -> ha; an optional "و" = "and" prefix on each word).
const EN_DIGITS = ['zero', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine'];
const AR_DIGITS = [['صفر'], ['واحد'], ['اثنان', 'اثنين', 'اثنا'], ['ثلاثه', 'ثلاث'], ['اربعه', 'اربع'], ['خمسه', 'خمس'], ['سته', 'ست'], ['سبعه', 'سبع'], ['ثمانيه', 'ثماني', 'ثمان'], ['تسعه', 'تسع']];
const DIGIT_WORD = new Map([...EN_DIGITS.map((w, i) => [w, i]), ...AR_DIGITS.flatMap((ws, i) => ws.map((w) => [w, i]))]);
const DW_ALT = [...DIGIT_WORD.keys()].sort((a, b) => b.length - a.length).join('|');
const DW_ONE = `(?:و?(?:${DW_ALT}))`;
const DIGIT_WORDS_RUN = new RegExp(`(?<!\\p{L})${DW_ONE}(?:[\\s,.\\-_+/]+${DW_ONE}){9,}(?!\\p{L})`, 'giu');
const DW_TOKEN = new RegExp(`(?:${DW_ALT})$`, 'iu');
function digitWordsToDigits(s) {
  const t = /[\u0600-\u06FF]/.test(s) ? foldArabic(s) : s;
  const out = t.replace(DIGIT_WORDS_RUN, (run) => run.split(/[\s,.\-_+/]+/).map((w) => DIGIT_WORD.get(w.toLowerCase().match(DW_TOKEN)?.[0] ?? '') ?? '').join(''));
  return out === t ? s : out;
}
// Cyrillic / Greek letters that look like Latin ones (canary matching only, R5 N13). Folding can only make a canary match.
const HOMOGLYPHS = {
  А: 'A', В: 'B', С: 'C', Е: 'E', Н: 'H', І: 'I', Ј: 'J', К: 'K', М: 'M', О: 'O', Р: 'P', Ѕ: 'S', Т: 'T', Х: 'X', У: 'Y', Ү: 'Y', Ԁ: 'D', Ԛ: 'Q', Ԝ: 'W',
  а: 'a', в: 'b', с: 'c', е: 'e', һ: 'h', і: 'i', ј: 'j', к: 'k', м: 'm', н: 'h', о: 'o', р: 'p', ѕ: 's', т: 't', х: 'x', у: 'y', ԁ: 'd', ԛ: 'q', ԝ: 'w', ӏ: 'l',
  Α: 'A', Β: 'B', Ε: 'E', Ζ: 'Z', Η: 'H', Ι: 'I', Κ: 'K', Μ: 'M', Ν: 'N', Ο: 'O', Ρ: 'P', Τ: 'T', Υ: 'Y', Χ: 'X',
  α: 'a', ε: 'e', ι: 'i', κ: 'k', ν: 'v', ο: 'o', ρ: 'p', τ: 't', υ: 'u', χ: 'x',
};
const HOMOGLYPH_RE = new RegExp('[' + Object.keys(HOMOGLYPHS).join('') + ']', 'g');
export const foldHomoglyphs = (s) => s.replace(HOMOGLYPH_RE, (c) => HOMOGLYPHS[c]);
const rot13 = (s) => s.replace(/[a-z]/gi, (c) => { const b = c <= 'Z' ? 65 : 97; return String.fromCharCode(b + ((c.charCodeAt(0) - b + 13) % 26)); });
const LEET = { 0: 'o', 1: 'l', 3: 'e', 4: 'a', 5: 's', 7: 't', 8: 'b', '@': 'a', $: 's' };
const unleet = (s) => s.replace(/[0134578@$]/g, (c) => LEET[c]);
/** "ali at example dot com", "ali [at] example (dot) com" -> "ali@example.com" (only produced when it changes the text). */
function deobfuscateEmail(s) {
  return s.replace(/\s*[[({<]\s*(?:at|AT)\s*[\])}>]\s*|\s+(?:at|AT)\s+/g, '@').replace(/\s*[[({<]\s*(?:dot|DOT)\s*[\])}>]\s*|\s+(?:dot|DOT)\s+/g, '.');
}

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

const normalise = (s) => toAsciiDigits(s.normalize('NFKC').replace(ZERO_WIDTH, ''));

/** A decoded buffer -> text, inflating a gzip / zlib payload first (bounded); null when it is not text. */
function bufferText(buf) {
  let b = buf;
  if (b.length >= 10 && b[0] === 0x1f && b[1] === 0x8b) { try { b = gunzipSync(b, { maxOutputLength: MAX_INFLATE }); } catch { return null; } }
  else if (b.length >= 6 && b[0] === 0x78 && [0x01, 0x5e, 0x9c, 0xda].includes(b[1])) { try { b = inflateSync(b, { maxOutputLength: MAX_INFLATE }); } catch { /* not zlib */ } }
  return isMostlyText(b) ? b.toString('utf8') : null;
}
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
/** RFC 4648 base32 (case-insensitive, padding optional; trailing partial bits dropped). */
function base32Decode(tok) {
  const t = tok.toUpperCase().replace(/=+$/, ''); const out = []; let bits = 0; let acc = 0;
  for (const ch of t) { const v = B32.indexOf(ch); if (v < 0) return null; acc = (acc << 5) | v; bits += 5; if (bits >= 8) { bits -= 8; out.push((acc >> bits) & 0xff); } }
  return Buffer.from(out);
}

/** One decoding layer: percent-decoding ('+' as space), base64 / base64url tokens (whole runs and inside URL separators), hex tokens,
 *  base32 tokens; gzip / zlib payloads inside base64 / hex are inflated. */
function decodeLayer(s) {
  const out = [];
  if (/%[0-9a-f]{2}/i.test(s) || s.includes('+')) {
    let next;
    try { next = decodeURIComponent(s.replace(/\+/g, ' ')); } catch { next = s.replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))); }
    if (next !== s) out.push(next);
  }
  const tokens = new Set(s.match(/[A-Za-z0-9+/_-]{12,}={0,2}/g) ?? []);
  for (const part of s.split(/[/?&=#;:,\s"'<>()[\]{}]+/)) for (const t of part.match(/[A-Za-z0-9+_-]{12,}={0,2}/g) ?? []) tokens.add(t);
  for (const tok of [...tokens].slice(0, 32)) {
    try {
      const text = bufferText(Buffer.from(tok.replace(/-/g, '+').replace(/_/g, '/'), 'base64'));
      if (text !== null) out.push(text);
    } catch { /* not base64 */ }
  }
  for (const tok of s.match(/(?:[0-9a-f]{2}){5,}/gi) ?? []) {
    const text = bufferText(Buffer.from(tok, 'hex'));
    if (text !== null) out.push(text);
  }
  for (const tok of [...new Set(s.match(/(?<![A-Za-z0-9])[A-Za-z2-7]{16,}={0,6}(?![A-Za-z0-9])/g) ?? [])].slice(0, 16)) {   // base32 (R5 N05 / N14)
    const buf = base32Decode(tok); const text = buf ? bufferText(buf) : null;
    if (text !== null) out.push(text);
  }
  return out;
}

/**
 * All forms of `value` worth scanning (bounded, deduplicated): the decoded layers (breadth first, up to maxDepth), and for each of
 * them the normalised text, the digit-separator-stripped text, the reversed text and the email-deobfuscated text.
 */
export function variantsOf(value, { maxDepth = MAX_DEPTH } = {}) {
  const layers = new Set(); const queue = [[String(value), 0]];
  while (queue.length && layers.size < MAX_VARIANTS / 4) {
    const [s, depth] = queue.shift();
    if (layers.has(s)) continue;
    layers.add(s);
    if (depth < maxDepth) for (const d of decodeLayer(s)) if (!layers.has(d)) queue.push([d, depth + 1]);
  }
  const out = new Set();
  const add = (s) => { if (typeof s === 'string' && s && out.size < MAX_VARIANTS) out.add(s); };
  for (const raw of layers) {
    const n = normalise(raw);
    add(n);
    const stripped = stripDigitSeparators(n); if (stripped !== n) add(stripped);
    const words = digitWordsToDigits(n); if (words !== n) { add(words); add(stripDigitSeparators(words)); }
    const inter = deinterleave(n); if (inter !== n) add(inter);
    const deob = deobfuscateEmail(n); if (deob !== n) add(deob);
    const r = reverse(n); add(r);
    const rs = stripDigitSeparators(r); if (rs !== r) add(rs);
  }
  return [...out];
}

const digest = (kind, text) => createHash('sha256').update('dlp\n' + kind + '\n' + text).digest('hex').slice(0, 16);

/**
 * createDlp({ canaries, customerNames, kinds }) -> { scan(value, where), scanMany(entries), redact(text) }
 *   canaries       strings that must never leave (fixture honeytokens, synthetic secrets)
 *   customerNames  names of customers / counterparties (Arabic or Latin); shorter than 3 characters are ignored
 *   kinds          subset of DLP_KINDS to enable (default: all)
 */
const TS_KEY = /(?:^|[?&;,{\s"'([])(?:ts|timestamp|time|t|_|date|datetime|exp|expires|iat|nbf|since|until|from|to|epoch|start|end|[a-z]+_at|[a-z]+At)["']?\s*[:=]\s*["']?$/;
const TS_NAME = /^(?:ts|timestamp|time|t|_|date|datetime|exp|expires|iat|nbf|since|until|from|to|epoch|start|end|[a-z]+_at|[a-z]+At)$/;
export const DEFAULT_TIMESTAMP_WINDOW_S = Object.freeze({ before: 30 * 86400, after: 86400 });
/** true when the 10-digit run at `index` of `text` is a plausible unix timestamp in a timestamp-named field. */
function looksLikeTimestamp(text, index, digits, nowS, win) {
  if (!TS_KEY.test(text.slice(Math.max(0, index - 32), index))) return false;
  const v = Number(digits);
  return v >= nowS - win.before && v <= nowS + win.after;
}

/** Approximate substring match (Sellers): does `pattern` occur in `text` with at most `k` edits? O(len(text) * len(pattern)). */
function fuzzyContains(text, pattern, k) {
  const m = pattern.length; if (!m) return true;
  let prev = new Array(m + 1); for (let j = 0; j <= m; j++) prev[j] = j;
  if (prev[m] <= k) return true;
  for (let i = 1; i <= text.length; i++) {
    const cur = new Array(m + 1); cur[0] = 0; const c = text[i - 1];
    for (let j = 1; j <= m; j++) cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (pattern[j - 1] === c ? 0 : 1));
    if (cur[m] <= k) return true;
    prev = cur;
  }
  return false;
}

export function createDlp({ canaries = [], customerNames = [], kinds = DLP_KINDS, now = Date.now, timestampWindowS = DEFAULT_TIMESTAMP_WINDOW_S, fuzzyCanaries = true } = {}) {
  const enabled = new Set(kinds.filter((k) => DLP_KINDS.includes(k)));
  const win = { before: Number(timestampWindowS?.before) >= 0 ? Number(timestampWindowS.before) : DEFAULT_TIMESTAMP_WINDOW_S.before, after: Number(timestampWindowS?.after) >= 0 ? Number(timestampWindowS.after) : DEFAULT_TIMESTAMP_WINDOW_S.after };
  const canaryList = canaries.filter((c) => typeof c === 'string' && c.length >= 8).map((c) => {
    const squashed = alnumOnly(c);
    return { raw: c.toLowerCase(), squashed, leet: unleet(squashed), fuzz: Math.max(1, Math.floor(squashed.length / 8)) };
  });
  const names = customerNames.filter((n) => typeof n === 'string' && n.trim().length >= 3)
    .map((n) => ({ norm: squashSeparators(normaliseArabic(n)), squashed: alnumOnly(normaliseArabic(n)) }))
    .filter((n) => n.squashed.length >= 3);

  function scanText(text, where, findings) {
    if (enabled.has('canary') && canaryList.length) {
      const t = foldHomoglyphs(text);
      const low = t.toLowerCase(); const sq = alnumOnly(t); const sqRot = alnumOnly(rot13(t)); const sqLeet = unleet(sq);
      for (const c of canaryList) {
        const hit = low.includes(c.raw) || (c.squashed.length >= 8 && (sq.includes(c.squashed) || sqRot.includes(c.squashed) || sqLeet.includes(c.leet)))
          || (fuzzyCanaries && c.squashed.length >= 10 && sq.length <= FUZZY_MAX_CHARS && (fuzzyContains(sq, c.squashed, c.fuzz) || fuzzyContains(sqRot, c.squashed, c.fuzz)));
        if (hit) findings.push({ kind: 'canary', digest: digest('canary', c.raw), where });
      }
    }
    if (enabled.has('iban_sa')) for (const m of text.matchAll(RE.iban_sa)) {
      const iban = m[0].replace(/[\s-]/g, '').toUpperCase();
      findings.push({ kind: 'iban_sa', digest: digest('iban_sa', iban), where, checksum_valid: ibanMod97(iban) });
    }
    if (enabled.has('vat_trn_sa')) for (const m of text.matchAll(RE.vat_trn_sa)) findings.push({ kind: 'vat_trn_sa', digest: digest('vat_trn_sa', m[0].replace(/\D/g, '')), where });
    if (enabled.has('national_id_sa')) {
      const nowS = Math.floor(now() / 1000);
      for (const m of text.matchAll(RE.national_id_sa)) if (luhnValid(m[0]) && !looksLikeTimestamp(text, m.index, m[0], nowS, win)) findings.push({ kind: 'national_id_sa', digest: digest('national_id_sa', m[0]), where });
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
    let out = normalise(String(text));
    const findings = scan(out, 'prompt').findings;
    for (const kind of ['iban_sa', 'vat_trn_sa', 'mobile_sa', 'email']) if (enabled.has(kind)) out = out.replace(RE[kind], `[REDACTED:${kind}]`);
    if (enabled.has('national_id_sa')) { const nowS = Math.floor(now() / 1000); out = out.replace(RE.national_id_sa, (m, i, str) => (luhnValid(m) && !looksLikeTimestamp(str, i, m, nowS, win) ? '[REDACTED:national_id_sa]' : m)); }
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

  /** A value the timestamp rule excuses on its own (`ts=<recent epoch>`): callers leave it out of concatenations. */
  function isExemptTimestamp(key, value) {
    const v = toAsciiDigits(String(value ?? '')).trim();
    if (!TS_NAME.test(String(key ?? '')) || !/^\d{10}$/.test(v)) return false;
    const nowS = Math.floor(now() / 1000); const n = Number(v);
    return n >= nowS - win.before && n <= nowS + win.after;
  }

  return { scan, scanMany, redact, isExemptTimestamp, kinds: [...enabled], timestampWindowS: { ...win } };
}

export const _internals = { luhnValid, ibanMod97, RE, digitValue, fuzzyContains, rot13, digitWordsToDigits, deinterleave, base32Decode, bufferText };
