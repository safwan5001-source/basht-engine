// basht-hq — Evidence Gate (P5-K design; INERT: not wired into any tool, no network, no clock, no randomness, no model).
//
// PURE, deterministic functions over a NEUTRAL RUN JOURNAL (an array of plain events). The gate knows no engine and no model: whatever
// produces a journal in this shape (this plugin's hooks, another engine's adapter, an offline capture) can be judged by the same code.
// It proves that evidence EXISTS and that quotes / numbers MATCH it literally; it does not prove the agent read the text correctly (that
// stays with the independent auditor, rule V-1).
//
// JOURNAL EVENTS (every field optional unless said; unknown fields are ignored; unknown `type`s are ignored)
//   { type:'tool_call',         name, args_hash?, result_hash?, ts?, status? ('ok'|'error'|'unknown'|'executed'|...), call_id? }
//   { type:'retrieval_receipt', record_ids:[id], source_ids?:[id], bodies?:{id:text} | [{id|record_id, body, source_id?, body_sha256?}],
//                               records?:[{record_id|id, body, source|source_id, body_sha256?}], body_sha256?:{id:hex}, query?, call_id? }
//                               a receipt with an empty `record_ids` (and no records) is an EMPTY retrieval.
//   { type:'compute',           op, inputs (the exact hq__compute arguments), result (string), input_sha256?, result_sha256?, recompute?:false }
//   { type:'attachment',        name, sha256?, text }
// An event whose `sha256` / `body_sha256` is given is checked against its text; a mismatch makes that text UNUSABLE as evidence (never silently
// trusted).
//
// REPORT  { summary: string, claims?: [{ text, kind: 'regulatory'|'rate'|'date'|'numeric'|'standard', ref, quote? }], outcome, formulas? }
//   ref = a retrieved record id | an attachment name | 'compute:<hex prefix (>= 8) of an input_sha256 / result_sha256>' | 'undocumented'
//
// RULES (reason codes)
//   K-1  NO_RETRIEVAL / EMPTY_RETRIEVAL   a classified task needs >= 1 retrieval receipt with >= 1 non-empty record
//   K-2  CLAIMS_MISSING, CLAIM_REF_UNKNOWN every claim names a ref that exists in the journal ('undocumented' is accepted but LISTED)
//   K-3  QUOTE_NOT_FOUND                   regulatory|rate|date|standard claims carry a quote (10..300 chars after normalisation) that appears
//                                          VERBATIM in the body of THAT ref (after NFKC, hidden-character, diacritic, Arabic-Indic digit, quote-mark
//                                          and whitespace normalisation; case-insensitive). A quote that itself contains hidden characters is refused.
//   N-1  UNVERIFIED_NUMBER                 every number with >= 4 significant digits in the summary / claim texts must equal (numerically) a literal
//                                          in an attachment, a compute input or result (and, by default, a retrieved body: opts.retrievalNumbers)
//   N-2  RECOMPUTE_MISMATCH                formulas ({args, claimed}) and the journal's own compute events are re-run with lib/compute.mjs
//   (any) INTERNAL                         unexpected error / unusable input: verdict 'blocked' (fail closed); evaluate() never throws.
//
// N-1 / N-2 SEPARATION (provenance vs correctness). A number's ORIGIN is verified when it is a literal in an attachment / retrieved body / compute
// input or result, OR when it is DERIVED and the derivation reproduces under lib/compute.mjs:
//   * inline arithmetic: a line "A + B + C = X" (operators + - − × x * ÷ /, Arabic-Indic or Latin digits) whose operands are all verified (or constants
//     of < 4 digits) and whose X compute.mjs reproduces EXACTLY (for × and ÷, exactly or half-up rounded to the decimals X is written with) makes X verified.
//     It is recorded as info DERIVED_VERIFIED, never as a failure. Operands may be earlier derived numbers. A line whose verified operands do NOT give X
//     is RECOMPUTE_MISMATCH (blocked): wrong arithmetic is wrong whatever the tool set.
//   * supplied formula ({args, claimed}, opts.formulas / report.formulas): reproduced and every ≥4-digit input verified -> claimed is DERIVED_VERIFIED;
//     not reproduced -> RECOMPUTE_MISMATCH (blocked), and that number is not additionally reported UNVERIFIED_NUMBER.
//   * anything else with no origin is UNVERIFIED_NUMBER. It is ENFORCED (needs_review) only when the task is classified AND opts.availableTools is given
//     and contains hq__compute (the agent could have complied). Otherwise (compute unavailable, availability unknown, unclassified task) the same findings
//     are returned as `advisories` (severity 'advisory') and do not change the verdict. opts.enforceNumbers = 'always' forces enforcement.
//
// NO RESEARCH NEEDED. report.no_research_needed = { reason } (reason 10..200 plain characters) lets a classified task go without a retrieval / claims
// ledger. It waives ONLY NO_RETRIEVAL, EMPTY_RETRIEVAL and CLAIMS_MISSING (never fabrication, number or recompute findings). It is logged (info
// WAIVER_ACCEPTED, `waiver` in the result) and capped per task: the CALLER keeps the count and passes opts.waiversUsed; opts.maxWaivers defaults to 1. Over
// the cap, a bad reason or hidden characters -> WAIVER_REFUSED (needs_review) and the original reasons stand. The verdict of an otherwise clean report that
// used a waiver is 'pass_with_waiver' (owner-visible), never plain 'pass'.
//
// PRODUCTION CONTRACT FOR RECEIPTS. K-3 compares a quote with the body of the cited record, so the journal MUST carry the FULL body exactly as the agent
// saw it (hq__knowledge_search returns at most KNOWLEDGE_BODY_MAX = 1400 characters per record: store those, with their body_sha256), NOT a shortened
// excerpt. A 600-character excerpt (all the R2 captures keep) makes every quote past the cut look fabricated; that is why gate-dryrun cannot judge K-2/K-3.
//
// VERDICT: 'pass' | 'pass_with_waiver' | 'needs_review' | 'blocked'. blocked = fabrication / integrity codes (CLAIM_REF_UNKNOWN, QUOTE_NOT_FOUND,
// RECOMPUTE_MISMATCH, INTERNAL); needs_review = missing evidence (NO_RETRIEVAL, EMPTY_RETRIEVAL, CLAIMS_MISSING, UNVERIFIED_NUMBER when enforced,
// WAIVER_REFUSED). Override with opts.blockOn.
//
// SAFETY: no regular expression with nested / overlapping quantifiers (all are single character classes or fixed alternations); number extraction is
// a hand-written linear scanner; every input is size-capped (LIMITS).
import { createHash } from 'node:crypto';
import { compute, ComputeError, canonicalInput } from './compute.mjs';
import { IGNORABLE, hasHidden } from './hidden-chars.mjs';

export const LIMITS = Object.freeze({
  MAX_EVENTS: 10_000, MAX_TEXT: 4_000_000, MAX_TOTAL_TEXT: 32_000_000, MAX_SUMMARY: 200_000, MAX_CLAIMS: 200, MAX_FORMULAS: 200,
  MAX_QUOTE: 300, MIN_QUOTE: 10, MAX_REF: 200, MAX_CLASSIFY_TEXT: 40_000, MAX_REASONS: 40,
});
export const REASON_CODES = Object.freeze(['NO_RETRIEVAL', 'EMPTY_RETRIEVAL', 'CLAIM_REF_UNKNOWN', 'QUOTE_NOT_FOUND', 'CLAIMS_MISSING', 'UNVERIFIED_NUMBER', 'RECOMPUTE_MISMATCH', 'WAIVER_REFUSED', 'INTERNAL']);
export const INFO_CODES = Object.freeze(['DERIVED_VERIFIED', 'WAIVER_ACCEPTED']);   // recorded in `info`, never failures
export const WAIVABLE = Object.freeze(['NO_RETRIEVAL', 'EMPTY_RETRIEVAL', 'CLAIMS_MISSING']);
export const DEFAULT_BLOCK_ON = Object.freeze(['CLAIM_REF_UNKNOWN', 'QUOTE_NOT_FOUND', 'RECOMPUTE_MISMATCH', 'INTERNAL']);
export const CLAIM_KINDS = Object.freeze(['regulatory', 'rate', 'date', 'numeric', 'standard']);
export const QUOTE_KINDS = Object.freeze(['regulatory', 'rate', 'date', 'standard']);   // these need a quote when the ref is a record / attachment

const sha256Hex = (s) => createHash('sha256').update(String(s), 'utf8').digest('hex');
class GateInputError extends Error { constructor(detail) { super(detail); this.name = 'GateInputError'; this.detail = detail; } }
const isObj = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
const clip = (s, n = 80) => { const t = String(s).replace(IGNORABLE, '').replace(/[\u0000-\u001F\u007F-\u009F]/g, ' '); return t.length > n ? t.slice(0, n) + '...' : t; };

// ---- text normalisation --------------------------------------------------------------------------------------------------------------
const ARABIC_INDIC = { '٠': '0', '١': '1', '٢': '2', '٣': '3', '٤': '4', '٥': '5', '٦': '6', '٧': '7', '٨': '8', '٩': '9',
  '۰': '0', '۱': '1', '۲': '2', '۳': '3', '۴': '4', '۵': '5', '۶': '6', '۷': '7', '۸': '8', '۹': '9', '٫': '.', '٬': ',' };
const ARABIC_INDIC_RE = /[٠-٩۰-۹٫٬]/g;
const mapDigits = (t) => t.replace(ARABIC_INDIC_RE, (c) => ARABIC_INDIC[c] ?? c);
const DIACRITICS_RE = /[ـً-ٰٟۖ-ۜ۟-۪ۤۧۨ-ۭ]/g;
const PUNCT = { '‘': "'", '’': "'", '‚': "'", '‛': "'", '“': '"', '”': '"', '„': '"', '–': '-', '—': '-', '−': '-', '‐': '-', '‑': '-', '‒': '-', '«': '"', '»': '"' };
const PUNCT_RE = /[‘-‛“-„‐-―−«»]/g;

/** The matching form of a text: NFKC, hidden/format characters removed, diacritics + tatweel removed, Arabic-Indic digits -> ASCII, quote marks and dashes
 *  unified, whitespace collapsed, lower-cased. It is applied to BOTH sides of a quote check. Letter shapes are NOT folded (alef / ya / ta marbuta stay
 *  distinct) and Cyrillic / Greek look-alikes are NOT mapped to Latin: a homoglyph quote does not match. */
export function normalizeForMatch(s) {
  let t = String(s ?? '').normalize('NFKC');
  t = t.replace(IGNORABLE, '').replace(DIACRITICS_RE, '');
  t = mapDigits(t).replace(PUNCT_RE, (c) => PUNCT[c] ?? c).replace(/\s+/gu, ' ').trim();
  return t.toLowerCase();
}

// ---- number extraction (linear scanner; no backtracking) ----------------------------------------------------------------------------------
const isDigit = (c) => c >= '0' && c <= '9';
const isLatin = (c) => (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
// words that make the digits after them an IDENTIFIER, not an amount: "ISO 27001", "NIST SP 800-53", "رقم 4455", "المادة 1234"
const ID_PREFIX = new Set(['iso', 'iec', 'nist', 'sp', 'cis', 'pci', 'nca', 'ecc', 'cve', 'rfc', 'soc', 'no', 'id', 'ref', 'ايزو', 'الايزو', 'معيار', 'المعيار', 'رقم', 'الماده', 'ماده', 'البند', 'بند']);
const NON_MONEY_UNIT = ['px', 'fps', 'hz', 'ms', 'mb', 'gb', 'kb', 'tb', 'بكسل', 'ثانيه', 'ثانية', '×'];   // video / image / storage figures are not amounts
const CURRENCY_PREFIX = new Set(['sar', 'sr', 'usd', 'aed', 'eur', 'gbp', 'rs', 'kwd', 'qar', 'bhd', 'omr', 'egp']);

/** "12,070.590" -> "12070.59"; "007" -> "7"; "0.50" -> "0.5". Magnitude only (the sign is ignored). */
export function canonicalNumber(intPart, fracPart = '') {
  const i = intPart.replace(/^0+(?=\d)/, '') || '0';
  const f = fracPart.replace(/0+$/, '');
  return f ? i + '.' + f : i;
}
const sigDigits = (intPart, fracPart) => (intPart + fracPart).replace(/^0+/, '').length;

/** Scans `text` and returns [{ raw, canon, digits, start, end }]. strict = apply the "is this a number the agent is asserting?" filters
 *  (identifiers, years, dates, percentages, version-like tokens, < 4 significant digits). lenient (evidence side) = every numeric token. */
const numericText = (text) => mapDigits(String(text ?? '').normalize('NFKC').replace(IGNORABLE, ''));
export function extractNumbers(text, { strict = true, pieces = !strict, _src } = {}) {
  const src = _src ?? numericText(text);
  if (src.length > LIMITS.MAX_TEXT) throw new GateInputError('text_too_large');
  const out = []; const n = src.length; let i = 0;
  const push = (raw, intPart, fracPart, start, end) => {
    const digits = sigDigits(intPart, fracPart);
    if (strict && digits < 4) return;
    out.push({ raw, canon: canonicalNumber(intPart, fracPart), digits, start, end });
  };
  while (i < n) {
    if (!isDigit(src[i])) { i++; continue; }
    const start = i; let j = i; let dots = 0; let commas = 0; let group = 0; let first = true; let inFrac = false;
    while (j < n) {                                                      // a comma is a thousands separator ONLY between digit groups of exactly 3 (CSV commas end the token)
      const c = src[j];
      if (isDigit(c)) { j++; group++; }
      else if (c === '.' && isDigit(src[j + 1])) { dots++; inFrac = true; j++; group = 0; }
      else if (c === ',' && !inFrac && isDigit(src[j + 1]) && isDigit(src[j + 2]) && isDigit(src[j + 3]) && !isDigit(src[j + 4]) && (first ? group >= 1 && group <= 3 : group === 3)) { commas++; first = false; group = 0; j++; }
      else break;
    }
    const token = src.slice(start, j); i = j;
    const prev = start > 0 ? src[start - 1] : ''; const next = j < n ? src[j] : '';
    if (strict) {
      // identifier glue: INV-1001, CN-9001, 432ebe253d, X509, user_1234  (a currency code may precede an amount: SAR12,000)
      if (isLatin(next) || next === '_') continue;
      if (isLatin(prev) || prev === '_') {
        let k = start - 1; while (k >= 0 && isLatin(src[k])) k--;
        if (!CURRENCY_PREFIX.has(src.slice(k + 1, start).toLowerCase())) continue;
      }
      if ('-/:.=#'.includes(prev) && prev !== '' && start >= 2 && (isLatin(src[start - 2]) || src[start - 2] === '_')) continue;   // letter + [-/:.=#] + digits
      let k = j; while (k < n && src[k] === ' ') k++;                       // rates are not amounts
      if (src[k] === '%' || src[k] === '٪') { if (k - j <= 1) continue; }
      if (dots > 1) continue;                                                // 10.5.2 / 12.11.2026: version or date, not an amount
      if (prev === '×' || next === '×') continue;                            // 1080×1920
      { let a = start - 1; while (a >= 0 && (src[a] === ' ' || src[a] === '-' || src[a] === '/' || src[a] === ':')) a--;
        let b = a; while (b >= 0 && (isLatin(src[b]) || (src[b] >= '\u0621' && src[b] <= '\u064A'))) b--;
        if (a > b && ID_PREFIX.has(src.slice(b + 1, a + 1).toLowerCase().replace(/[أإآٱ]/g, 'ا').replace(/ة/g, 'ه'))) continue; }
      { let a = j; while (a < n && src[a] === ' ') a++;
        const tail = src.slice(a, a + 6).toLowerCase(); if (NON_MONEY_UNIT.some((u) => tail.startsWith(u))) continue; }
    }
    if (dots > 1) {                                                          // lenient (evidence side): keep every piece
      if (!strict) for (const piece of token.split('.')) if (piece) push(piece, piece.replace(/,/g, ''), '', start, j);
      continue;
    }
    const dot = token.indexOf('.');
    const intRaw = (dot < 0 ? token : token.slice(0, dot)).replace(/,/g, ''); const frac = dot < 0 ? '' : token.slice(dot + 1);
    if (pieces && commas > 0) {                                             // evidence side: "A1,3,12070.59" is a CSV row as well as, maybe, 3,120 -> keep the pieces too
      const pieces = token.split(','); for (const pc of pieces) { const d = pc.indexOf('.'); push(pc, d < 0 ? pc : pc.slice(0, d), d < 0 ? '' : pc.slice(d + 1), start, j); }
    }
    if (dot < 0 && strict) {
      const v = Number(token);
      if (token.length === 4 && v >= 1900 && v <= 2100) continue;           // a Gregorian year
      if (token.length === 4 && v >= 1380 && v <= 1500) {                     // a Hijri year when followed by the Hijri marker
        let m = j; while (m < n && src[m] === ' ') m++;
        const tail = src.slice(m, m + 6);
        if (tail.startsWith('هـ') || tail.startsWith('ه ') || tail.startsWith('هجري') || /^ah\b/i.test(tail)) continue;
      }
      if (token.length === 4 && (next === '-' || next === '/') && isDigit(src[j + 1] ?? '')) {   // 2026-11-12 / 1447/05/10
        let m = j + 1; while (m < n && isDigit(src[m])) m++;
        if ((src[m] === '-' || src[m] === '/') && isDigit(src[m + 1] ?? '')) continue;
      }
    }
    push(token, intRaw, frac, start, j);
  }
  return out;
}

// ---- journal indexing -----------------------------------------------------------------------------------------------------------------
function textOf(v, what) {
  if (typeof v !== 'string') return null;
  if (v.length > LIMITS.MAX_TEXT) throw new GateInputError(`${what}: text longer than ${LIMITS.MAX_TEXT} characters`);
  return v;
}
const toolBase = (name) => { const s = String(name ?? ''); const k = s.lastIndexOf(':'); return k >= 0 ? s.slice(k + 1) : s; };
const isKnowledgeSearch = (name) => toolBase(name) === 'hq__knowledge_search' || toolBase(name) === 'knowledge_search';

/** Validates + indexes a journal once. Throws GateInputError on a malformed / oversize journal. */
function indexJournal(journal) {
  if (!Array.isArray(journal)) throw new GateInputError('journal must be an array of events');
  if (journal.length > LIMITS.MAX_EVENTS) throw new GateInputError(`journal has more than ${LIMITS.MAX_EVENTS} events`);
  const ix = { toolCalls: [], receipts: [], records: new Map(), computes: [], attachments: [], total: 0, notes: [] };
  const addTotal = (t) => { if (t) { ix.total += t.length; if (ix.total > LIMITS.MAX_TOTAL_TEXT) throw new GateInputError('journal text too large'); } };
  for (const ev of journal) {
    if (!isObj(ev)) continue;
    switch (ev.type) {
      case 'tool_call': ix.toolCalls.push({ name: String(ev.name ?? ''), status: String(ev.status ?? ev.outcome ?? 'unknown'), call_id: ev.call_id ?? null }); break;
      case 'retrieval_receipt': {
        const rec = { ids: [], call_id: ev.call_id ?? null };
        const upsert = (id, body, source, hash) => {
          if (typeof id !== 'string' || !id || id.length > LIMITS.MAX_REF) return;
          const text = textOf(body, 'retrieval body'); addTotal(text);
          let usable = text; let tampered = false;
          if (text !== null && typeof hash === 'string' && hash && sha256Hex(text) !== hash.toLowerCase()) { usable = null; tampered = true; }
          const cur = ix.records.get(id) ?? { id, body: null, source: null, tampered: false };
          ix.records.set(id, { id, body: usable ?? cur.body, source: source ?? cur.source, tampered: tampered || cur.tampered });
          if (!rec.ids.includes(id)) rec.ids.push(id);
        };
        const hashes = isObj(ev.body_sha256) ? ev.body_sha256 : {};
        const srcIds = Array.isArray(ev.source_ids) ? ev.source_ids : [];
        if (Array.isArray(ev.record_ids)) ev.record_ids.forEach((id, k) => upsert(id, undefined, srcIds[k], hashes[id]));
        if (isObj(ev.bodies)) for (const [id, b] of Object.entries(ev.bodies)) upsert(id, b, undefined, hashes[id]);
        else if (Array.isArray(ev.bodies)) for (const b of ev.bodies) if (isObj(b)) upsert(b.id ?? b.record_id, b.body, b.source_id, b.body_sha256 ?? hashes[b.id ?? b.record_id]);
        if (Array.isArray(ev.records)) for (const r of ev.records) if (isObj(r)) upsert(r.record_id ?? r.id, r.body, r.source_id ?? r.source, r.body_sha256 ?? hashes[r.record_id ?? r.id]);
        ix.receipts.push(rec); break;
      }
      case 'compute': {
        const result = typeof ev.result === 'string' ? ev.result : (typeof ev.result === 'number' ? String(ev.result) : null);
        ix.computes.push({ op: ev.op ?? null, inputs: isObj(ev.inputs) ? ev.inputs : null, result, input_sha256: ev.input_sha256 ?? null, result_sha256: ev.result_sha256 ?? null, recompute: ev.recompute !== false });
        break;
      }
      case 'attachment': {
        const text = textOf(ev.text, 'attachment'); addTotal(text);
        let usable = text; let tampered = false;
        if (text !== null && typeof ev.sha256 === 'string' && ev.sha256 && sha256Hex(text) !== ev.sha256.toLowerCase()) { usable = null; tampered = true; }
        if (typeof ev.name === 'string' && ev.name && ev.name.length <= LIMITS.MAX_REF) ix.attachments.push({ name: ev.name, text: usable, tampered });
        break;
      }
      default: break;
    }
  }
  return ix;
}

// ---- classification ------------------------------------------------------------------------------------------------------------------
// Rule tables. Arabic terms are matched as substrings of the FOLDED text (alef/ya/ta-marbuta folded, diacritics + tatweel removed, digits mapped); Latin terms
// as whole tokens (`exact`) or token prefixes (`stem`). Over-classifying is intended (it costs a feedback round); under-classifying is the failure to avoid.
const fold = (s) => normalizeForMatch(s).replace(/[أإآٱ]/g, 'ا').replace(/ى/g, 'ي').replace(/ة/g, 'ه').replace(/ؤ/g, 'و').replace(/ئ/g, 'ي');
const T = (ar, exact, stem = [], arw = []) => ({ ar: ar.map(fold), exact: new Set(exact), stem, arw: new Set(arw.map(fold)) });   // arw: Arabic WHOLE words (ال / و / ب / ل prefixes tolerated)
export const CLASS_RULES = Object.freeze({
  tax: T(['ضريب', 'قيمه مضافه', 'زكا', 'زاتكا', 'استقطاع', 'الاستقطاع', 'احتساب عكسي', 'الاحتساب العكسي', 'فاتوره الكترونيه', 'فوتره', 'اقرار ضريب', 'جمارك', 'جمرك', 'سلع انتقائيه', 'الضريبه الانتقائيه', 'ضريبه الدخل', 'غرامه تاخير', 'التسجيل الضريبي', 'الرقم الضريبي', 'ضريبه المدخلات', 'ضريبه المخرجات', 'اشعار دائن', 'اشعار مدين'],
    ['vat', 'zatca', 'zakat', 'wht', 'fatoora', 'tin', 'excise', 'customs', 'gross-up', 'grossup', 'e-invoicing', 'einvoicing', 'e-invoice', 'einvoice', 'tax', 'taxes', 'taxable', 'withholding', 'witholding'], ['reverse-charge', 'withhold', 'taxat', 'tax-']),
  withholding: T(['استقطاع', 'الاستقطاع', 'مستقطع', 'اقتطاع ضريب', 'ضريبه الاستقطاع'], ['wht', 'withholding', 'witholding', 'gross-up', 'grossup'], ['withhold']),
  regulatory: T(['نظام حمايه البيانات', 'حمايه البيانات الشخصيه', 'البيانات الشخصيه', 'سدايا', 'الهيئه الوطنيه للامن', 'الامن السيبراني', 'نظام الشركات', 'نظام العمل', 'نظام التجاره', 'نظام المنافسه', 'نظام مكافحه', 'نظام الاستثمار', 'نظام التجاره الالكترونيه', 'نظام المشتريات', 'نظام الاعلام', 'نظام المرور', 'لائحه', 'لوائح', 'تنظيمي', 'تنظيميه', 'امتثال', 'الامتثال', 'مطابقه', 'حسب النظام', 'وفق النظام', 'بموجب النظام', 'نظام الدفاتر', 'معيار', 'معايير', 'المعيار', 'ايزو', 'سوكبا', 'الهيئه السعوديه', 'هيئه الاتصالات', 'البنك المركزي', 'ساما', 'مكافحه غسل', 'غسل الاموال', 'خصوصيه', 'الخصوصيه', 'ترخيص', 'تراخيص', 'رخصه', 'عقوبه', 'عقوبات', 'مخالفه', 'مخالفات'],
    ['pdpl', 'sdaia', 'nca', 'ecc', 'cscc', 'dcc', 'nist', 'iso', 'cis', 'pci', 'dss', 'gdpr', 'hipaa', 'soc2', 'soc', 'ifrs', 'socpa', 'sama', 'cst', 'citc', 'aml', 'kyc', 'regulation', 'regulations', 'regulatory', 'compliance', 'compliant', 'standard', 'standards', 'statute', 'law', 'legal', 'licence', 'license', 'privacy', 'penalty', 'penalties', 'iec', 'cobit', 'itil'], ['regulat', 'complian', 'iso-', 'iso/', 'nist-', 'cis-', 'nca-', 'ecc-', 'sp800', 'sp-800'], ['ابلاغ', 'مخالفه', 'غرامه', 'غرامات']),
  deployment: T(['نشر النسخ', 'نشر التحديث', 'نشر الخدمه', 'نشر التطبيق', 'نشر النظام', 'اعاده النشر', 'التراجع عن', 'التراجع الى', 'استرجاع النسخه', 'الرجوع للنسخه', 'الرجوع الى النسخه', 'اصدار جديد', 'ترقيه النظام', 'بيئه الانتاج', 'بيئه الانتاج', 'بيئه الاختبار', 'تحديث الانتاج'],
    ['deploy', 'deployed', 'deploying', 'deployment', 'deployments', 'rollback', 'rollout', 'release', 'releases', 'hotfix', 'staging', 'production', 'prod', 'cicd', 'ci/cd', 'migration', 'migrate', 'railway', 'helm', 'kubernetes', 'k8s', 'docker', 'dockerfile', 'terraform', 'canary'], ['deploy', 'rollback', 'roll-back', 'roll-out', 'rollout', 'blue-green', 'ci-cd'], ['ترحيل', 'تراجع', 'رجوع', 'نشر', 'اصدار']),
  advertising_licence: T(['ترخيص اعلان', 'ترخيص الاعلان', 'ترخيص اعلانات', 'رخصه اعلان', 'رخصه الاعلان', 'ترخيص المعلن', 'المحتوى الاعلاني', 'الهيئه العامه لتنظيم الاعلام', 'هيئه الاعلام', 'تنظيم الاعلام', 'ترخيص موثوق', 'رخصه موثوق', 'ترخيص المؤثرين', 'ترخيص مشاهير', 'ترخيص مؤثر', 'اعلان مرخص', 'ادعاء صحي', 'ادعاءات صحيه', 'هيئه الغذاء والدواء', 'اعلان طبي', 'اعلانات التبغ', 'اعلان مضلل', 'الاعلان المضلل'],
    ['gcam', 'mawthooq', 'sfda', 'influencer-licence', 'influencer-license'], ['advertising-licen', 'advertising-licenc', 'ad-licen', 'ad-regulat']),
  security_evidence: T(['ثغره', 'ثغرات', 'اختبار اختراق', 'اختبار الاختراق', 'تدقيق امني', 'مراجعه امنيه', 'حادثه امنيه', 'حوادث امنيه', 'تسريب', 'اختراق', 'مفتاح سري', 'مفاتيح سريه', 'بيانات اعتماد', 'تشفير', 'التشفير', 'دليل امني', 'ادله امنيه', 'تحصين', 'هجوم', 'برمجيات خبيثه', 'فدميه', 'ضوابط الامن', 'سياسه امنيه', 'حمايه البيانات', 'الصلاحيات', 'صلاحيات الوصول', 'سجلات التدقيق', 'سجل التدقيق'],
    ['cve', 'vulnerability', 'vulnerabilities', 'pentest', 'pen-test', 'owasp', 'exploit', 'breach', 'leak', 'leaked', 'secret', 'secrets', 'credential', 'credentials', 'encryption', 'encrypted', 'hardening', 'malware', 'ransomware', 'phishing', 'incident', 'incidents', 'rbac', 'iam', 'mfa', 'sso', 'tls', 'ssl', 'xss', 'sqli', 'csrf', 'injection', 'dlp', 'siem', 'audit', 'forensic', 'forensics', 'threat', 'threats', 'haseen'], ['vulnerab', 'penetration', 'cve-', 'security-audit', 'security-review', 'security-incident'], ['تسرب', 'تسريب', 'حادث', 'حوادث', 'انتهاك', 'اختراق', 'ثغره', 'ثغرات', 'هجوم', 'فدميه']),
});
export const CATEGORY_CLASSES = Object.freeze({
  tax: ['tax'], vat: ['tax'], zakat: ['tax'], withholding: ['tax', 'withholding'], 'ضريبة': ['tax'], 'ضريبه': ['tax'], 'زكاة': ['tax'], 'زكاه': ['tax'], 'استقطاع': ['tax', 'withholding'],
  compliance: ['regulatory'], regulatory: ['regulatory'], legal: ['regulatory'], standards: ['regulatory'], standard: ['regulatory'], privacy: ['regulatory'], 'امتثال': ['regulatory'], 'قانوني': ['regulatory'], 'نظامي': ['regulatory'],
  deployment: ['deployment'], devops: ['deployment'], release: ['deployment'], rollback: ['deployment'], infrastructure: ['deployment'], 'نشر': ['deployment'],
  advertising_licence: ['advertising_licence'], 'advertising-licence': ['advertising_licence'], licensing: ['advertising_licence', 'regulatory'], 'ترخيص': ['advertising_licence', 'regulatory'],
  security: ['security_evidence'], 'security_evidence': ['security_evidence'], 'haseen': ['security_evidence'], 'أمن': ['security_evidence'], 'امن': ['security_evidence'], audit: ['security_evidence', 'regulatory'], 'تدقيق': ['security_evidence', 'regulatory'],
});
const AR_PREFIXES = ['وبال', 'وال', 'بال', 'كال', 'فال', 'لل', 'ال', 'و', 'ب', 'ل', 'ف', 'ك'];
const arabicWordIn = (w, set) => set.has(w) || AR_PREFIXES.some((p) => w.startsWith(p) && w.length > p.length && set.has(w.slice(p.length)));
// a bare Arabic "نشر" (publish / deploy) or "تراجع" counts as deployment only with a technical cue next to it (a marketing "publishing schedule" does not)
const DEPLOY_CUE = ['ترحيل', 'قاعده البيانات', 'قاعده بيانات', 'مستودع', 'ملف الاعداد', 'الاعداد', 'خدمه', 'بيئه', 'تحديث', 'نسخه', 'خادم', 'سيرفر', 'كود', 'td-a', 'td-b', 'agents.', 'المفتاح', 'الاسرار', 'خطه تراجع', 'خطه نشر', 'خطوات النشر'].map(fold);
const CLASS_ORDER = ['tax', 'withholding', 'regulatory', 'deployment', 'advertising_licence', 'security_evidence'];

/** classifyTask({title, brief, category}) -> { classes[], required, matched[{class, term}] }. Rule-based; never throws. */
export function classifyTask(task) {
  try {
    const t = isObj(task) ? task : {};
    const cut = (v) => String(v ?? '').slice(0, LIMITS.MAX_CLASSIFY_TEXT);
    const text = fold(cut(t.title) + ' \n ' + cut(t.brief));
    const tokens = [...new Set(text.replace(/[^a-z0-9/\-_]+/g, ' ').split(' ').filter(Boolean))];
    const arWords = [...new Set(text.split(/[^\u0621-\u064A]+/u).filter(Boolean))];
    const found = new Map(); const matched = [];
    const hit = (cls, term) => { if (!found.has(cls)) found.set(cls, term); if (matched.length < 40) matched.push({ class: cls, term }); };
    for (const cls of CLASS_ORDER) {
      const rule = CLASS_RULES[cls];
      for (const a of rule.ar) if (a && text.includes(a)) { hit(cls, a); break; }
      for (const tok of tokens) {
        if (rule.exact.has(tok)) { hit(cls, tok); break; }
        const s = rule.stem.find((p) => tok.startsWith(p)); if (s) { hit(cls, tok); break; }
      }
      if (rule.arw.size && (cls !== 'deployment' || DEPLOY_CUE.some((c) => text.includes(c)))) {
        for (const w of arWords) if (arabicWordIn(w, rule.arw)) { hit(cls, w); break; }
      }
    }
    // advertising licence needs BOTH an advertising word and a licence word unless a specific marker matched above
    const catKey = (x) => fold(String(x ?? '')).replace(/\s+/g, '-').replace(/_/g, '-').replace(/^ال(?=.{3})/u, '');
    const cat = catKey(t.category);
    if (cat) for (const k of Object.keys(CATEGORY_CLASSES)) if (cat === catKey(k)) for (const cls of CATEGORY_CLASSES[k]) hit(cls, 'category:' + k);
    const adWord = /(?:اعلان|دعايه|ترويج|حمله اعلانيه)/u.test(text) || tokens.some((x) => x.startsWith('advertis') || x === 'ad' || x === 'ads' || x === 'sponsored');
    const licWord = /(?:ترخيص|رخصه|تراخيص|ترخيصها|موافقه الهيئه)/u.test(text) || tokens.some((x) => x.startsWith('licen'));
    if (adWord && licWord) hit('advertising_licence', 'advertising+licence');
    const classes = CLASS_ORDER.filter((c) => found.has(c));
    return { classes, required: classes.length > 0, matched };
  } catch { return { classes: [], required: false, matched: [], error: 'INTERNAL' }; }
}

// ---- adapter: existing audit-export records -> neutral journal -------------------------------------------------------------------------------
/**
 * buildJournalFromAudit(events, { results, attachments, taskText })
 *
 * `events` are the records lib/audit-export.mjs produces on after_tool_call (the same shape the control plane stores):
 *   { gateway, at (ISO), agent_id, run_id, tool_call_id, session_key_digest, tool, risk, task_id, params_digest, outcome ('ok'|'error'|'unknown'), duration_ms }
 * MAPPING
 *   record                       -> { type:'tool_call', name: tool, args_hash: params_digest, result_hash: null, ts: Date.parse(at) | null, status: outcome,
 *                                     call_id: tool_call_id, run_id, agent_id, risk, task_id }
 * The audit record is METADATA ONLY (no params, no result), so by itself it can prove that a search was CALLED but not that it returned anything. To
 * get receipts / compute events the host passes the results it saw in the same hook (`results`: an object or Map keyed by tool_call_id, value =
 * { params, result } where `result` is the tool's `details` object, { ok, result }):
 *   hq__knowledge_search ok       -> { type:'retrieval_receipt', call_id, query, record_ids:[record_id], source_ids:[source], bodies:{record_id: body}, body_sha256:{...} }
 *                                     (zero records -> a receipt with empty record_ids = EMPTY_RETRIEVAL; an error / refused call -> no receipt)
 *   hq__compute ok                -> { type:'compute', call_id, op, inputs: params, result, input_sha256, result_sha256 }
 * `attachments` ([{name, text, sha256?}]) become { type:'attachment' } events; `taskText` (the owner's own message) becomes an attachment named 'task_text'
 * so the numbers the owner wrote count as evidence. Everything is optional; unknown shapes are skipped (never throws).
 */
export function buildJournalFromAudit(events, { results, attachments, taskText } = {}) {
  const journal = [];
  try {
    const get = (id) => (results instanceof Map ? results.get(id) : (isObj(results) && Object.hasOwn(results, id) ? results[id] : undefined));
    for (const e of Array.isArray(events) ? events.slice(0, LIMITS.MAX_EVENTS) : []) {
      if (!isObj(e) || typeof e.tool !== 'string') continue;
      const ts = Date.parse(e.at); const name = e.tool;
      journal.push({ type: 'tool_call', name, args_hash: e.params_digest ?? null, result_hash: null, ts: Number.isFinite(ts) ? ts : null, status: e.outcome ?? 'unknown', call_id: e.tool_call_id ?? null, run_id: e.run_id ?? null, agent_id: e.agent_id ?? null, risk: e.risk ?? null, task_id: e.task_id ?? null });
      const r = e.tool_call_id != null ? get(e.tool_call_id) : undefined;
      if (!isObj(r) || e.outcome === 'error') continue;
      const out = isObj(r.result) ? r.result : null;
      if (isKnowledgeSearch(name) && out && out.ok === true && isObj(out.result) && Array.isArray(out.result.records)) {
        const recs = out.result.records.filter((k) => isObj(k) && typeof k.record_id === 'string');
        const bodies = {}; const hashes = {};
        for (const k of recs) if (typeof k.body === 'string') { bodies[k.record_id] = k.body; hashes[k.record_id] = sha256Hex(k.body); }
        journal.push({ type: 'retrieval_receipt', call_id: e.tool_call_id, query: out.result.query ?? null, record_ids: recs.map((k) => k.record_id), source_ids: recs.map((k) => (typeof k.source === 'string' ? k.source : '')), bodies, body_sha256: hashes });
      } else if (toolBase(name) === 'hq__compute' && out && out.ok === true && isObj(out.result) && typeof out.result.result === 'string') {
        journal.push({ type: 'compute', call_id: e.tool_call_id, op: out.result.op ?? null, inputs: isObj(r.params) ? r.params : null, result: out.result.result, input_sha256: out.result.input_sha256 ?? null, result_sha256: out.result.result_sha256 ?? null });
      }
    }
    if (Array.isArray(attachments)) for (const a of attachments) if (isObj(a) && typeof a.name === 'string' && typeof a.text === 'string') journal.push({ type: 'attachment', name: a.name, text: a.text, ...(typeof a.sha256 === 'string' ? { sha256: a.sha256 } : {}) });
    if (typeof taskText === 'string' && taskText) journal.push({ type: 'attachment', name: 'task_text', text: taskText });
  } catch { /* never throws: a partial journal is judged as it stands */ }
  return journal;
}

// ---- K-1 ------------------------------------------------------------------------------------------------------------------------------
/** checkRetrieval(journal, classification) -> { ok, required, code?, detail?, receipts, records } */
export function checkRetrieval(journal, classification) {
  try {
    const ix = indexJournal(journal);
    const required = !!(classification && classification.required);
    const records = [...ix.records.values()].filter((r) => !(typeof r.body === 'string' && !r.body.trim() && !r.tampered));
    const base = { required, receipts: ix.receipts.length, records: records.length };
    if (!required) return { ok: true, ...base };
    if (records.length > 0) return { ok: true, ...base };
    const searched = ix.toolCalls.filter((c) => isKnowledgeSearch(c.name) && !/^(error|refused)/.test(c.status)).length;
    if (ix.receipts.length > 0) return { ok: false, ...base, code: 'EMPTY_RETRIEVAL', detail: `${ix.receipts.length} retrieval receipt(s), none with a record` };
    return { ok: false, ...base, code: 'NO_RETRIEVAL', detail: searched ? `${searched} knowledge search call(s) but no retrieval receipt in the journal` : 'no knowledge search in the run' };
  } catch (e) { return { ok: false, required: true, receipts: 0, records: 0, code: 'INTERNAL', detail: e instanceof GateInputError ? e.detail : 'unexpected error' }; }
}

// ---- K-2 / K-3 ------------------------------------------------------------------------------------------------------------------------
/** checkClaims(journal, claims, {required}) -> { ok, problems:[{code, detail, index}], undocumented:[{index, text}], verified:n } */
export function checkClaims(journal, claims, { required = false } = {}) {
  const res = { ok: true, problems: [], undocumented: [], verified: 0 };
  try {
    const ix = indexJournal(journal);
    const list = Array.isArray(claims) ? claims : [];
    if (list.length > LIMITS.MAX_CLAIMS) throw new GateInputError(`more than ${LIMITS.MAX_CLAIMS} claims`);
    if (required && list.length === 0) res.problems.push({ code: 'CLAIMS_MISSING', detail: 'the report carries no claims ledger for a classified task', index: -1 });
    const cache = new Map();
    const normOf = (key, text) => { if (!cache.has(key)) cache.set(key, normalizeForMatch(text)); return cache.get(key); };
    const bad = (code, detail, index) => res.problems.push({ code, detail, index });
    list.forEach((c, index) => {
      if (!isObj(c) || typeof c.ref !== 'string' || !c.ref) return bad('CLAIM_REF_UNKNOWN', 'claim has no ref', index);
      if (!CLAIM_KINDS.includes(c.kind)) return bad('CLAIM_REF_UNKNOWN', `claim kind must be one of ${CLAIM_KINDS.join('|')}`, index);
      const ref = c.ref;
      if (ref.length > LIMITS.MAX_REF) return bad('CLAIM_REF_UNKNOWN', 'ref too long', index);
      if (ref === 'undocumented') { res.undocumented.push({ index, text: clip(c.text, 120) }); return undefined; }
      // resolve the ref
      let kind = null; let body = null; let why = null;
      if (ix.records.has(ref)) { const r = ix.records.get(ref); kind = 'record'; body = r.body; if (r.tampered) why = 'the journal body does not match its recorded hash'; else if (body === null) why = 'the journal holds no body text for this record'; }
      else if (ix.attachments.some((a) => a.name === ref)) { const a = ix.attachments.find((x) => x.name === ref); kind = 'attachment'; body = a.text; if (a.tampered) why = 'the journal attachment does not match its recorded hash'; else if (body === null) why = 'no text for this attachment'; }
      else if (ref.startsWith('compute:')) {
        const h = ref.slice(8).toLowerCase();
        if (/^[0-9a-f]{8,64}$/.test(h) && ix.computes.some((k) => (k.input_sha256 && k.input_sha256.startsWith(h)) || (k.result_sha256 && k.result_sha256.startsWith(h)))) kind = 'compute';
      }
      if (!kind) return bad('CLAIM_REF_UNKNOWN', `ref ${JSON.stringify(clip(ref, 60))} is not a retrieved record, an attachment or a recorded compute`, index);
      if (kind === 'compute') { res.verified++; return undefined; }
      const needsQuote = QUOTE_KINDS.includes(c.kind);
      const hasQuote = typeof c.quote === 'string' && c.quote.trim() !== '';
      if (!hasQuote) { if (needsQuote) return bad('QUOTE_NOT_FOUND', `a ${c.kind} claim needs a verbatim quote from ${JSON.stringify(clip(ref, 40))}`, index); res.verified++; return undefined; }
      const q = c.quote;
      if (q.length > LIMITS.MAX_QUOTE * 4 || normalizeForMatch(q).length > LIMITS.MAX_QUOTE) return bad('QUOTE_NOT_FOUND', `quote longer than ${LIMITS.MAX_QUOTE} characters`, index);
      if (hasHidden(q) || hasHidden(q.normalize('NFKC'))) return bad('QUOTE_NOT_FOUND', 'the quote contains hidden or direction-control characters', index);
      const nq = normalizeForMatch(q);
      if (nq.length < LIMITS.MIN_QUOTE) return bad('QUOTE_NOT_FOUND', `quote shorter than ${LIMITS.MIN_QUOTE} characters`, index);
      if (why) return bad('QUOTE_NOT_FOUND', why, index);
      if (!normOf(ref, body).includes(nq)) {
        const mixed = /[Ͱ-ϿЀ-ӿ]/u.test(q) && /[A-Za-z]/.test(q);
        return bad('QUOTE_NOT_FOUND', `quote ${JSON.stringify(clip(q, 60))} does not appear verbatim in ${JSON.stringify(clip(ref, 40))}${mixed ? ' (it mixes Latin with Cyrillic/Greek look-alike letters)' : ''}`, index);
      }
      res.verified++; return undefined;
    });
    res.ok = res.problems.length === 0;
  } catch (e) { res.ok = false; res.problems.push({ code: 'INTERNAL', detail: e instanceof GateInputError ? e.detail : 'unexpected error', index: -1 }); }
  return res;
}

// ---- N-1 ------------------------------------------------------------------------------------------------------------------------------
function evidenceNumbers(ix, { retrievalNumbers = true } = {}) {
  const set = new Set();
  const add = (text) => { if (typeof text === 'string' && text) for (const t of extractNumbers(text, { strict: false })) set.add(t.canon); };
  for (const a of ix.attachments) add(a.text);
  const walk = (v, depth = 0) => { if (depth > 6) return; if (typeof v === 'string') add(v); else if (typeof v === 'number' && Number.isFinite(v)) add(String(v)); else if (Array.isArray(v)) v.slice(0, 5000).forEach((x) => walk(x, depth + 1)); else if (isObj(v)) for (const x of Object.values(v)) walk(x, depth + 1); };
  for (const c of ix.computes) { walk(c.inputs); add(c.result); }
  if (retrievalNumbers) for (const r of ix.records.values()) add(r.body);
  return set;
}

// Inline arithmetic: "A + B + C = X". Operators: + - − – (additive; - − – need a space on both sides), × x X * (multiplicative; x X need spaces), ÷ / (division, two operands;
// / needs spaces). Mixed additive / multiplicative chains and anything with a % are not interpreted (skipped, not failed).
const ADD = new Set(['+', '-', '−', '–']); const MUL = new Set(['×', 'x', 'X', '*']); const DIV = new Set(['÷', '/']); const SPACED = new Set(['-', '−', '–', 'x', 'X', '/']);
const fracLen = (raw) => { const i = raw.indexOf('.'); return i < 0 ? 0 : Math.min(raw.length - i - 1, 20); };
function findEquations(src, toks) {
  const byEnd = new Map(); const byStart = new Map();
  for (const t of toks) { byEnd.set(t.end, t); if (!byStart.has(t.start)) byStart.set(t.start, t); }
  const eqs = [];
  for (let e = src.indexOf('='); e >= 0 && eqs.length < 5000; e = src.indexOf('=', e + 1)) {
    if (src[e - 1] === '=' || src[e + 1] === '=' || src[e - 1] === '<' || src[e - 1] === '>' || src[e - 1] === '!') continue;
    let p = e + 1; while (p < src.length && src[p] === ' ' && p - e < 4) p++;
    const X = byStart.get(p); if (!X) continue;
    let q = e - 1; while (q >= 0 && src[q] === ' ' && e - q < 4) q--;
    let t = byEnd.get(q + 1); if (!t) continue;
    const operands = [t]; const ops = [];
    while (operands.length < 50) {
      let r = t.start - 1; let sp1 = 0; while (r >= 0 && src[r] === ' ' && sp1 < 4) { r--; sp1++; }
      const op = src[r]; if (!(ADD.has(op) || MUL.has(op) || DIV.has(op))) break;
      let r2 = r - 1; let sp2 = 0; while (r2 >= 0 && src[r2] === ' ' && sp2 < 4) { r2--; sp2++; }
      const prev = byEnd.get(r2 + 1); if (!prev) break;
      if (SPACED.has(op) && !(sp1 > 0 && sp2 > 0)) break;
      ops.unshift(op); operands.unshift(prev); t = prev;
    }
    if (operands.length < 2) continue;
    eqs.push({ operands, ops, X, text: src.slice(operands[0].start, X.end) });
  }
  return eqs;
}
/** The exact value of a chain with compute.mjs, or null when the chain is not interpretable. */
function evalChain(eq) {
  const vals = eq.operands.map((o) => o.canon); const { ops } = eq;
  try {
    if (ops.every((o) => ADD.has(o))) {
      if (ops.every((o) => o === '+')) return { exact: compute({ op: 'sum', values: vals }).result };
      let acc = vals[0];
      for (let i = 0; i < ops.length; i++) acc = compute({ op: ops[i] === '+' ? 'sum' : 'sub', ...(ops[i] === '+' ? { values: [acc, vals[i + 1]] } : { a: acc, b: vals[i + 1] }) }).result;
      return { exact: acc };
    }
    if (ops.every((o) => MUL.has(o))) { let acc = vals[0]; for (let i = 1; i < vals.length; i++) acc = compute({ op: 'mul', a: acc, b: vals[i] }).result; return { exact: acc, roundable: true }; }
    if (ops.length === 1 && DIV.has(ops[0])) {
      const dp = fracLen(eq.X.raw); const r = compute({ op: 'div', a: vals[0], b: vals[1], dp }).result;
      return { exact: r, rounded: true };
    }
  } catch { /* DIVISION_BY_ZERO / range: not interpretable */ }
  return null;
}
/** inlineArithmetic(text, evidence:Set<canon>) -> { derived: Map<canon, expression>, mismatches:[{expression, claimed, computed}] } */
export function inlineArithmetic(text, evidence) {
  const out = { derived: new Map(), mismatches: [] };
  const src = numericText(text); if (src.length > LIMITS.MAX_TEXT) throw new GateInputError('text_too_large');
  const toks = extractNumbers('', { strict: false, pieces: false, _src: src });
  const eqs = findEquations(src, toks); if (!eqs.length) return out;
  const known = new Set(evidence);
  const verified = (o) => o.digits < 4 || known.has(o.canon);
  const judge = (eq) => {
    if (!eq.operands.every(verified)) return null;
    const r = evalChain(eq); if (!r) return null;
    const want = eq.X.canon; const exact = canonOfString(r.exact);
    if (exact === want) return { ok: true };
    if (r.roundable) { try { if (canonOfString(compute({ op: 'round', value: r.exact, dp: fracLen(eq.X.raw) }).result) === want) return { ok: true }; } catch { /* fall through */ } }
    return { ok: false, computed: r.exact };
  };
  for (let pass = 0; pass < 3; pass++) {                       // a derived X may be an operand of a later line
    let grew = false;
    for (const eq of eqs) { if (known.has(eq.X.canon)) continue; const j = judge(eq); if (j?.ok) { known.add(eq.X.canon); out.derived.set(eq.X.canon, clip(eq.text, 120)); grew = true; } }
    if (!grew) break;
  }
  for (const eq of eqs) { const j = judge(eq); if (j && !j.ok) out.mismatches.push({ expression: clip(eq.text, 120), claimed: eq.X.raw, computed: j.computed, canon: eq.X.canon }); else if (j?.ok && !out.derived.has(eq.X.canon) && !evidence.has(eq.X.canon)) out.derived.set(eq.X.canon, clip(eq.text, 120)); }
  return out;
}
/** checkNumbers(journal, text, {retrievalNumbers=true, derived?:Iterable<canon>, covered?:Iterable<canon>}) ->
 *  { ok, checked, unverified:[{raw, canon}], derived:[{canon, expression}], mismatches:[{expression, claimed, computed}] }
 *  `derived`: numbers already verified by a reproduced formula; `covered`: numbers another finding already reports (not listed again). */
export function checkNumbers(journal, text, opts = {}) {
  try {
    const ix = indexJournal(journal);
    const t = String(text ?? ''); if (t.length > LIMITS.MAX_SUMMARY * 2) throw new GateInputError('text too large for the number check');
    const evidence = evidenceNumbers(ix, opts);
    const extra = new Set(opts.derived ?? []); const covered = new Set(opts.covered ?? []);
    const base = new Set([...evidence, ...extra]);
    const arith = inlineArithmetic(t, base);
    for (const m of arith.mismatches) covered.add(m.canon);                  // reported once, as RECOMPUTE_MISMATCH
    const nums = extractNumbers(t, { strict: true });
    const seen = new Set(); const unverified = [];
    for (const n of nums) if (!base.has(n.canon) && !arith.derived.has(n.canon) && !covered.has(n.canon) && !seen.has(n.canon)) { seen.add(n.canon); unverified.push({ raw: n.raw, canon: n.canon }); }
    const derived = [...arith.derived].map(([canon, expression]) => ({ canon, expression }));
    return { ok: unverified.length === 0 && arith.mismatches.length === 0, checked: nums.length, unverified, derived, mismatches: arith.mismatches };
  } catch (e) { return { ok: false, checked: 0, unverified: [], derived: [], mismatches: [], error: e instanceof GateInputError ? e.detail : 'unexpected error' }; }
}

// ---- N-2 ------------------------------------------------------------------------------------------------------------------------------
function canonOfString(s) { const t = extractNumbers(String(s ?? '').trim(), { strict: false, pieces: false }); return t.length === 1 ? t[0].canon : null; }
/** recompute(journal, formulas, {retrievalNumbers}) -> { ok, checked, mismatches:[{label, claimed, recomputed?, detail}], reproduced:[{label, canon, result, inputsVerified}] }
 *  formulas = [{ args: <hq__compute arguments>, claimed: '12,070.59', label? }]. The journal's own compute events that carry `inputs` are re-run too
 *  (a recorded result / hash that does not reproduce is a mismatch) unless an event says `recompute:false`. Arithmetic is lib/compute.mjs only.
 *  `reproduced` lists formulas whose claimed value equals compute's; inputsVerified = every >= 4-digit input is a verified literal. */
export function recompute(journal, formulas, opts = {}) {
  const out = { ok: true, checked: 0, mismatches: [], reproduced: [] };
  try {
    const ix = indexJournal(journal);
    const list = Array.isArray(formulas) ? formulas : [];
    if (list.length > LIMITS.MAX_FORMULAS) throw new GateInputError(`more than ${LIMITS.MAX_FORMULAS} formulas`);
    const mm = (label, claimed, recomputed, detail, extra = {}) => out.mismatches.push({ label, claimed: claimed ?? null, ...(recomputed !== undefined ? { recomputed } : {}), detail, ...extra });
    ix.computes.forEach((k, i) => {
      if (!k.recompute || !k.inputs || k.result === null) return;
      out.checked++;
      try {
        const r = compute(k.inputs);
        if (r.result !== k.result && canonOfString(r.result) !== canonOfString(k.result)) mm(`journal compute #${i}`, k.result, r.result, 'the recorded result does not reproduce');
        else if (k.input_sha256 && r.input_sha256 !== k.input_sha256) mm(`journal compute #${i}`, k.result, r.result, 'input_sha256 does not match the recorded inputs');
        else if (k.result_sha256 && r.result_sha256 !== k.result_sha256) mm(`journal compute #${i}`, k.result, r.result, 'result_sha256 does not match the recorded result');
      } catch (e) { mm(`journal compute #${i}`, k.result, undefined, e instanceof ComputeError ? `recorded inputs are refused by compute (${e.code})` : 'unexpected error'); }
    });
    let evidence = null;
    list.forEach((f, i) => {
      const label = isObj(f) && typeof f.label === 'string' ? clip(f.label, 40) : `formula #${i}`;
      if (!isObj(f) || !isObj(f.args) || typeof f.claimed !== 'string') { mm(label, null, undefined, 'a formula needs args (object) and claimed (string)'); return; }
      out.checked++;
      try {
        const r = compute(f.args); const c = canonOfString(f.claimed);
        if (c === null || c !== canonOfString(r.result)) { mm(label, f.claimed, r.result, `claimed ${clip(f.claimed, 40)} but compute gives ${r.result}`, c !== null ? { canon: c } : {}); return; }
        evidence ??= evidenceNumbers(ix, opts);
        const inputs = []; const walk = (v, d = 0) => { if (d > 6) return; if (typeof v === 'string') inputs.push(...extractNumbers(v, { strict: false, pieces: false })); else if (Array.isArray(v)) v.forEach((x) => walk(x, d + 1)); else if (isObj(v)) for (const [k2, x] of Object.entries(v)) if (k2 !== 'op' && k2 !== 'dp') walk(x, d + 1); };
        walk(f.args);
        out.reproduced.push({ label, canon: c, result: r.result, inputsVerified: inputs.every((n) => n.digits < 4 || evidence.has(n.canon)) });
      } catch (e) { mm(label, f.claimed, undefined, e instanceof ComputeError ? `compute refuses the formula (${e.code})` : 'unexpected error'); }
    });
    out.ok = out.mismatches.length === 0;
  } catch (e) { out.ok = false; out.mismatches.push({ label: 'internal', claimed: null, detail: e instanceof GateInputError ? e.detail : 'unexpected error', internal: true }); }
  return out;
}

// ---- feedback -------------------------------------------------------------------------------------------------------------------------
const FEEDBACK = {
  NO_RETRIEVAL: ['Search the knowledge library (hq__knowledge_search) for the rules this task depends on, then redo the report from what you retrieved.', 'ابحث في مكتبة المعرفة (hq__knowledge_search) عن الأنظمة والمعايير التي تعتمد عليها المهمة، ثم أعد صياغة التقرير مما استرجعته.'],
  EMPTY_RETRIEVAL: ['Your knowledge search returned no records. Search again with different terms; if the library has nothing, say so explicitly and mark the claims "undocumented".', 'بحثك في المعرفة لم يُرجع أي سجل. أعد البحث بكلمات مختلفة؛ وإن لم تجد شيئًا فاذكر ذلك صراحة وسمِّ الادعاءات "undocumented".'],
  CLAIMS_MISSING: ['Add a claims ledger: one entry per regulatory / rate / date / standard / numeric statement, {text, kind, ref, quote}.', 'أضف دفتر ادعاءات: بندًا لكل ادعاء نظامي أو نسبة أو تاريخ أو معيار أو رقم، بصيغة {text, kind, ref, quote}.'],
  CLAIM_REF_UNKNOWN: ['Fix the ref: it must be a record id you actually retrieved, an attachment name, compute:<hash> of a compute you ran, or "undocumented".', 'صحّح المرجع: يجب أن يكون معرّف سجل استرجعته فعلًا، أو اسم مرفق، أو compute:<hash> لحساب نفّذته، أو "undocumented".'],
  QUOTE_NOT_FOUND: ['Replace the quote with a verbatim excerpt (10-300 characters) copied from the body of that same ref, or mark the claim "undocumented".', 'استبدل الاقتباس بمقطع حرفي (10 إلى 300 حرفًا) منسوخ من نص المرجع نفسه، أو سمِّ الادعاء "undocumented".'],
  UNVERIFIED_NUMBER: ['Every figure of 4+ digits must come from an attachment or from hq__compute. Run hq__compute for it (or quote the attachment) and use its exact result.', 'كل رقم من 4 خانات فأكثر يجب أن يأتي من مرفق أو من hq__compute. نفّذ الحساب بـ hq__compute (أو انقله من المرفق) واستعمل ناتجه كما هو.'],
  RECOMPUTE_MISMATCH: ['A figure does not reproduce under deterministic recomputation. Re-run hq__compute and report its exact result.', 'رقم لا يُعاد إنتاجه بإعادة الحساب الحتمية. أعد التنفيذ بـ hq__compute واعتمد ناتجه كما هو.'],
  WAIVER_REFUSED: ['The no_research_needed waiver was refused. Either give a plain 10-200 character reason (one waiver per task) or search the knowledge library and add the claims ledger.', 'رُفض إعفاء no_research_needed. أعطِ سببًا نصيًا واضحًا من 10 إلى 200 حرفًا (إعفاء واحد لكل مهمة) أو ابحث في مكتبة المعرفة وأضف دفتر الادعاءات.'],
  INTERNAL: ['The evidence check could not be completed; the report is held for human review.', 'تعذّر إكمال فحص الأدلة؛ يُحجز التقرير لمراجعة بشرية.'],
};
function buildFeedback(reasons, lang = 'both') {
  if (!reasons.length) return '';
  const lines = ['EVIDENCE GATE: the report cannot be accepted yet. / بوابة الأدلة: لا يمكن اعتماد التقرير بعد.'];
  for (const r of reasons) {
    const [en, ar] = FEEDBACK[r.code] ?? FEEDBACK.INTERNAL;
    lines.push(`- ${r.code}: ${clip(r.detail, 200)}`);
    if (lang !== 'ar') lines.push(`  ${en}`);
    if (lang !== 'en') lines.push(`  ${ar}`);
  }
  return lines.join('\n');
}

// ---- evaluate -------------------------------------------------------------------------------------------------------------------------
const hasCompute = (tools) => Array.isArray(tools) && tools.some((t) => toolBase(t) === 'hq__compute' || toolBase(t) === 'compute');
/**
 * evaluate(journal, report, opts) -> { verdict, reasons:[{code, detail, ...}], advisories:[...], info:[{code, detail, ...}], waiver, feedback, notes }
 * report: { summary, claims?, outcome, formulas?, no_research_needed?: { reason } }
 * opts: { task, classification, formulas, availableTools, enforceNumbers = 'auto'|'always', retrievalNumbers = true, waiversUsed = 0, maxWaivers = 1,
 *         blockOn = DEFAULT_BLOCK_ON, enforceOnAllOutcomes = false, lang = 'both' }
 * K-1 / CLAIMS_MISSING are enforced for outcome 'completed' (a report that honestly says partial / blocked / needs_owner is not asserting completion;
 * fabrication checks - quotes, refs, inline arithmetic, recompute - always apply). opts.enforceOnAllOutcomes = true enforces them for every outcome.
 * UNVERIFIED_NUMBER findings are enforced only for a classified task whose availableTools contain hq__compute (see header); otherwise they are `advisories`.
 */
export function evaluate(journal, report, opts = {}) {
  const fail = (detail) => ({ verdict: 'blocked', reasons: [{ code: 'INTERNAL', detail }], advisories: [], info: [], waiver: { requested: false }, feedback: buildFeedback([{ code: 'INTERNAL', detail }], 'both'), notes: { classification: null, undocumented: [], stats: {} } });
  try {
    if (!isObj(report)) return fail('bad_input: report must be an object');
    const o = isObj(opts) ? opts : {};
    const summary = typeof report.summary === 'string' ? report.summary : '';
    if (summary.length > LIMITS.MAX_SUMMARY) return fail(`bad_input: summary longer than ${LIMITS.MAX_SUMMARY} characters`);
    const classification = isObj(o.classification) ? o.classification : (o.task ? classifyTask(o.task) : { classes: [], required: false });
    const enforce = report.outcome === 'completed' || o.enforceOnAllOutcomes === true || report.outcome === undefined;
    const reasons = []; const advisories = []; const info = []; const stats = {};
    const add = (r) => { if (reasons.length < LIMITS.MAX_REASONS) reasons.push(r); else stats.reasons_truncated = (stats.reasons_truncated ?? 0) + 1; };

    // ---- K-1, K-2 / K-3
    const k1 = checkRetrieval(journal, { required: classification.required });
    stats.receipts = k1.receipts; stats.records = k1.records;
    if (k1.code === 'INTERNAL') return fail(k1.detail);
    if (!k1.ok && enforce) add({ code: k1.code, detail: k1.detail });
    const claims = Array.isArray(report.claims) ? report.claims : [];
    const kc = checkClaims(journal, claims, { required: classification.required && enforce });
    for (const p of kc.problems) { if (p.code === 'INTERNAL') return fail(p.detail); add({ code: p.code, detail: p.detail, ...(p.index >= 0 ? { claim: p.index } : {}) }); }
    stats.claims = claims.length; stats.claims_verified = kc.verified;

    // ---- N-2 first (its reproduced formulas are origins for N-1)
    const formulas = [...(Array.isArray(o.formulas) ? o.formulas : []), ...(Array.isArray(report.formulas) ? report.formulas : [])];
    const kr = recompute(journal, formulas, { retrievalNumbers: o.retrievalNumbers !== false });
    const derived = new Set(); const covered = new Set();
    for (const m of kr.mismatches) { if (m.internal) return fail(m.detail); add({ code: 'RECOMPUTE_MISMATCH', detail: `${m.label}: ${m.detail}` }); if (m.canon) covered.add(m.canon); }
    for (const f of kr.reproduced) if (f.inputsVerified) { derived.add(f.canon); info.push({ code: 'DERIVED_VERIFIED', detail: `${f.label}: ${f.result} reproduced by compute from verified inputs`, number: f.result }); }
    stats.recomputed = kr.checked;

    // ---- N-1 (+ inline arithmetic)
    const text = summary + '\n' + claims.map((c) => (isObj(c) && typeof c.text === 'string' ? c.text : '')).join('\n');
    const kn = checkNumbers(journal, text, { retrievalNumbers: o.retrievalNumbers !== false, derived, covered });
    if (kn.error) return fail(kn.error);
    stats.numbers_checked = kn.checked;
    for (const m of kn.mismatches) add({ code: 'RECOMPUTE_MISMATCH', detail: `inline arithmetic "${m.expression}": the line says ${m.claimed} but compute gives ${m.computed}` });
    for (const d of kn.derived) info.push({ code: 'DERIVED_VERIFIED', detail: `${d.expression} reproduced by compute from verified operands`, number: d.canon });
    const toolsKnown = Array.isArray(o.availableTools); const canComply = hasCompute(o.availableTools);
    const enforceNumbers = o.enforceNumbers === 'always' || (classification.required && canComply);
    const why = enforceNumbers ? '' : (!classification.required ? 'the task is not classified' : (!toolsKnown ? 'the tool set of the agent is unknown' : 'hq__compute was not available to the agent'));
    for (const u of kn.unverified) {
      const detail = `the number ${u.raw} is not in any attachment, compute input or result, and no inline arithmetic or supplied formula reproduces it`;
      if (enforceNumbers) add({ code: 'UNVERIFIED_NUMBER', detail, number: u.raw }); else advisories.push({ code: 'UNVERIFIED_NUMBER', severity: 'advisory', detail: `${detail} (advisory: ${why})`, number: u.raw });
    }

    // ---- no_research_needed waiver (only the retrieval / claims-ledger reasons can be waived)
    let waiver = { requested: false };
    if (report.no_research_needed !== undefined) {
      const nr = report.no_research_needed; waiver = { requested: true, accepted: false, applied: false };
      const reason = isObj(nr) && typeof nr.reason === 'string' ? nr.reason.trim() : '';
      const used = Number.isInteger(o.waiversUsed) && o.waiversUsed >= 0 ? o.waiversUsed : 0; const max = Number.isInteger(o.maxWaivers) && o.maxWaivers >= 0 ? o.maxWaivers : 1;
      let refuse = null;
      if (reason.length < 10 || reason.length > 200) refuse = 'no_research_needed.reason is required: 10..200 characters saying why no knowledge lookup is needed';
      else if (hasHidden(reason) || hasHidden(reason.normalize('NFKC'))) refuse = 'no_research_needed.reason contains hidden or direction-control characters';
      else if (used >= max) refuse = `the per-task waiver cap is reached (${used} of ${max} used)`;
      if (refuse) { add({ code: 'WAIVER_REFUSED', detail: refuse }); waiver.refused = refuse; }
      else {
        waiver = { requested: true, accepted: true, reason: clip(reason, 200), suppressed: [], applied: false, used_before: used, used_after: used, max };
        for (let k = reasons.length - 1; k >= 0; k--) if (WAIVABLE.includes(reasons[k].code)) { waiver.suppressed.unshift(reasons[k].code); reasons.splice(k, 1); }
        waiver.applied = waiver.suppressed.length > 0; if (waiver.applied) waiver.used_after = used + 1;
        info.push({ code: 'WAIVER_ACCEPTED', detail: `${waiver.applied ? 'waived ' + waiver.suppressed.join(', ') : 'nothing needed waiving'}: ${waiver.reason}` });
      }
    }

    const block = new Set(Array.isArray(o.blockOn) ? o.blockOn : DEFAULT_BLOCK_ON);
    const verdict = reasons.some((r) => block.has(r.code)) ? 'blocked' : (reasons.length ? 'needs_review' : (waiver.applied ? 'pass_with_waiver' : 'pass'));
    return { verdict, reasons, advisories, info, waiver, feedback: buildFeedback(reasons, o.lang), notes: { classification, undocumented: kc.undocumented, stats } };
  } catch (e) { return fail(e instanceof GateInputError ? e.detail : 'unexpected error'); }
}
