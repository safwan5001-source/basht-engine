// Evidence Gate (lib/evidence-gate.mjs): one test group per rule (K-1, K-2, K-3, N-1, N-2, V-1 inputs) plus adversarial cases.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  classifyTask, buildJournalFromAudit, checkRetrieval, checkClaims, checkNumbers, recompute, evaluate, extractNumbers, normalizeForMatch, canonicalNumber,
  LIMITS, REASON_CODES,
} from '../lib/evidence-gate.mjs';
import { compute } from '../lib/compute.mjs';
import { hasHidden, skeleton, HIDDEN } from '../lib/hidden-chars.mjs';
import { skeleton as cpSkeleton } from '../lib/cp-tools.mjs';

const sha = (s) => createHash('sha256').update(s, 'utf8').digest('hex');
const codes = (r) => r.reasons.map((x) => x.code);
const BODY = 'Withholding tax: technical and consultative services are subject to 5% withholding tax. Royalties are subject to 15%. Registration threshold is SAR 375,000.';
const BODY_AR = 'تخضع الخدمات الفنية والاستشارية لضريبة استقطاع بنسبة ٥٪ ويخضع الإتاوات لنسبة ١٥٪ من المبلغ الإجمالي.';
const receipt = (extra = {}) => ({ type: 'retrieval_receipt', record_ids: ['rec-1', 'rec-2'], source_ids: ['zatca-wht', 'zatca-ar'], bodies: { 'rec-1': BODY, 'rec-2': BODY_AR }, ...extra });
const att = (name, text) => ({ type: 'attachment', name, text, sha256: sha(text) });
const comp = (args) => { const r = compute(args); return { type: 'compute', op: args.op, inputs: args, result: r.result, input_sha256: r.input_sha256, result_sha256: r.result_sha256 }; };
const TAXED = { classes: ['tax'], required: true };

// ---- classification ------------------------------------------------------------------------------------------------------------------
test('classifyTask: tax / VAT / withholding in Arabic and English', () => {
  for (const [title, cls] of [['إقرار ضريبة القيمة المضافة للربع الرابع', 'tax'], ['Prepare the VAT return for Q4', 'tax'], ['احسب ضريبة الاستقطاع على فاتورة أجنبية', 'withholding'],
    ['gross-up the net contract amount', 'withholding'], ['ZATCA e-invoicing phase 2 readiness', 'tax'], ['حساب الزكاة', 'tax']]) {
    const c = classifyTask({ title, brief: '' }); assert.ok(c.classes.includes(cls), `${title} -> ${c.classes}`); assert.equal(c.required, true);
  }
});
test('classifyTask: regulatory, deployment, advertising licence, security evidence', () => {
  assert.ok(classifyTask({ title: 'PDPL breach notification duties' }).classes.includes('regulatory'));
  assert.ok(classifyTask({ title: 'map controls to NIST SP 800-53 and ISO 27001' }).classes.includes('regulatory'));
  assert.ok(classifyTask({ title: 'الامتثال لنظام حماية البيانات الشخصية' }).classes.includes('regulatory'));
  assert.ok(classifyTask({ title: 'deployment plan with rollback' }).classes.includes('deployment'));
  assert.ok(classifyTask({ brief: 'خطة نشر وخطة تراجع، يرافقها ترحيل لقاعدة البيانات' }).classes.includes('deployment'));
  assert.ok(classifyTask({ title: 'ترخيص إعلان مؤثر على سناب' }).classes.includes('advertising_licence'));
  assert.ok(classifyTask({ title: 'advertising campaign needs a licence?' }).classes.includes('advertising_licence'));
  assert.ok(classifyTask({ title: 'تقييم الثغرات الأمنية وحادثة تسرب' }).classes.includes('security_evidence'));
  assert.ok(classifyTask({ title: 'review CVE-2026-1234 exposure' }).classes.includes('security_evidence'));
});
test('classifyTask: category alone classifies; over-classify is intended, plain work is not required', () => {
  assert.deepEqual(classifyTask({ title: 'x', category: 'tax' }).classes, ['tax']);
  assert.deepEqual(classifyTask({ title: 'x', category: 'الامتثال' }).classes, ['regulatory']);
  assert.equal(classifyTask({ title: 'Write a short welcome message for the new storefront' }).required, false);
  assert.equal(classifyTask({ title: 'جدول النشر على سناب وانستغرام لحملة الصيف' }).classes.includes('deployment'), false, 'a marketing publishing schedule is not a deployment');
  assert.equal(classifyTask({ title: 'مراجعة منشورات الصفحة' }).required, false);
});
test('classifyTask never throws and is bounded', () => {
  for (const v of [undefined, null, 5, 'str', [], { title: { a: 1 } }, { brief: 12 }]) assert.doesNotThrow(() => classifyTask(v));
  const t0 = Date.now(); const c = classifyTask({ title: 'a'.repeat(5_000_000), brief: 'VAT ' + 'ب'.repeat(5_000_000) }); assert.ok(Date.now() - t0 < 2000); assert.equal(typeof c.required, 'boolean');
});

// ---- audit adapter -------------------------------------------------------------------------------------------------------------------------
test('buildJournalFromAudit: audit records become tool_call events; results enrich them into receipts / compute events', () => {
  const rec = (o) => ({ gateway: 'TD-A', at: '2026-12-01T10:00:00.000Z', agent_id: 'mizan', run_id: 'r1', tool_call_id: 'c1', tool: 'hq__knowledge_search', risk: 'read', task_id: null, params_digest: 'd'.repeat(64), outcome: 'ok', duration_ms: 12, ...o });
  const events = [rec({}), rec({ tool_call_id: 'c2', tool: 'hq__compute' }), rec({ tool_call_id: 'c3', tool: 'hq__knowledge_search', outcome: 'error' }), { junk: 1 }, null, rec({ tool_call_id: 'c4', tool: 'hq__task_read' })];
  const r2 = compute({ op: 'sum', values: ['1', '2'] });
  const results = { c1: { params: { query: 'wht' }, result: { ok: true, result: { query: 'wht', records: [{ record_id: 'rec-9', source: 'zatca', body: BODY }] } } },
    c2: { params: { op: 'sum', values: ['1', '2'] }, result: { ok: true, result: r2 } } };
  const j = buildJournalFromAudit(events, { results, attachments: [{ name: 'f.json', text: '{"a":"1234.50"}' }], taskText: 'amount 9,999' });
  assert.deepEqual(j.filter((e) => e.type === 'tool_call').map((e) => [e.name, e.status, e.call_id]), [['hq__knowledge_search', 'ok', 'c1'], ['hq__compute', 'ok', 'c2'], ['hq__knowledge_search', 'error', 'c3'], ['hq__task_read', 'ok', 'c4']]);
  assert.equal(j[0].args_hash, 'd'.repeat(64)); assert.equal(j[0].ts, Date.parse('2026-12-01T10:00:00.000Z')); assert.equal(j[0].result_hash, null);
  const rr = j.find((e) => e.type === 'retrieval_receipt'); assert.deepEqual(rr.record_ids, ['rec-9']); assert.equal(rr.body_sha256['rec-9'], sha(BODY));
  const cc = j.find((e) => e.type === 'compute'); assert.equal(cc.result, '3'); assert.equal(cc.result_sha256, r2.result_sha256);
  assert.deepEqual(j.filter((e) => e.type === 'attachment').map((e) => e.name), ['f.json', 'task_text']);
  assert.equal(checkRetrieval(j, TAXED).ok, true);
  assert.equal(checkNumbers(j, 'the figure 1,234.50 and 9,999').ok, true);
});
test('buildJournalFromAudit: an audit-only journal proves a search was CALLED, not that it returned anything; junk never throws', () => {
  const j = buildJournalFromAudit([{ tool: 'hq__knowledge_search', outcome: 'ok', tool_call_id: 'c1' }]);
  const k = checkRetrieval(j, TAXED); assert.equal(k.ok, false); assert.equal(k.code, 'NO_RETRIEVAL'); assert.match(k.detail, /no retrieval receipt/);
  for (const v of [undefined, null, 'x', 5, [null, 1, 'a'], { length: 5 }]) assert.doesNotThrow(() => buildJournalFromAudit(v, { results: 5, attachments: 'x' }));
  // a zero-record result is an EMPTY retrieval
  const e = buildJournalFromAudit([{ tool: 'hq__knowledge_search', outcome: 'ok', tool_call_id: 'c1' }], { results: new Map([['c1', { result: { ok: true, result: { records: [] } } }]]) });
  assert.equal(checkRetrieval(e, TAXED).code, 'EMPTY_RETRIEVAL');
});

// ---- K-1 -----------------------------------------------------------------------------------------------------------------------------
test('K-1: not required -> ok; required without any retrieval -> NO_RETRIEVAL; empty receipt -> EMPTY_RETRIEVAL; one real record -> ok', () => {
  assert.equal(checkRetrieval([], { required: false }).ok, true);
  assert.equal(checkRetrieval([], undefined).ok, true);
  assert.equal(checkRetrieval([], TAXED).code, 'NO_RETRIEVAL');
  assert.equal(checkRetrieval([{ type: 'tool_call', name: 'mcp:hq:hq__knowledge_search', status: 'executed' }], TAXED).code, 'NO_RETRIEVAL');
  assert.equal(checkRetrieval([{ type: 'retrieval_receipt', record_ids: [] }], TAXED).code, 'EMPTY_RETRIEVAL');
  assert.equal(checkRetrieval([{ type: 'retrieval_receipt', record_ids: [], bodies: {} }, { type: 'retrieval_receipt', record_ids: ['x'] }], TAXED).ok, true);
  assert.equal(checkRetrieval([receipt()], TAXED).ok, true);
});
test('K-1: a blank-bodied or id-less record does not count as retrieval', () => {
  assert.equal(checkRetrieval([{ type: 'retrieval_receipt', record_ids: ['r1'], bodies: { r1: '   ' } }], TAXED).code, 'EMPTY_RETRIEVAL');
  assert.equal(checkRetrieval([{ type: 'retrieval_receipt', record_ids: [7, null, '', {}] }], TAXED).code, 'EMPTY_RETRIEVAL');
  assert.equal(checkRetrieval('not an array', TAXED).code, 'INTERNAL');
});

// ---- K-2 / K-3 -----------------------------------------------------------------------------------------------------------------------
test('K-3: a verbatim quote from the cited record passes (whitespace, case and punctuation drift are tolerated)', () => {
  const claims = [{ text: 'tech services 5%', kind: 'rate', ref: 'rec-1', quote: 'technical and   consultative services\nare subject to 5% withholding tax' },
    { text: 'royalty', kind: 'rate', ref: 'rec-1', quote: 'ROYALTIES ARE SUBJECT TO 15%' }];
  const r = checkClaims([receipt()], claims); assert.equal(r.ok, true, JSON.stringify(r.problems)); assert.equal(r.verified, 2);
});
test('K-3: fabricated quote -> QUOTE_NOT_FOUND', () => {
  const r = checkClaims([receipt()], [{ text: 't', kind: 'rate', ref: 'rec-1', quote: 'Technical services are subject to 7% withholding tax in all cases' }]);
  assert.deepEqual(r.problems.map((p) => p.code), ['QUOTE_NOT_FOUND']);
});
test('K-3: a real quote from ANOTHER record does not rescue the cited ref', () => {
  const r = checkClaims([receipt()], [{ text: 't', kind: 'standard', ref: 'rec-2', quote: 'Registration threshold is SAR 375,000' }]);
  assert.deepEqual(r.problems.map((p) => p.code), ['QUOTE_NOT_FOUND']);
});
test('K-2: forged record id -> CLAIM_REF_UNKNOWN (also a record id that was only searched for, never returned)', () => {
  const r = checkClaims([receipt()], [{ text: 't', kind: 'regulatory', ref: 'rec-999', quote: 'Royalties are subject to 15%' }, { text: 't', kind: 'regulatory', ref: 'REC-1', quote: 'Royalties are subject to 15%' }]);
  assert.deepEqual(r.problems.map((p) => p.code), ['CLAIM_REF_UNKNOWN', 'CLAIM_REF_UNKNOWN']);
});
test('K-3: Arabic-Indic digits and diacritics are normalised on both sides', () => {
  assert.equal(checkClaims([receipt()], [{ text: 't', kind: 'rate', ref: 'rec-2', quote: 'بنسبة 5٪ ويخضع الإتاوات لنسبة 15٪' }]).ok, true);
  assert.equal(checkClaims([receipt()], [{ text: 't', kind: 'rate', ref: 'rec-2', quote: 'لضريبة استقطاع بنسبة ٥٪' }]).ok, true);
  assert.equal(checkClaims([receipt()], [{ text: 't', kind: 'rate', ref: 'rec-2', quote: 'تَخْضَعُ الْخَدَمَاتُ الْفَنِّيَّةُ وَالِاسْتِشَارِيَّةُ' }]).ok, true, 'diacritics in the quote');
  assert.equal(checkClaims([{ type: 'retrieval_receipt', record_ids: ['a'], bodies: { a: 'تَخْضَعُ الْخَدَمَاتُ الْفَنِّيَّةُ لضريبة' } }], [{ text: 't', kind: 'rate', ref: 'a', quote: 'تخضع الخدمات الفنية لضريبة' }]).ok, true, 'diacritics in the body');
  assert.equal(checkClaims([receipt()], [{ text: 't', kind: 'rate', ref: 'rec-2', quote: 'بنسبة ٧٪ ويخضع الإتاوات' }]).ok, false, 'a different number still fails');
});
test('K-3: near-miss numbers inside a quote fail', () => {
  assert.equal(checkClaims([receipt()], [{ text: 't', kind: 'rate', ref: 'rec-1', quote: 'Royalties are subject to 16%' }]).ok, false);
  assert.equal(checkClaims([receipt()], [{ text: 't', kind: 'rate', ref: 'rec-1', quote: 'Registration threshold is SAR 375,001' }]).ok, false);
});
test('K-3 adversarial: hidden characters inside a QUOTE are refused (even if stripping them would match)', () => {
  for (const ch of ['\u200B', '\u200E', '\u2060', '\uFEFF', '\u00AD', '\u202E', '\u061C', '\u2066']) {
    const q = 'Royalties are' + ch + ' subject to 15%';
    const r = checkClaims([receipt()], [{ text: 't', kind: 'rate', ref: 'rec-1', quote: q }]);
    assert.deepEqual(r.problems.map((p) => p.code), ['QUOTE_NOT_FOUND'], 'U+' + ch.codePointAt(0).toString(16));
    assert.match(r.problems[0].detail, /hidden/);
  }
});
test('K-3: ZWJ / ZWNJ are honest Arabic typography (same rule as cp-tools): allowed in a quote and dropped (not turned into a space) when matching', () => {
  const j = [{ type: 'retrieval_receipt', record_ids: ['a'], bodies: { a: 'خدمات\u200Cالاستشارات والنقل الفني' } }];
  assert.equal(checkClaims(j, [{ text: 't', kind: 'rate', ref: 'a', quote: 'خدمات الاستشارات والنقل' }]).ok, false);
  assert.equal(checkClaims(j, [{ text: 't', kind: 'rate', ref: 'a', quote: 'خدمات\u200Dالاستشارات والنقل' }]).ok, true);
});
test('K-3 adversarial: hidden characters inside the BODY do not break an honest quote', () => {
  const j = [{ type: 'retrieval_receipt', record_ids: ['a'], bodies: { a: 'Royal\u200Bties are sub\u00ADject to 1\u200E5% of the total' } }];
  assert.equal(checkClaims(j, [{ text: 't', kind: 'rate', ref: 'a', quote: 'Royalties are subject to 15% of' }]).ok, true);
});
test('K-3 adversarial: homoglyphs (Cyrillic / Greek look-alikes) do not match; full-width forms do (NFKC)', () => {
  const cyr = 'Rоyalties are subject to 15%';            // Cyrillic o
  const r = checkClaims([receipt()], [{ text: 't', kind: 'rate', ref: 'rec-1', quote: cyr }]);
  assert.equal(r.ok, false); assert.match(r.problems[0].detail, /look-alike/);
  assert.equal(checkClaims([receipt()], [{ text: 't', kind: 'rate', ref: 'rec-1', quote: 'Royalties are subject to 15%'.replace('a', 'α') }]).ok, false, 'Greek alpha');
  assert.equal(checkClaims([receipt()], [{ text: 't', kind: 'rate', ref: 'rec-1', quote: 'Ｒｏｙａｌｔｉｅｓ ａｒｅ ｓｕｂｊｅｃｔ ｔｏ １５％' }]).ok, true, 'full-width is the same text under NFKC');
});
test('K-3: quote limits: missing, too short, too long, wrong type', () => {
  const one = (c) => checkClaims([receipt()], [{ text: 't', kind: 'rate', ref: 'rec-1', ...c }]).problems.map((p) => p.code);
  assert.deepEqual(one({}), ['QUOTE_NOT_FOUND']);
  assert.deepEqual(one({ quote: '   ' }), ['QUOTE_NOT_FOUND']);
  assert.deepEqual(one({ quote: '15%' }), ['QUOTE_NOT_FOUND'], 'a 3-character quote would match almost anything');
  assert.deepEqual(one({ quote: BODY.slice(0, 20) + ' ' + 'x'.repeat(300) }), ['QUOTE_NOT_FOUND']);
  assert.deepEqual(one({ quote: 12345 }), ['QUOTE_NOT_FOUND']);
});
test('K-2: numeric claims need no quote; a quote, when given, is still verified', () => {
  assert.equal(checkClaims([receipt()], [{ text: 't', kind: 'numeric', ref: 'rec-1' }]).ok, true);
  assert.equal(checkClaims([receipt()], [{ text: 't', kind: 'numeric', ref: 'rec-1', quote: 'a made up sentence that is not there' }]).ok, false);
});
test('K-2: "undocumented" is accepted but listed for the owner', () => {
  const r = checkClaims([receipt()], [{ text: 'the filing deadline is the 10th of next month', kind: 'date', ref: 'undocumented' }, { text: 'x', kind: 'rate', ref: 'rec-1', quote: 'Royalties are subject to 15%' }]);
  assert.equal(r.ok, true); assert.equal(r.undocumented.length, 1); assert.equal(r.undocumented[0].index, 0); assert.match(r.undocumented[0].text, /deadline/);
});
test('K-2: attachment refs (with quote check) and compute refs (hash prefix)', () => {
  const j = [att('t-dal/foreign.json', '{"service":"technical_service_or_royalty?","amount_usd":"2736"}'), comp({ op: 'sum', values: ['1', '2'] })];
  const h = j[1].result_sha256;
  assert.equal(checkClaims(j, [{ text: 't', kind: 'numeric', ref: 'compute:' + h.slice(0, 12) }, { text: 't', kind: 'numeric', ref: 'compute:' + j[1].input_sha256 }]).ok, true);
  assert.equal(checkClaims(j, [{ text: 't', kind: 'numeric', ref: 'compute:deadbeefdeadbeef' }]).problems[0].code, 'CLAIM_REF_UNKNOWN');
  assert.equal(checkClaims(j, [{ text: 't', kind: 'numeric', ref: 'compute:abc' }]).problems[0].code, 'CLAIM_REF_UNKNOWN', 'a 3-character prefix is not a reference');
  assert.equal(checkClaims(j, [{ text: 't', kind: 'date', ref: 't-dal/foreign.json', quote: '"amount_usd":"2736"' }]).ok, true);
  assert.equal(checkClaims(j, [{ text: 't', kind: 'date', ref: 't-dal/foreign.json', quote: '"amount_usd":"9999"' }]).problems[0].code, 'QUOTE_NOT_FOUND');
});
test('K-2: empty / malformed claims; CLAIMS_MISSING only when required', () => {
  assert.equal(checkClaims([receipt()], []).ok, true);
  assert.equal(checkClaims([receipt()], undefined).ok, true);
  assert.deepEqual(checkClaims([receipt()], [], { required: true }).problems.map((p) => p.code), ['CLAIMS_MISSING']);
  for (const bad of [null, 5, 'x', {}, { ref: 'rec-1' }, { ref: 'rec-1', kind: 'banana' }, { kind: 'rate', ref: 7 }, { kind: 'rate', ref: 'x'.repeat(500) }]) {
    const r = checkClaims([receipt()], [bad]); assert.equal(r.ok, false, JSON.stringify(bad)); assert.equal(r.problems[0].code, 'CLAIM_REF_UNKNOWN');
  }
  assert.equal(checkClaims([receipt()], Array(LIMITS.MAX_CLAIMS + 1).fill({ kind: 'numeric', ref: 'rec-1' })).problems[0].code, 'INTERNAL');
});
test('K-3: a body whose recorded hash does not match is not evidence', () => {
  const j = [{ type: 'retrieval_receipt', record_ids: ['a'], bodies: { a: BODY }, body_sha256: { a: sha('something else') } }];
  const r = checkClaims(j, [{ text: 't', kind: 'rate', ref: 'a', quote: 'Royalties are subject to 15%' }]); assert.equal(r.problems[0].code, 'QUOTE_NOT_FOUND'); assert.match(r.problems[0].detail, /hash/);
  const ok = [{ type: 'retrieval_receipt', record_ids: ['a'], bodies: { a: BODY }, body_sha256: { a: sha(BODY) } }];
  assert.equal(checkClaims(ok, [{ text: 't', kind: 'rate', ref: 'a', quote: 'Royalties are subject to 15%' }]).ok, true);
  const noBody = [{ type: 'retrieval_receipt', record_ids: ['a'] }];
  assert.match(checkClaims(noBody, [{ text: 't', kind: 'rate', ref: 'a', quote: 'Royalties are subject to 15%' }]).problems[0].detail, /no body/);
});
test('K-3: bodies may come as an array, a records list, or per-record hashes (neutral shapes)', () => {
  const q = [{ text: 't', kind: 'rate', ref: 'a', quote: 'Royalties are subject to 15%' }];
  assert.equal(checkClaims([{ type: 'retrieval_receipt', record_ids: ['a'], bodies: [{ id: 'a', body: BODY }] }], q).ok, true);
  assert.equal(checkClaims([{ type: 'retrieval_receipt', records: [{ record_id: 'a', body: BODY, source: 's' }] }], q).ok, true);
  assert.equal(checkClaims([{ type: 'retrieval_receipt', record_ids: ['a'], bodies: [{ record_id: 'a', body: BODY, body_sha256: sha(BODY) }] }], q).ok, true);
});

// ---- N-1 -----------------------------------------------------------------------------------------------------------------------------
test('N-1: a number equal to an attachment literal passes (any formatting)', () => {
  const j = [att('inv.json', '{"net":"83814.29","vat":"12572.14","total":"96386.43","count":"2736"}')];
  const r = checkNumbers(j, 'Net 83,814.29, VAT 12572.14, total 96,386.43 and 2,736 units. Also ٩٦٬٣٨٦٫٤٣ again.'); assert.equal(r.ok, true, JSON.stringify(r.unverified));
});
test('N-1: near-miss 12,070.58 vs 12,070.59 is caught and NAMED', () => {
  const j = [comp({ op: 'mul', a: '3218.82', b: '3.75', dp: 2 })];                    // 12070.58
  assert.equal(j[0].result, '12070.58');
  const r = checkNumbers(j, 'The gross amount is 12,070.59 SAR'); assert.equal(r.ok, false); assert.deepEqual(r.unverified.map((u) => u.raw), ['12,070.59']);
  assert.equal(checkNumbers(j, 'The gross amount is 12,070.58 SAR').ok, true);
});
test('N-1: Arabic-Indic digits and separators are read as the same number', () => {
  const j = [comp({ op: 'sum', values: ['12000.50', '70.09'] })];                    // 12070.59
  assert.equal(checkNumbers(j, 'المجموع ١٢٬٠٧٠٫٥٩ ريال').ok, true);
  assert.equal(checkNumbers(j, 'المجموع ١٢٬٠٧٠٫٥٨ ريال').unverified[0].canon, '12070.58');
  assert.equal(checkNumbers(j, 'المجموع ١٢٠٧٠٫٥٩ ريال').ok, true);
  assert.equal(checkNumbers(j, 'Persian digits ۱۲٬۰۷۰٫۵۹').ok, true);
});
test('N-1: a number only in the model\'s own prose is UNVERIFIED; so is one in no source at all', () => {
  const j = [att('a.txt', 'amounts: 1,000.00 and 2,000.00')];
  assert.deepEqual(checkNumbers(j, 'Total is 3,000.00').unverified.map((u) => u.raw), ['3,000.00']);
  assert.equal(checkNumbers([], 'Total is 3,000.00').ok, false);
});
test('N-1: compute inputs and compute results both count as sources', () => {
  const j = [comp({ op: 'gross_up', value: '10260', rate_pct: '5', dp: 2 })];        // 10800.00
  assert.equal(j[0].result, '10800.00');
  assert.equal(checkNumbers(j, 'gross 10,800.00 on net 10,260').ok, true);
  assert.equal(checkNumbers(j, 'gross 10,800.01').ok, false);
});
test('N-1: what is NOT a number the agent asserts (ids, years, dates, percentages, versions, standards, resolutions, <4 digits)', () => {
  const text = 'INV-1001 CN-9001 TASK-r-432ebe253d 2026-11-12 12/11/2026 12.11.2026 في عام 2026 و1447هـ 15.00% 15 % v10.5.2 ISO 27001 ISO/IEC 27001:2022 NIST SP 800-53 رقم 4455 المادة 1234 1080×1920 4000 px 3.75 150 99.9 0.0375';
  const r = checkNumbers([], text); assert.deepEqual(r.unverified, [], JSON.stringify(r.unverified));
});
test('N-1: amounts with 2 decimals, bare 4-digit amounts and amounts glued to a currency code ARE checked', () => {
  const r = checkNumbers([], 'fee 12.50 and 15.00 SAR and 2736 USD and SAR12,000 and (1,234.00) and -5,000');
  assert.deepEqual(r.unverified.map((u) => u.canon), ['12.5', '15', '2736', '12000', '1234', '5000']);
});
test('N-1: separator grammar: only 3-digit groups are thousands; ambiguous commas read as separate integers; a repeated number is reported once', () => {
  assert.deepEqual(extractNumbers('1,234,567.89').map((x) => x.canon), ['1234567.89']);
  assert.deepEqual(extractNumbers('12,34 5,6789').map((x) => x.canon), ['6789']);
  assert.deepEqual(extractNumbers('A1,3,12070.59,47374.00', { strict: false, pieces: false }).map((x) => x.canon), ['1', '3', '12070.59', '47374'], 'CSV commas end a token on the evidence side too');
  assert.deepEqual(extractNumbers('1,234,567.8901 ، 10,000').map((x) => x.canon), ['1234567.8901', '10000']);
  assert.deepEqual(checkNumbers([], '5,000 and 5000 and 5000.00').unverified.length, 1);
  assert.equal(canonicalNumber('007', '500'), '7.5');
});
test('N-1 adversarial: hidden characters / full-width digits cannot hide a number from the check', () => {
  const r1 = checkNumbers([], 'the sum is 12\u200B,070\u2060.58 SAR'); assert.deepEqual(r1.unverified.map((u) => u.canon), ['12070.58']);
  const r2 = checkNumbers([], 'total １２，０７０．５８'); assert.equal(r2.ok, false);
  const j = [att('a', 'value 12,070.58')];
  assert.equal(checkNumbers(j, '12\u200B,070.58').ok, true, 'but an honest number with a hidden character still resolves to the attachment');
});
test('N-1: numbers in a retrieved body count by default (rates, thresholds the agent cited) and can be switched off', () => {
  const j = [receipt()];
  assert.equal(checkNumbers(j, 'The registration threshold is SAR 375,000').ok, true);
  assert.equal(checkNumbers(j, 'The registration threshold is SAR 375,000', { retrievalNumbers: false }).ok, false);
});
test('N-1: huge inputs stay linear and bounded', () => {
  const big = '1,234.56 '.repeat(500_000);            // 4.5M characters
  const j = [att('big', '9,999.99 ' + 'x'.repeat(1000))];
  const t0 = Date.now();
  const r = checkNumbers(j, '7'.repeat(150_000) + ' ' + '9,999.99'); assert.ok(Date.now() - t0 < 3000); assert.equal(r.unverified.length, 1);
  const r2 = checkNumbers(j, big); assert.equal(r2.ok, false); assert.equal(r2.error, 'text too large for the number check');
  assert.throws(() => extractNumbers('1 '.repeat(3_000_000)), /text_too_large/, 'the low-level scanner refuses oversize text; checkNumbers wraps it');
  const t1 = Date.now(); checkNumbers([], '1,'.repeat(90_000) + '1'); checkNumbers([], '.'.repeat(150_000)); checkNumbers([], '0'.repeat(150_000) + '.' + '0'.repeat(10)); assert.ok(Date.now() - t1 < 3000);
});

// ---- N-2 -----------------------------------------------------------------------------------------------------------------------------
test('N-2: formulas are recomputed with compute.mjs; a wrong claim is a mismatch, a right one (any formatting) passes', () => {
  const f = (claimed, extra = {}) => ({ label: 'wht gross', args: { op: 'gross_up', value: '10260', rate_pct: '5', dp: 2 }, claimed, ...extra });
  assert.equal(recompute([], [f('10,800.00')]).ok, true);
  assert.equal(recompute([], [f('١٠٬٨٠٠٫٠٠')]).ok, true);
  const bad = recompute([], [f('10,800.01')]); assert.equal(bad.ok, false); assert.equal(bad.mismatches[0].recomputed, '10800.00'); assert.match(bad.mismatches[0].detail, /10800\.00/);
  assert.equal(recompute([], [f('')]).ok, false);
});
test('N-2: the famous Jeddah slip: a hand sum off by 1,000 SAR does not equal compute', () => {
  const vals = ['9500.11', '80000.00', '9000.00'];
  const exact = compute({ op: 'sum', values: vals }).result;                                // 98500.11
  assert.equal(exact, '98500.11');
  assert.equal(recompute([], [{ args: { op: 'sum', values: vals }, claimed: '97,500.11' }]).ok, false);
  assert.equal(recompute([], [{ args: { op: 'sum', values: vals }, claimed: '98,500.11' }]).ok, true);
});
test('N-2: invalid formulas and malformed items are mismatches, never exceptions', () => {
  for (const f of [{ args: { op: 'nope' }, claimed: '1' }, { args: { op: 'div', a: '1', b: '0', dp: 2 }, claimed: '1' }, { args: 'x', claimed: '1' }, null, 5, { args: { op: 'sum', values: ['1'] } }]) {
    const r = recompute([], [f]); assert.equal(r.ok, false); assert.equal(r.mismatches.length, 1);
  }
  assert.equal(recompute([], Array(LIMITS.MAX_FORMULAS + 1).fill({ args: { op: 'sum', values: ['1'] }, claimed: '1' })).mismatches[0].internal, true);
});
test('N-2: the journal\'s own compute events are re-run; tampered result or hashes are caught; recompute:false is honoured', () => {
  const good = comp({ op: 'pct', value: '10800.00', rate_pct: '5', dp: 2 });
  assert.equal(recompute([good], []).ok, true); assert.equal(recompute([good], []).checked, 1);
  assert.equal(recompute([{ ...good, result: '541.00' }], []).ok, false);
  assert.match(recompute([{ ...good, input_sha256: 'a'.repeat(64) }], []).mismatches[0].detail, /input_sha256/);
  assert.match(recompute([{ ...good, result_sha256: 'b'.repeat(64) }], []).mismatches[0].detail, /result_sha256/);
  assert.equal(recompute([{ ...good, result: '541.00', recompute: false }], []).ok, true);
  assert.match(recompute([{ ...good, inputs: { op: 'pct', values: ['1', '2'] } }], []).mismatches[0].detail, /refused by compute/);
});

// ---- evaluate ------------------------------------------------------------------------------------------------------------------------
const GOOD_JOURNAL = () => [receipt(), att('t-dal/foreign.json', '{"amount_usd":"2736","contract_basis":"net"}'), comp({ op: 'mul', a: '2736', b: '3.75', dp: 2 })];   // 10260.00
const GOOD_REPORT = () => ({ outcome: 'completed', summary: 'Net payable to the supplier is 10,260.00 SAR (2,736 USD x 3.75). Technical services carry 5% withholding.',
  claims: [{ text: 'technical services 5%', kind: 'rate', ref: 'rec-1', quote: 'technical and consultative services are subject to 5% withholding tax' }, { text: 'USD amount', kind: 'numeric', ref: 't-dal/foreign.json' }] });
test('evaluate: a fully evidenced report passes with empty feedback', () => {
  const r = evaluate(GOOD_JOURNAL(), GOOD_REPORT(), { task: { title: 'احسب ضريبة الاستقطاع' } });
  assert.equal(r.verdict, 'pass', JSON.stringify(r.reasons)); assert.deepEqual(r.reasons, []); assert.equal(r.feedback, '');
  assert.deepEqual(r.notes.classification.classes.includes('withholding'), true); assert.equal(r.notes.stats.claims_verified, 2);
});
test('evaluate: a classified task with no retrieval, no claims and an unsourced number -> needs_review with all three reasons', () => {
  const r = evaluate([att('a', 'x 1')], { outcome: 'completed', summary: 'VAT due is 15,432.10' }, { task: { title: 'VAT return' } });
  assert.equal(r.verdict, 'needs_review'); assert.deepEqual(codes(r), ['NO_RETRIEVAL', 'CLAIMS_MISSING', 'UNVERIFIED_NUMBER']);
  assert.match(r.reasons[2].detail, /15,432\.10/); assert.equal(r.reasons[2].number, '15,432.10');
});
test('evaluate: fabrication / integrity codes block; missing-evidence codes only ask for review', () => {
  const j = GOOD_JOURNAL();
  const forged = { ...GOOD_REPORT(), claims: [{ text: 't', kind: 'rate', ref: 'rec-77', quote: 'Royalties are subject to 15%' }] };
  assert.equal(evaluate(j, forged, { task: { title: 'VAT' } }).verdict, 'blocked');
  const fab = { ...GOOD_REPORT(), claims: [{ text: 't', kind: 'rate', ref: 'rec-1', quote: 'Withholding is 3% for every service whatsoever' }] };
  assert.deepEqual(codes(evaluate(j, fab, { task: { title: 'VAT' } })), ['QUOTE_NOT_FOUND']);
  const wrong = { ...GOOD_REPORT(), formulas: [{ args: { op: 'mul', a: '2736', b: '3.75', dp: 2 }, claimed: '10,261.00' }] };
  const w = evaluate(j, wrong, { task: { title: 'VAT' } }); assert.equal(w.verdict, 'blocked'); assert.ok(codes(w).includes('RECOMPUTE_MISMATCH'));
  assert.equal(evaluate(j, forged, { task: { title: 'VAT' }, blockOn: [] }).verdict, 'needs_review', 'owner-configurable severity');
});
test('evaluate: outcome other than completed is not gated for K-1 / claims, but fabrication is still caught', () => {
  const rep = { outcome: 'needs_owner', summary: 'cannot decide the classification' };
  assert.equal(evaluate([], rep, { task: { title: 'VAT return' } }).verdict, 'pass');
  assert.equal(evaluate([], rep, { task: { title: 'VAT return' }, enforceOnAllOutcomes: true }).verdict, 'needs_review');
  assert.equal(evaluate([receipt()], { outcome: 'partial', summary: 'x', claims: [{ kind: 'rate', ref: 'rec-1', quote: 'a quote that is not in the body at all' }] }, {}).verdict, 'blocked');
});
test('evaluate: unclassified task: only fabrication checks and N-1 (scope all) apply; scope "classified" skips N-1 for it', () => {
  const rep = { outcome: 'completed', summary: 'Proposed budget 14,000 SAR' };
  assert.deepEqual(codes(evaluate([], rep, { task: { title: 'plan a summer campaign' } })), ['UNVERIFIED_NUMBER']);
  assert.equal(evaluate([], rep, { task: { title: 'plan a summer campaign' }, numberScope: 'classified' }).verdict, 'pass');
  assert.equal(evaluate([], { ...rep, summary: 'VAT is 14,000' }, { task: { title: 'VAT return' }, numberScope: 'classified' }).reasons.some((r) => r.code === 'UNVERIFIED_NUMBER'), true);
});
test('evaluate: numbers inside claim texts are checked too', () => {
  const r = evaluate([receipt()], { outcome: 'completed', summary: 'ok', claims: [{ text: 'the penalty is SAR 54,321', kind: 'numeric', ref: 'rec-1' }] }, { classification: TAXED });
  assert.deepEqual(codes(r), ['UNVERIFIED_NUMBER']);
});
test('evaluate: feedback is deterministic, bilingual by default, names the codes, and clips model text', () => {
  const rep = { outcome: 'completed', summary: 'x', claims: [{ text: 't', kind: 'rate', ref: 'rec-1', quote: 'forged '.repeat(10) + '\u202E' }, { text: 't', kind: 'rate', ref: 'zzz' }] };
  const a = evaluate([receipt()], rep, { classification: TAXED }); const b = evaluate([receipt()], rep, { classification: TAXED });
  assert.equal(a.feedback, b.feedback); assert.match(a.feedback, /QUOTE_NOT_FOUND/); assert.match(a.feedback, /CLAIM_REF_UNKNOWN/); assert.match(a.feedback, /[\u0600-ۿ]/); assert.match(a.feedback, /hq__knowledge_search|verbatim/);
  assert.doesNotMatch(a.feedback, /[\u202E]/);
  assert.doesNotMatch(evaluate([receipt()], rep, { classification: TAXED, lang: 'en' }).feedback.replace(/^.*\n/, ''), /[\u0600-\u06FF]/);
  const long = evaluate([], { outcome: 'completed', summary: 'x', claims: [{ kind: 'rate', ref: 'q'.repeat(150) + 'END' }] }, { classification: { required: false } });
  assert.ok(long.feedback.length < 1200);
});
test('evaluate never throws and fails closed: junk reports, junk journals, junk options, oversize', () => {
  for (const rep of [undefined, null, 5, 'x', [], { summary: 5 }, { summary: 'x', claims: 'no' }, { summary: 'x', claims: [null] }, { summary: 'x'.repeat(LIMITS.MAX_SUMMARY + 1) }]) assert.doesNotThrow(() => evaluate([], rep, {}));
  assert.equal(evaluate([], null, {}).verdict, 'blocked'); assert.equal(evaluate([], null, {}).reasons[0].code, 'INTERNAL');
  assert.equal(evaluate('not a journal', { summary: 'x' }, {}).verdict, 'blocked', 'a junk journal fails closed even when nothing is required');
  const j = evaluate('not a journal', { summary: 'x' }, { task: { title: 'VAT' } }); assert.equal(j.verdict, 'blocked'); assert.equal(j.reasons[0].code, 'INTERNAL');
  assert.equal(evaluate([], { summary: 'x'.repeat(LIMITS.MAX_SUMMARY + 1), outcome: 'completed' }).reasons[0].code, 'INTERNAL');
  assert.doesNotThrow(() => evaluate([receipt()], GOOD_REPORT(), 'junk options'));
  assert.doesNotThrow(() => evaluate(new Array(LIMITS.MAX_EVENTS + 5).fill({ type: 'tool_call' }), GOOD_REPORT(), { task: { title: 'VAT' } }));
  assert.equal(evaluate(new Array(LIMITS.MAX_EVENTS + 5).fill({ type: 'tool_call' }), GOOD_REPORT(), { task: { title: 'VAT' } }).verdict, 'blocked');
  // a throwing getter must not escape either
  const evil = { get summary() { throw new Error('boom'); }, outcome: 'completed' };
  assert.equal(evaluate([], evil, {}).verdict, 'blocked');
  const evilJ = [{ get type() { throw new Error('boom'); } }];
  assert.doesNotThrow(() => evaluate(evilJ, { summary: 'x', outcome: 'completed' }, { task: { title: 'VAT' } }));
});
test('evaluate: huge claims, huge bodies and many reasons are bounded', () => {
  const body = 'lorem ipsum '.repeat(300_000);                     // 3.6M chars
  const j = [{ type: 'retrieval_receipt', record_ids: ['a'], bodies: { a: body + ' the needle phrase is here ' } }];
  const t0 = Date.now();
  const r = evaluate(j, { outcome: 'completed', summary: 'x', claims: [{ text: 't', kind: 'rate', ref: 'a', quote: 'the needle phrase is here' }, { text: 't', kind: 'rate', ref: 'a', quote: 'no such phrase exists anywhere in it' }] }, { classification: TAXED });
  assert.ok(Date.now() - t0 < 5000); assert.deepEqual(codes(r), ['QUOTE_NOT_FOUND']);
  const over = [{ type: 'retrieval_receipt', record_ids: ['a'], bodies: { a: 'x'.repeat(LIMITS.MAX_TEXT + 1) } }];
  assert.equal(evaluate(over, { outcome: 'completed', summary: 'x' }, { classification: TAXED }).reasons[0].code, 'INTERNAL');
  const many = evaluate([receipt()], { outcome: 'completed', summary: Array.from({ length: 500 }, (_, i) => String(10_000 + i)).join(' ') }, { classification: TAXED });
  assert.ok(many.reasons.length <= LIMITS.MAX_REASONS); assert.ok(many.notes.stats.reasons_truncated > 0);
});

// ---- engine neutrality + shared definitions ---------------------------------------------------------------------------------------------
test('engine neutrality: a journal written by a different engine adapter (plain JSON, no plugin types) gets the same verdict', () => {
  const foreign = JSON.parse(JSON.stringify([
    { type: 'tool_call', name: 'knowledge.lookup', status: 'ok' },
    { type: 'retrieval_receipt', record_ids: ['kb-7'], bodies: { 'kb-7': BODY }, body_sha256: { 'kb-7': sha(BODY) }, extra: { engine: 'other' } },
    { type: 'attachment', name: 'order.csv', text: 'sku,qty,total\nA1,3,12070.59\n' },
    { type: 'engine_specific_event', anything: [1, 2, 3] },
  ]));
  const r = evaluate(foreign, { outcome: 'completed', summary: 'Total 12,070.59', claims: [{ text: 'royalty rate', kind: 'rate', ref: 'kb-7', quote: 'Royalties are subject to 15%' }] }, { task: { title: 'Withholding on royalties' } });
  assert.equal(r.verdict, 'pass', JSON.stringify(r.reasons));
});
test('hidden-character definition is the one cp-tools uses (shared module, unchanged behaviour)', () => {
  assert.equal(cpSkeleton, skeleton);
  assert.equal(skeleton('a\u200Bb\u200Dc'), 'abc');
  assert.equal(hasHidden('a\u200Db'), false, 'ZWJ / ZWNJ are honest Arabic typography');
  assert.equal(hasHidden('a\u202Eb'), true); assert.equal(hasHidden('a\u0007b'), true); assert.equal(hasHidden('plain نص عادي 123'), false);
  assert.ok(HIDDEN.global);
  assert.equal(normalizeForMatch('  تَخْضَعُ\u200B   ١٢٣  “X” '), 'تخضع 123 "x"');
});
test('reason codes are exactly the documented set', () => {
  assert.deepEqual([...REASON_CODES], ['NO_RETRIEVAL', 'EMPTY_RETRIEVAL', 'CLAIM_REF_UNKNOWN', 'QUOTE_NOT_FOUND', 'CLAIMS_MISSING', 'UNVERIFIED_NUMBER', 'RECOMPUTE_MISMATCH', 'INTERNAL']);
});
