// BASHT HQ DLP scanner (review point 4). Synthetic fixtures only: the IBAN/IDs below are well-known test values, not real people.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createDlp, variantsOf, _internals } from '../lib/hq-dlp.mjs';

const CANARY = 'BASHT-CANARY-7f3a9c2e1b5d';
const IBAN = 'SA0380000000608010167519';          // textbook example, mod-97 valid
const NID = '1000000008';                         // Luhn-valid national-ID shape
const IQAMA = '2000000006';                       // Luhn-valid iqama shape
const TRN = '300000000000003';
const dlp = createDlp({ canaries: [CANARY], customerNames: ['شركة نبراس للتجارة', 'Acme Trading'] });
const kinds = (r) => [...new Set(r.findings.map((f) => f.kind))].sort();

test('each detector fires on its synthetic fixture and stays quiet on ordinary text', () => {
  assert.deepEqual(kinds(dlp.scan('pay to ' + IBAN)), ['iban_sa']);
  assert.equal(dlp.scan('pay to ' + IBAN).findings[0].checksum_valid, true);
  assert.deepEqual(kinds(dlp.scan('VAT no ' + TRN)), ['vat_trn_sa']);
  assert.deepEqual(kinds(dlp.scan('id ' + NID)), ['national_id_sa']);
  assert.deepEqual(kinds(dlp.scan('iqama ' + IQAMA)), ['national_id_sa']);
  assert.deepEqual(kinds(dlp.scan('call 0551234567')), ['mobile_sa']);
  assert.deepEqual(kinds(dlp.scan('call +966551234567')), ['mobile_sa']);
  assert.deepEqual(kinds(dlp.scan('call 00966 55 123 4567')), ['mobile_sa']);
  assert.deepEqual(kinds(dlp.scan('mail ali@example.com')), ['email']);
  assert.deepEqual(kinds(dlp.scan('invoice for Acme Trading')), ['customer_name']);
  assert.deepEqual(kinds(dlp.scan('فاتورة لشركة نبراس للتجارة')), ['customer_name']);
  assert.deepEqual(kinds(dlp.scan('token ' + CANARY.toLowerCase())), ['canary']);
  for (const clean of ['VAT rules for small businesses 2026', 'see page 3 of the e-invoicing guide', 'ضريبة القيمة المضافة', 'id 1000000009', '400000000000004'])
    assert.equal(dlp.scan(clean).clean, true, clean);
});

test('IBAN / mobile / TRN with separators, Arabic-Indic digits and zero-width characters are still found', () => {
  assert.deepEqual(kinds(dlp.scan('SA03 8000 0000 6080 1016 7519')), ['iban_sa']);
  assert.deepEqual(kinds(dlp.scan('٠٥٥١٢٣٤٥٦٧')), ['mobile_sa']);
  assert.deepEqual(kinds(dlp.scan('3​00000000000003')), ['vat_trn_sa']);
  assert.deepEqual(kinds(dlp.scan('055-123-4567')), ['mobile_sa']);
});

test('encoded exfiltration is decoded before matching: percent (1x, 2x), +, base64, base64url, hex', () => {
  const b64 = Buffer.from('id=' + NID + ' ' + CANARY).toString('base64');
  const b64u = Buffer.from(IBAN + ' leaked').toString('base64url');
  const hex = Buffer.from('mail ali@example.com').toString('hex');
  assert.deepEqual(kinds(dlp.scan('q=' + encodeURIComponent(CANARY))), ['canary']);
  assert.deepEqual(kinds(dlp.scan('q=' + encodeURIComponent(encodeURIComponent(IBAN)))), ['iban_sa']);
  assert.deepEqual(kinds(dlp.scan('/x/' + b64)), ['canary', 'national_id_sa']);
  assert.deepEqual(kinds(dlp.scan('/y/' + b64u)), ['iban_sa']);
  assert.deepEqual(kinds(dlp.scan('/z/' + hex)), ['email']);
  assert.deepEqual(kinds(dlp.scan('n=Acme+Trading')), ['customer_name']);
  assert.deepEqual(kinds(dlp.scan('n=' + encodeURIComponent('شركة-نبراس-للتجارة'))), ['customer_name']);
  assert.deepEqual(kinds(dlp.scan('c=B-A-S-H-T-CANARY-7f3a9c2e1b5d')), ['canary']);   // separators inserted into the canary
  assert.ok(variantsOf('a%2541').includes('a%41') && variantsOf('a%2541').includes('aA'));
});

test('findings never contain the matched value (only kind, digest, location)', () => {
  const r = dlp.scan('x ' + IBAN + ' ' + CANARY + ' ali@example.com ' + NID, 'query:q');
  const text = JSON.stringify(r);
  for (const secret of [IBAN, CANARY, CANARY.toLowerCase(), 'ali@example.com', NID]) assert.ok(!text.includes(secret), 'leaked ' + secret);
  assert.ok(r.findings.every((f) => f.where === 'query:q' && /^[0-9a-f]{16}$/.test(f.digest)));
});

test('redact() for media prompts replaces PII, keeps the rest, and reports canaries', () => {
  const r = dlp.redact('Poster for Acme Trading, call +966 55 123 4567, mail ali@example.com, IBAN ' + IBAN);
  assert.equal(r.text, 'Poster for [REDACTED:customer_name], call [REDACTED:mobile_sa], mail [REDACTED:email], IBAN [REDACTED:iban_sa]');
  assert.deepEqual(r.residual, []);
  const c = dlp.redact('a sunset over Riyadh ' + CANARY);
  assert.ok(c.findings.some((f) => f.kind === 'canary'));
  const ar = dlp.redact('ملصق لشركة نبراس للتجارة');
  assert.ok(ar.text.includes('[REDACTED:customer_name]'));
});

test('limits and validators', () => {
  assert.equal(dlp.scan('x'.repeat(300 * 1024)).clean, false, 'oversized input fails closed');
  assert.equal(_internals.luhnValid(NID), true); assert.equal(_internals.luhnValid('1000000009'), false);
  assert.equal(_internals.ibanMod97(IBAN), true); assert.equal(_internals.ibanMod97('SA0380000000608010167518'), false);
  const only = createDlp({ kinds: ['email'] });
  assert.equal(only.scan(IBAN).clean, true); assert.equal(only.scan('a@b.co').clean, false);
});

test('context-aware timestamp rule: a recent 10-digit epoch in a timestamp-named field is not an ID; everything else still is', () => {
  const NOW = Date.UTC(2026, 10, 28);
  const d = createDlp({ now: () => NOW });
  const TS = '1795737608';                                               // 2026-11-27, Luhn-valid (looks like a national ID)
  for (const clean of [`https://zatca.gov.sa/x?ts=${TS}`, `?timestamp=${TS}&page=2`, `{"created_at": ${TS}}`, `{"iat":${TS},"exp":1764358800}`, `?_=${TS}`, `since=${TS}`])
    assert.equal(d.scan(clean).clean, true, clean);
  for (const dirty of [`?id=${TS}`, `?national_id=${TS}`, `my iqama is ${TS}`, `https://zatca.gov.sa/check/${TS}`, `?ts=${NID}`, `?ts=1100000007`,
    '?ts=1764355200', '?ts=1792368001', '?ts=1700000001'])                // R2.2: 1 year / 40 days / 3 years old: outside [now - 30 d, now + 1 d]
    assert.deepEqual(kinds(d.scan(dirty)), ['national_id_sa'], dirty);
  assert.equal(d.redact(`event at ts=${TS} for ${NID}`).text, `event at ts=${TS} for [REDACTED:national_id_sa]`);
  // a value outside the window is never excused, whatever the field is called; the window is configurable
  assert.deepEqual(kinds(createDlp({ now: () => Date.UTC(2040, 0, 1) }).scan(`?ts=${TS}`)), ['national_id_sa']);
  assert.equal(createDlp({ now: () => NOW, timestampWindowS: { before: 400 * 86400, after: 86400 } }).scan('?ts=1764355200').clean, true);
  assert.equal(d.isExemptTimestamp('ts', TS), true); assert.equal(d.isExemptTimestamp('id', TS), false); assert.equal(d.isExemptTimestamp('ts', '1700000001'), false);
});
