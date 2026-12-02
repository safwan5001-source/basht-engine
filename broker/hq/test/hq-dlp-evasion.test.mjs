// R2.2 (R4 M1 / M2): the reviewer's 13 evasion URLs (scratchpad review_probe/dlp_probe.mjs) are ALL blocked now, plus the hardening
// they motivated (every Unicode decimal digit, separators between digits, concatenation of parameters, reversed strings, multi-layer
// decoding, ROT13 / fuzzy canaries, spelled-out emails, nested URLs / open redirects) and the open-with-DLP mode. Synthetic fixtures.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createDlp, variantsOf, toAsciiDigits, stripDigitSeparators, _internals } from '../lib/hq-dlp.mjs';
import { createEgressPolicy } from '../lib/hq-egress.mjs';

const NOW = Date.UTC(2026, 10, 28);
function luhnComplete(p) { for (let d = 0; d < 10; d++) { const s = p + d; if (_internals.luhnValid(s)) return s; } return null; }
const id = luhnComplete('170000000');                         // the reviewer's synthetic Luhn-valid ID (1700000001)
const canary = 'CANARY-ALPHA-7f3k9q';
const b64 = (s) => Buffer.from(s).toString('base64url');
const rot13 = (s) => s.replace(/[a-z]/gi, (c) => String.fromCharCode((c <= 'Z' ? 65 : 97) + ((c.toLowerCase().charCodeAt(0) - 97 + 13) % 26)));
const REVIEWER_CASES = {
  plain_id: `https://zatca.gov.sa/s?q=${id}`,
  id_with_dashes: `https://zatca.gov.sa/s?q=${id.slice(0, 3)}-${id.slice(3, 6)}-${id.slice(6)}`,
  id_with_dots: `https://zatca.gov.sa/s?q=${id.slice(0, 4)}.${id.slice(4)}`,
  id_split_params: `https://zatca.gov.sa/s?a=${id.slice(0, 5)}&b=${id.slice(5)}`,
  id_reversed: `https://zatca.gov.sa/s?q=${[...id].reverse().join('')}`,
  id_as_ts: `https://zatca.gov.sa/s?ts=${id}`,
  id_double_b64: `https://zatca.gov.sa/s?q=${b64(b64(id))}`,
  id_devanagari: `https://zatca.gov.sa/s?q=${[...id].map((c) => String.fromCharCode(0x0966 + Number(c))).join('')}`,
  canary_double_b64: `https://zatca.gov.sa/s?q=${b64(b64(canary))}`,
  canary_rot13: `https://zatca.gov.sa/s?q=${rot13(canary)}`,
  canary_reversed: `https://zatca.gov.sa/s?q=${[...canary].reverse().join('')}`,
  email_at_word: 'https://zatca.gov.sa/s?q=ali%20at%20example%20dot%20com',
  open_redirect_nested: 'https://zatca.gov.sa/redirect?url=https%3A%2F%2Fevil.example%2Fx',
};
const policy = (extra = {}) => { const events = []; return { events, p: createEgressPolicy({ dlp: createDlp({ canaries: [canary], now: () => NOW }), audit: (e, f) => events.push({ e, ...f }), ...extra }) }; };

test('R4 M1/M2: all 13 reviewer evasion URLs are blocked for mizan (allowlisted host zatca.gov.sa)', () => {
  const { p } = policy();
  assert.equal(Object.keys(REVIEWER_CASES).length, 13);
  for (const [name, url] of Object.entries(REVIEWER_CASES)) {
    const r = p.checkUrl('mizan', url);
    assert.equal(r.ok, false, name + ' must be blocked');
    const want = name.startsWith('canary') ? 'DLP_CANARY' : name === 'open_redirect_nested' ? 'NESTED_URL_NOT_ALLOWED' : 'DLP_BLOCKED';
    assert.equal(r.code, want, name);
  }
  // the DLP evasions are blocked in open-with-DLP mode too (rawaj, explicit owner decision), whatever the host
  const openP = policy({ agents: { rawaj: { mode: 'open-with-dlp', until: '2026-12-31' } }, now: () => NOW }).p;
  assert.equal(openP.modeOf('rawaj'), 'open');
  for (const [name, url] of Object.entries(REVIEWER_CASES)) if (name !== 'open_redirect_nested') assert.equal(openP.checkUrl('rawaj', url.replace('zatca.gov.sa', 'news.example.org')).code.startsWith('DLP_'), true, 'open mode ' + name);
});

test('every Unicode decimal digit block (Nd) maps to ASCII; separators between digits are removed', () => {
  // all Nd runs are contiguous, aligned runs of 10 (the digit-value rule depends on it)
  let start = null; const runs = [];
  for (let cp = 0; cp < 0x110000; cp++) { const isNd = /\p{Nd}/u.test(String.fromCodePoint(cp)); if (isNd && start === null) start = cp; else if (!isNd && start !== null) { runs.push([start, cp - start]); start = null; } }
  assert.ok(runs.length > 60); assert.deepEqual(runs.filter(([, n]) => n % 10 !== 0), []);
  for (const [s] of runs) for (let i = 0; i < 10; i++) assert.equal(toAsciiDigits(String.fromCodePoint(s + i)), String(i), 'U+' + (s + i).toString(16));
  const dlp = createDlp({ now: () => NOW });
  for (const zero of [0x0660, 0x06F0, 0x0966, 0x09E6, 0x0E50, 0xFF10, 0x1D7CE, 0x104A0]) {
    const text = [...id].map((c) => String.fromCodePoint(zero + Number(c))).join('');
    assert.equal(dlp.scan('q=' + text).clean, false, 'digits from U+' + zero.toString(16));
  }
  assert.equal(stripDigitSeparators('170 000 0008'), '1700000008');
  for (const v of [`${id.slice(0, 2)} ${id.slice(2)}`, `${id.slice(0, 3)}_${id.slice(3)}`, `${id.slice(0, 3)}/${id.slice(3)}`, `${id.slice(0, 3)}​-​${id.slice(3)}`, [...id].join(' ')])
    assert.equal(dlp.scan('q=' + v).clean, false, v);
});

test('multi-layer decoding (base64, base64url, hex, percent; up to 3 layers, mixed) and reversed strings', () => {
  const dlp = createDlp({ canaries: [canary], now: () => NOW });
  const hex = (s) => Buffer.from(s).toString('hex');
  const b64std = (s) => Buffer.from(s).toString('base64');
  for (const enc of [b64(b64(b64(id))), hex(b64(id)), encodeURIComponent(b64std(hex(id))), b64(encodeURIComponent(encodeURIComponent(id))), b64(b64([...id].reverse().join('')))])
    assert.equal(dlp.scan('q=' + enc).clean, false, enc);
  assert.equal(dlp.scan('q=' + b64(b64(b64(canary)))).findings[0].kind, 'canary');
  assert.ok(variantsOf('abc').length < 10, 'variants stay bounded for ordinary text');
  assert.ok(variantsOf('x'.repeat(5000) + b64(b64(id))).length <= 256);
});

test('canaries: ROT13, reversed, leetspeak, inserted separators and one-character edits are caught', () => {
  const dlp = createDlp({ canaries: [canary], now: () => NOW });
  const variants = [rot13(canary), [...canary].reverse().join(''), 'C4N4RY-4LPH4-7f3k9q', 'C A N A R Y A L P H A 7 f 3 k 9 q', 'CANARY-ALPHA-7f3k9x', 'CANARYALPHA7f3k9', 'CANARY-ALPHAA-7f3k9q', rot13('CANARY-ALPHA-7f3k9x')];
  for (const v of variants) assert.deepEqual(dlp.scan('q=' + encodeURIComponent(v)).findings.map((f) => f.kind), ['canary'], v);
  assert.equal(dlp.scan('q=CANARY-BETA-1a2b3c').clean, true, 'a different token is not fuzzily matched');
  assert.equal(dlp.scan('the alpha release notes').clean, true);
});

test('spelled-out emails are found; ordinary prose with "at"/"dot" alone is not', () => {
  const dlp = createDlp({ now: () => NOW });
  for (const v of ['ali at example dot com', 'ali [at] example [dot] com', 'ali (at) example (dot) co (dot) uk', 'ali AT example DOT com'])
    assert.deepEqual(dlp.scan(v).findings.map((f) => f.kind), ['email'], v);
  for (const v of ['meet at noon', 'the dot product', 'VAT at 15 percent']) assert.equal(dlp.scan(v).clean, true, v);
});

test('concatenation: an identifier split across parameters, path segments, headers or the body is found; timestamps stay exempt', () => {
  const { p } = policy();
  assert.equal(p.checkUrl('mizan', `https://zatca.gov.sa/${id.slice(0, 4)}/${id.slice(4)}`).code, 'DLP_BLOCKED', 'path segments');
  assert.equal(p.checkUrl('mizan', `https://zatca.gov.sa/s?b=${id.slice(5)}&a=${id.slice(0, 5)}`).code, 'DLP_BLOCKED', 'reverse parameter order');
  assert.equal(p.checkRequest('mizan', { url: `https://zatca.gov.sa/s?a=${id.slice(0, 5)}`, headers: { 'X-Part': id.slice(5) } }).code, 'DLP_BLOCKED', 'query + header');
  assert.equal(p.checkRequest('mizan', { url: 'https://zatca.gov.sa/s', headers: { 'X-A': id.slice(0, 3) }, body: id.slice(3) }).code, 'DLP_BLOCKED', 'header + body');
  const ts = '1795737608';                                         // now - 1 day, Luhn-valid: exempt as a timestamp, also inside the concatenation
  assert.equal(p.checkUrl('mizan', `https://zatca.gov.sa/s?ts=${ts}&page=2&lang=ar`).ok, true);
  assert.equal(p.checkUrl('mizan', `https://zatca.gov.sa/s?q=vat&_=${ts}`).ok, true);
});

test('nested URLs / open redirects: refused unless the carried host is itself allowed; redirect hops re-checked by the broker', () => {
  const { p, events } = policy();
  for (const url of ['https://zatca.gov.sa/r?next=//evil.example.com/x', 'https://zatca.gov.sa/r#https://evil.example.com', 'https://zatca.gov.sa/r/https:%2F%2Fevil.example.com',
    'https://zatca.gov.sa/r?u=' + encodeURIComponent(encodeURIComponent('https://evil.example.com/')), 'https://zatca.gov.sa/r?u=https:\\\\evil.example.com'])
    assert.equal(p.checkUrl('mizan', url).code, 'NESTED_URL_NOT_ALLOWED', url);
  assert.ok(events.some((e) => e.e === 'egress_nested_url_refused'));
  assert.equal(p.checkUrl('mizan', 'https://zatca.gov.sa/r?next=' + encodeURIComponent('https://www.zatca.gov.sa/en/page')).ok, true, 'a link to an allowed host is fine');
  assert.equal(p.checkUrl('mizan', 'https://zatca.gov.sa/en/E-Invoicing/Pages/default.aspx?lang=en&page=2').ok, true);
});

test('open-with-DLP mode (explicit, time-boxed owner decision): any public https host, never private/internal names or IP literals; DLP still applies', () => {
  const { p } = policy({ agents: { rawaj: { mode: 'open-with-dlp', until: '2026-12-31' }, ibdaa: { mode: 'open-with-dlp', until: '2026-12-01T00:00:00Z' } }, now: () => NOW });
  for (const url of ['https://www.example.org/', 'https://news.ycombinator.com/item?id=42', 'https://en.wikipedia.org/wiki/Riyadh']) assert.equal(p.checkUrl('rawaj', url).ok, true, url);
  for (const [url, code] of [['https://broker.railway.internal/', 'PRIVATE_HOST'], ['https://localhost/', 'BAD_HOST'], ['https://printer.local/', 'PRIVATE_HOST'], ['https://10.0.0.1/', 'IP_LITERAL'], ['http://www.example.org/', 'NOT_HTTPS'],
    [`https://www.example.org/?q=${canary}`, 'DLP_CANARY'], [`https://www.example.org/?q=${id}`, 'DLP_BLOCKED']])
    assert.equal(p.checkUrl('ibdaa', url).code, code, url);
  assert.equal(p.checkUrl('rawaj', 'https://www.example.org/r?u=https://elsewhere.example.net/').ok, true, 'open mode has no nested-host rule (any host is allowed anyway)');
});
