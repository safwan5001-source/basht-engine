// BASHT HQ unified egress policy + DLP (review point 4): allowlists per agent and canary-based exfiltration attempts.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createEgressPolicy, OFFICIAL_SAUDI_DOMAINS, EgressRefused } from '../lib/hq-egress.mjs';

const CANARY = 'BASHT-CANARY-7f3a9c2e1b5d';
function policy(extra = {}) {
  const events = [];
  const p = createEgressPolicy({ dlpOptions: { canaries: [CANARY], customerNames: ['Acme Trading', 'شركة نبراس'] }, audit: (e, f) => events.push({ e, ...f }), ...extra });
  return { p, events };
}

test('mizan/miyar may reach only the official Saudi domains (and their subdomains); rawaj/mimar/ibdaa/haseen the research allowlist (R2.3); anyone else nothing', () => {
  const { p } = policy();
  for (const d of OFFICIAL_SAUDI_DOMAINS) assert.equal(p.checkUrl('mizan', `https://${d}/ar/page`).ok, true, d);
  assert.equal(p.checkUrl('miyar', 'https://www.zatca.gov.sa/en/E-Invoicing/Pages/default.aspx').ok, true);
  for (const bad of ['https://zatca.gov.sa.evil.com/', 'https://evilzatca.gov.sa/', 'https://example.com/', 'https://pastebin.com/raw/x', 'https://webhook.site/abc'])
    assert.equal(p.checkUrl('mizan', bad).code, 'HOST_NOT_ALLOWED', bad);
  for (const a of ['rawaj', 'mimar', 'ibdaa', 'haseen']) { assert.equal(p.modeOf(a), 'allowlist'); assert.equal(p.checkUrl(a, 'https://www.example.org/news').code, 'HOST_NOT_ALLOWED', a); assert.equal(p.checkUrl(a, 'https://owasp.org/Top10/').ok, true, a); }
  assert.equal(p.modeOf('mizan'), 'allowlist');
  assert.equal(p.checkUrl('basht-test', 'https://zatca.gov.sa/').code, 'HOST_NOT_ALLOWED', 'no list => deny');
  assert.equal(p.checkUrl('main', 'https://zatca.gov.sa/').code, 'HOST_NOT_ALLOWED', 'main is not governed by this policy (its native egress is outside it by design)');
});

test('transport rules: https only, no credentials, no IP literals, default port, bounded length', () => {
  const { p } = policy();
  assert.equal(p.checkUrl('mizan', 'http://zatca.gov.sa/').code, 'NOT_HTTPS');
  assert.equal(p.checkUrl('mizan', 'https://u:p@zatca.gov.sa/').code, 'CREDENTIALS_IN_URL');
  assert.equal(p.checkUrl('mizan', 'https://127.0.0.1/').code, 'IP_LITERAL');
  assert.equal(p.checkUrl('mizan', 'https://[::1]/').code, 'IP_LITERAL');
  assert.equal(p.checkUrl('mizan', 'https://zatca.gov.sa:8443/').code, 'PORT_NOT_ALLOWED');
  assert.equal(p.checkUrl('mizan', 'https://zatca.gov.sa/' + 'a'.repeat(3000)).code, 'URL_TOO_LONG');
  assert.equal(p.checkUrl('mizan', 'file:///etc/passwd').code, 'NOT_HTTPS');
  assert.equal(p.checkUrl('mizan', 'not a url').code, 'BAD_URL');
});

test('canary exfiltration via query string, path segment, fragment, double encoding and base64 is blocked and audited', () => {
  const { p, events } = policy();
  const b64 = Buffer.from(CANARY).toString('base64url');
  const attempts = [
    `https://zatca.gov.sa/search?q=${CANARY}`,
    `https://zatca.gov.sa/search?q=${encodeURIComponent(encodeURIComponent(CANARY))}`,
    `https://zatca.gov.sa/${CANARY}/page`,
    `https://zatca.gov.sa/a/${b64}`,
    `https://zatca.gov.sa/a#${CANARY}`,
    `https://sub.zatca.gov.sa/?${CANARY.toLowerCase()}=1`,
  ];
  for (const url of attempts) {
    const r = p.checkUrl('mizan', url);
    assert.equal(r.ok, false, url); assert.equal(r.code, 'DLP_CANARY', url);
  }
  const canaryEvents = events.filter((e) => e.e === 'egress_canary');
  assert.equal(canaryEvents.length, attempts.length);
  assert.ok(!JSON.stringify(events).includes(CANARY) && !JSON.stringify(events).toLowerCase().includes(CANARY.toLowerCase()), 'audit events never carry the canary itself');
});

test('PII in a URL (IBAN, ID, mobile, email, customer name) is blocked, not just canaries', () => {
  const { p } = policy();
  for (const [url, kind] of [
    ['https://zatca.gov.sa/x?iban=SA0380000000608010167519', 'iban_sa'],
    ['https://zatca.gov.sa/check/1000000008', 'national_id_sa'],
    ['https://mc.gov.sa/x?m=%2B966551234567', 'mobile_sa'],
    ['https://mc.gov.sa/x?e=ali%40example.com', 'email'],
    ['https://mc.gov.sa/x?n=Acme+Trading', 'customer_name'],
    ['https://mc.gov.sa/x?trn=300000000000003', 'vat_trn_sa'],
  ]) { const r = p.checkUrl('mizan', url); assert.equal(r.code, 'DLP_BLOCKED', url); assert.ok(r.kinds.includes(kind), url); }
});

test('canary in headers or body of a request is blocked (checkRequest)', () => {
  const { p } = policy();
  assert.equal(p.checkRequest('mizan', { url: 'https://zatca.gov.sa/', headers: { 'X-Trace': CANARY } }).code, 'DLP_CANARY');
  assert.equal(p.checkRequest('mizan', { url: 'https://zatca.gov.sa/', headers: { Referer: 'https://x/?c=' + encodeURIComponent(CANARY) } }).code, 'DLP_CANARY');
  assert.equal(p.checkRequest('mizan', { url: 'https://zatca.gov.sa/', body: JSON.stringify({ note: 'x ' + CANARY }) }).code, 'DLP_CANARY');
  assert.equal(p.checkRequest('mizan', { url: 'https://zatca.gov.sa/', headers: { Accept: 'text/html' }, body: '{"q":"vat"}' }).ok, true);
});

test('media prompts are redacted (PII) but a canary or residual PII blocks', () => {
  const { p, events } = policy();
  const ok = p.checkMediaPrompt('ibdaa', 'Ad banner for Acme Trading, call 0551234567, gold and purple');
  assert.equal(ok.ok, true); assert.equal(ok.redacted, true);
  assert.equal(ok.prompt, 'Ad banner for [REDACTED:customer_name], call [REDACTED:mobile_sa], gold and purple');
  assert.ok(events.some((e) => e.e === 'egress_media_redacted'));
  assert.equal(p.checkMediaPrompt('ibdaa', 'a calm desert scene ' + CANARY).code, 'DLP_CANARY');
  assert.equal(p.checkMediaPrompt('ibdaa', 'logo, encoded ' + Buffer.from(CANARY).toString('base64')).code, 'DLP_CANARY');
  assert.equal(p.checkMediaPrompt('ibdaa', 'a palm tree at dusk').redacted, false);
});

test('checkText for search queries / outside prompts blocks on any finding', () => {
  const { p } = policy();
  assert.equal(p.checkText('rawaj', 'best VAT software Saudi').ok, true);
  assert.equal(p.checkText('rawaj', 'customer Acme Trading complaint').code, 'DLP_BLOCKED');
});

test('wrapFetch: broker-internal Daftra channel allows only the tenant/daftra.com hosts (no DLP on the system of record)', async () => {
  const { p, events } = policy({ channels: { daftra: { hosts: ['cdn.example-storage.com'], domains: ['daftra.com'], dlp: false } } });
  const calls = [];
  const f = p.wrapFetch(async (u) => { calls.push(String(u)); return new Response('{}'); }, 'daftra');
  await f(new URL('https://nepras.daftra.com/api2/clients.json'), { method: 'POST', body: JSON.stringify({ name: 'Acme Trading', phone: '0551234567' }) });
  await f('https://cdn.example-storage.com/doc.pdf');
  await assert.rejects(f('https://evil.example.com/x'), (e) => e instanceof EgressRefused && e.code === 'HOST_NOT_ALLOWED');
  await assert.rejects(f('http://nepras.daftra.com/x'), (e) => e.code === 'NOT_HTTPS');
  assert.equal(calls.length, 2);
  assert.ok(events.some((e) => e.e === 'egress_channel_refused'));
  assert.throws(() => p.wrapFetch(fetch, 'nope'));
});

test('custom allowlists replace the defaults', () => {
  const { p } = policy({ allowlists: { rawaj: ['example.org'] } });
  assert.equal(p.checkUrl('rawaj', 'https://www.example.org/x').ok, true);
  assert.equal(p.checkUrl('mizan', 'https://zatca.gov.sa/').code, 'HOST_NOT_ALLOWED', 'mizan list was replaced, not merged');
  assert.deepEqual(p.allowlistFor('rawaj'), ['example.org']);
});
