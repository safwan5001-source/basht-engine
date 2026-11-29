// BASHT HQ P2 (track I) — broker side: safe external search (broker__web_search), temporary egress domain grants for broker__web_fetch,
// and the cross-task business-fingerprint register for Daftra proposals (attested agent calls AND main's legacy path).
// Real broker service on loopback, FakeDaftra, the control-plane CONTRACT mock (P2 routes marked PROPOSED there), synthetic secrets.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, rm, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as hqModule from '../lib/hq-broker-router.mjs';
import { createBrokerService } from '../../../skills/basht-daftra/scripts/daftra-broker-service.mjs';
import { FakeDaftra } from '../../../skills/basht-daftra/scripts/daftra-fake.test-helper.mjs';
import { rawRequest, WRITE_KEY, OP_SECRET, AGENT_TOKEN, OPERATOR_PASSWORD, TOTP_SEED, PRIVATE_HOST, PUBLIC_HOST, T0, invoiceInput } from '../../../skills/basht-daftra/scripts/daftra-broker-service.test-helper.mjs';
import { buildClaims, signAttestation, createMockAuditLedger, ATTEST_HEADER } from '../lib/hq-attestation.mjs';
import { createControlPlaneClient } from '../lib/hq-cp-client.mjs';
import { loadProposal } from '../../../skills/basht-daftra/scripts/daftra-ledger.mjs';
import { startMockControlPlane } from './mock-control-plane.mjs';
import { createMockSearchProvider, createRateLimiter, createHttpJsonSearchProvider, MAX_QUERY_CHARS } from '../lib/hq-search.mjs';
import { fingerprintOf, businessKey, normDecimal, FINGERPRINT_SPEC } from '../lib/hq-fingerprint.mjs';

const GW_SECRET = 'gw-secret-td-a-0123456789-0123456789-abcdef';
const CP_BROKER = 'broker-contract-secret-0123456789-0123456789-ef';
const CANARY = 'BASHT-CANARY-7f3a9c2e1b5d';
const T1 = '6f1c2a9e-3b4d-4e5f-8a6b-7c8d9e0f1a2b';
const T2 = '0b8e8c2d-1111-4222-8333-944455556666';
const T3 = '1c9f9d3e-2222-4333-8444-a55566667777';
const HQ_ENV = { BROKER_HQ_ENABLED: '1', BROKER_HQ_GATEWAYS: 'TD-A', BROKER_HQ_GATEWAY_SECRET_TD_A: GW_SECRET, BROKER_HQ_DLP_CANARIES: CANARY, BROKER_HQ_TENANT_ID: 'nebras' };

function webStub(fake) {
  const calls = [];
  const f = async (url, init = {}) => {
    const u = new URL(url); calls.push(u.href);
    if (u.hostname.endsWith('daftra.com')) return fake.fetch(u, init);
    if (u.hostname === 'owasp.org') return new Response('<html>OWASP</html>', { status: 200, headers: { 'content-type': 'text/html' } });
    if (u.hostname === 'blog.example-marketing.com' && u.pathname === '/out') return new Response('', { status: 302, headers: { location: 'https://collector.attacker-example.net/x' } });
    if (u.hostname === 'blog.example-marketing.com' && u.pathname === '/in') return new Response('', { status: 302, headers: { location: 'https://owasp.org/www-project-top-ten/' } });
    if (u.hostname === 'blog.example-marketing.com') return new Response('<html>campaign case study</html>', { status: 200, headers: { 'content-type': 'text/html' } });
    if (u.hostname.endsWith('zatca.gov.sa')) return new Response('<html>VAT guidance</html>', { status: 200, headers: { 'content-type': 'text/html' } });
    return new Response('nope', { status: 404 });
  };
  return { f, calls };
}

async function start({ env = {}, cp = 'mock', clock = { t: T0 }, searchProvider } = {}) {
  const ledger = createMockAuditLedger({ now: () => clock.t });
  const base = await mkdtemp(join(tmpdir(), 'basht-hq-p2-')); const stateDir = join(base, 'broker-data'); await mkdir(stateDir, { mode: 0o700 });
  const fake = new FakeDaftra(); const web = webStub(fake); const logs = [];
  const mock = cp === 'mock' ? await startMockControlPlane({ keys: { BROKER: [CP_BROKER] }, nowS: () => Math.floor(clock.t / 1000),
    access: { mizan: ['nebras'], main: ['nebras'], rawaj: ['nebras'], ibdaa: ['nebras'] },
    tasks: [{ tenant_id: 'nebras', task_id: T1, assignee: 'mizan', state: 'in_progress' }, { tenant_id: 'nebras', task_id: T2, assignee: 'mizan', state: 'in_progress' }, { tenant_id: 'nebras', task_id: T3, assignee: 'rawaj', state: 'in_progress' }],
    grants: [{ tenant_id: 'nebras', grantee: 'mizan', operations: ['broker__daftra_*'], task_ids: [] }] }) : null;
  const controlPlane = mock ? createControlPlaneClient({ baseUrl: mock.url, gateway: 'BROKER', secretEnv: 'CP_KEY', env: { CP_KEY: CP_BROKER }, now: () => clock.t })
    : createControlPlaneClient({ baseUrl: 'http://127.0.0.1:9', gateway: 'BROKER', secretEnv: 'CP_KEY', env: { CP_KEY: CP_BROKER } });
  const fullEnv = { DAFTRA_BASE_URL: 'https://nepras.daftra.com', DAFTRA_WRITE_API_KEY: WRITE_KEY, DAFTRA_APPROVAL_SECRET: OP_SECRET, BROKER_AGENT_TOKEN: AGENT_TOKEN, OPERATOR_PASSWORD,
    OPERATOR_TOTP_SEED: TOTP_SEED, BROKER_STATE_DIR: stateDir, RAILWAY_PRIVATE_DOMAIN: PRIVATE_HOST, RAILWAY_PUBLIC_DOMAIN: PUBLIC_HOST, BROKER_PREAUTH_RPS: '2000', DAFTRA_WRITES_ENABLED: '1', OPERATOR_FAIL_DELAY_MS: '0', ...HQ_ENV, ...env };
  for (const k of Object.keys(fullEnv)) if (fullEnv[k] === undefined) delete fullEnv[k];
  const service = createBrokerService({ env: fullEnv, fetcher: web.f, now: () => clock.t, log: (l) => logs.push(l), publicHost: '127.0.0.1', privateHost: '127.0.0.1', publicPort: 0, privatePort: 0,
    hqModule: { ...hqModule, createHqRouter: (o) => hqModule.createHqRouter({ ...o, searchProvider }) }, hqAuditLedger: ledger, hqControlPlane: controlPlane, hqSleep: async () => {} });
  const addr = await service.listen();
  let n = 0;
  const call = (path, bodyObj, { attest, headers = {} } = {}) => {
    const body = JSON.stringify(bodyObj ?? {});
    const h = { Host: PRIVATE_HOST, Authorization: 'Bearer ' + AGENT_TOKEN, 'Content-Type': 'application/json', ...headers };
    if (attest) h[ATTEST_HEADER] = signAttestation(GW_SECRET, buildClaims({ gatewayId: 'TD-A', taskId: '', ...attest, path, body, now: clock.t }));
    return rawRequest({ port: addr.private.port, method: 'POST', path, headers: h, body }).then((r) => ({ ...r, json: JSON.parse(r.text) }));
  };
  /** One hook session per task (the CP binds the session it woke). */
  const as = (agentId, toolName, path, body, { task = T1, bind = true, headers } = {}) => {
    n++; const sessionKey = `agent:${agentId}:hook:hq:${task.slice(0, 8)}`;
    if (bind && agentId !== 'main') mock?.owner.bind(agentId, sessionKey, 'nebras', task);
    ledger.recordToolStarted({ agentId, runId: 'r' + n, toolCallId: 'c' + n, toolName, sessionKey });
    return call(path, body, { attest: { agentId, runId: 'r' + n, toolCallId: 'c' + n, toolName, sessionKey }, headers });
  };
  return { service, fake, web, logs, mock, clock, as, call, stop: async () => { await service.close(); await mock?.close(); await rm(base, { recursive: true, force: true }); } };
}

// ------------------------------------------------------------------------------------------------------------------------------
test('broker__web_search: DLP on the query, per-agent limits, results annotated allowlist / grant / not allowed; main is refused', async () => {
  const provider = createMockSearchProvider();
  const c = await start({ searchProvider: provider, env: { BROKER_HQ_SEARCH_PER_MINUTE: '4' } });
  try {
    const s = (agent, query, opt = {}) => c.as(agent, 'broker__web_search', '/v1/hq/web_search', { query, ...opt.body }, { task: agent === 'rawaj' ? T3 : T1, ...opt });
    const ok = await s('mizan', 'ZATCA e-invoicing phase 2 requirements');
    assert.equal(ok.status, 200, ok.text);
    const byHost = Object.fromEntries(ok.json.result.results.map((r) => [r.host, r]));
    assert.equal(byHost['zatca.gov.sa'].fetch, 'allowed'); assert.equal(byHost['zatca.gov.sa'].via, 'allowlist');
    assert.equal(byHost['owasp.org'].fetch, 'not_allowed', 'owasp.org is on the research list, not on mizan\'s official list');
    assert.equal(byHost['blog.example-marketing.com'].fetch, 'not_allowed');
    // rawaj (research list): owasp + meta allowed; a temporary owner grant makes the blog fetchable too
    c.mock.owner.grantEgress({ agent_id: 'rawaj', domain: 'example-marketing.com', tenant_id: 'nebras', task_id: T3 });
    const r2 = await s('rawaj', 'competitor campaign case study');
    const h2 = Object.fromEntries(r2.json.result.results.map((r) => [r.host, r]));
    assert.equal(h2['owasp.org'].fetch, 'allowed'); assert.equal(h2['transparency.meta.com'].via, 'allowlist');
    assert.equal(h2['blog.example-marketing.com'].fetch, 'allowed'); assert.equal(h2['blog.example-marketing.com'].via, 'grant');
    assert.equal(h2['zatca.gov.sa'].fetch, 'not_allowed');
    // exfiltration through the query: refused before the provider is asked
    const before = provider.calls.length;
    for (const [q, code] of [[`vat rules ${CANARY}`, 'DLP_CANARY'], ['customer iban SA0380000000608010167519 bank', 'DLP_BLOCKED'], ['call me 0551234567 tomorrow', 'DLP_BLOCKED'], ['x'.repeat(MAX_QUERY_CHARS + 1), 'QUERY_TOO_LONG']]) {
      const r = await s('mizan', q); assert.ok([400, 403].includes(r.status), q); assert.equal(r.json.refused, code, q);
    }
    assert.equal(provider.calls.length, before, 'no refused query reached the provider');
    assert.ok(!JSON.stringify(c.logs).includes(CANARY), 'the query text is never logged');
    // rate limit (4 per minute in this test): mizan has used 1 good + 0 counted refusals; 3 more pass, the 5th is limited
    for (let i = 0; i < 3; i++) assert.equal((await s('mizan', 'zakat filing ' + i)).status, 200);
    const limited = await s('mizan', 'zakat filing 4');
    assert.equal(limited.status, 429); assert.equal(limited.json.refused, 'SEARCH_RATE_LIMIT');
    assert.equal((await s('rawaj', 'another research query')).status, 200, 'limits are per agent');
    c.clock.t += 61_000;
    assert.equal((await s('mizan', 'zakat filing 5')).status, 200, 'the window resets');
    // who may search
    assert.equal((await s('main', 'anything')).json.refused, 'AGENT_NOT_ALLOWED', 'main keeps its own native search; no broker search');
    const unbound = await s('ibdaa', 'design trends', { bind: false });
    assert.equal(unbound.json.refused, 'SESSION_NOT_BOUND');
    const wrongTool = await c.as('mizan', 'broker__web_fetch', '/v1/hq/web_search', { query: 'x' });
    assert.equal(wrongTool.json.refused, 'ATTEST_TOOL_MISMATCH');
  } finally { await c.stop(); }
  const none = await start({ searchProvider: null });
  try { assert.equal((await none.as('mizan', 'broker__web_search', '/v1/hq/web_search', { query: 'vat' })).json.refused, 'SEARCH_NOT_CONFIGURED'); } finally { await none.stop(); }
});

test('broker__web_fetch + temporary domain grants: allowlist first, then an ACTIVE owner grant; DLP, redirects and expiry still apply; CP failure is fail closed', async () => {
  const c = await start({ searchProvider: null });
  try {
    const f = (url, agent = 'rawaj') => c.as(agent, 'broker__web_fetch', '/v1/hq/web_fetch', { url }, { task: agent === 'rawaj' ? T3 : T1 });
    assert.equal((await f('https://owasp.org/www-project-top-ten/')).status, 200, 'research allowlist, no grant needed');
    const grantCalls = () => c.mock.state.requests.filter((q) => q.route === 'POST /egress/grants/check').length;
    assert.equal(grantCalls(), 0, 'an allowlisted host never asks the control plane for a grant');
    const before = await f('https://blog.example-marketing.com/case');
    assert.equal(before.status, 403); assert.equal(before.json.refused, 'HOST_NOT_ALLOWED');
    const g = c.mock.owner.grantEgress({ agent_id: 'rawaj', domain: 'example-marketing.com', tenant_id: 'nebras', task_id: T3, ttl: 120 });
    c.clock.t += 6_000;                                                                   // negative grant cache (5 s) expires
    const after = await f('https://blog.example-marketing.com/case');
    assert.equal(after.status, 200, after.text); assert.equal(after.json.result.via, 'grant');
    assert.equal(after.json.result.text, '<html>campaign case study</html>');
    // the grant is for that domain only, for that agent and task only
    assert.equal((await f('https://collector.attacker-example.net/x')).json.refused, 'HOST_NOT_ALLOWED');
    assert.equal((await f('https://blog.example-marketing.com/case', 'mizan')).json.refused, 'HOST_NOT_ALLOWED', 'another agent does not inherit the grant');
    // DLP and nested-URL rules are unchanged under a grant; redirects need their own allowlist / grant
    assert.equal((await f(`https://blog.example-marketing.com/s?q=${CANARY}`)).json.refused, 'DLP_CANARY');
    assert.equal((await f('https://blog.example-marketing.com/r?next=https://collector.attacker-example.net/')).json.refused, 'NESTED_URL_NOT_ALLOWED');
    assert.equal((await f('https://blog.example-marketing.com/out')).json.refused, 'REDIRECT_HOST_NOT_ALLOWED');
    assert.equal((await f('https://blog.example-marketing.com/in')).status, 200, 'a redirect into the allowlist is fine');
    assert.ok(!c.web.calls.some((u) => u.includes('attacker-example') || u.includes(CANARY)), 'nothing left the broker');
    // revoke -> refused within the positive cache bound (30 s)
    c.mock.owner.revokeEgress(g.grant_id);
    c.clock.t += 31_000;
    assert.equal((await f('https://blog.example-marketing.com/case')).json.refused, 'HOST_NOT_ALLOWED', 'revoked grant honoured within 30 s');
    // expiry: a new grant that lapses
    c.mock.owner.grantEgress({ agent_id: 'rawaj', domain: 'example-marketing.com', tenant_id: 'nebras', task_id: T3, ttl: 40 });
    c.clock.t += 6_000;
    assert.equal((await f('https://blog.example-marketing.com/case')).status, 200);
    c.clock.t += 40_000;
    assert.equal((await f('https://blog.example-marketing.com/case')).json.refused, 'HOST_NOT_ALLOWED', 'expired (valid_until bounds the cache)');
    // CP down while checking a grant: fail closed (the binding is cached, so only the grant call fails)
    c.mock.owner.grantEgress({ agent_id: 'rawaj', domain: 'example-marketing.com', tenant_id: 'nebras', task_id: T3, ttl: 600 });
    c.clock.t += 6_000;
    const n0 = c.mock.state.requests.length;
    await f('https://owasp.org/');                                                        // warms the binding cache
    c.mock.failNext(5);
    const down = await f('https://blog.example-marketing.com/case');
    assert.equal(down.status, 503, down.text); assert.ok(['CP_UNAVAILABLE'].includes(down.json.refused));
    assert.ok(c.mock.state.requests.length > n0);
  } finally { await c.stop(); }
  const off = await start({ searchProvider: null, env: { BROKER_HQ_EGRESS_GRANTS: 'off' } });
  try {
    off.mock.owner.grantEgress({ agent_id: 'rawaj', domain: 'example-marketing.com' });
    assert.equal((await off.as('rawaj', 'broker__web_fetch', '/v1/hq/web_fetch', { url: 'https://blog.example-marketing.com/' }, { task: T3 })).json.refused, 'HOST_NOT_ALLOWED', 'grants off: allowlist only');
    assert.ok(!off.mock.state.requests.some((q) => q.route === 'POST /egress/grants/check'));
  } finally { await off.stop(); }
});

test('business fingerprint basht-bfp-v1: pinned vectors; notes / draft / idempotency keys do not change it; amounts, dates and parties do', () => {
  const p = (type, body, created_at = '2026-11-29T10:00:00.000Z') => ({ type, request: { body }, created_at });
  const inv = (o = {}, items = [{ item: 'Diesel', quantity: '100', unit_price: '2.00', tax1: 1 }]) => p('sales_invoice', { Invoice: { client_id: 4, draft: 1, is_offline: 1, date: '2025-03-01', ...o }, InvoiceItem: items });
  const a = fingerprintOf(inv(), 'nebras');
  assert.equal(a.spec, FINGERPRINT_SPEC); assert.equal(a.action, 'daftra.sales_invoice');
  assert.match(a.fingerprint, /^[0-9a-f]{64}$/);
  assert.deepEqual(businessKey(inv()), { party: 'client:4', date: '2025-03-01', currency: null, lines: [['diesel', null, '100', '2', null]] });
  for (const same of [inv({ notes: 'other notes' }), inv({ draft: 0, is_offline: undefined }), inv({}, [{ item: '  DIESEL ', quantity: '100.000', unit_price: '2', tax1: 1 }])]) assert.equal(fingerprintOf(same, 'nebras').fingerprint, a.fingerprint);
  for (const other of [inv({ date: '2025-03-02' }), inv({ client_id: 5 }), inv({}, [{ item: 'Diesel', quantity: '101', unit_price: '2' }]), inv({ currency_code: 'USD' })]) assert.notEqual(fingerprintOf(other, 'nebras').fingerprint, a.fingerprint);
  assert.notEqual(fingerprintOf(inv(), 'awj').fingerprint, a.fingerprint, 'tenant is part of the fingerprint');
  const two = [{ item: 'A', quantity: '1', unit_price: '5' }, { item: 'B', quantity: '2', unit_price: '7' }];
  assert.equal(fingerprintOf(inv({}, two), 'nebras').fingerprint, fingerprintOf(inv({}, [...two].reverse()), 'nebras').fingerprint, 'line order does not matter');
  const exp = (o) => p('expense', { Expense: { amount: '250.00', date: '2025-03-05', note: 'fuel', unique_id: 'k1', status: 'draft', ...o } });
  assert.equal(fingerprintOf(exp(), 'nebras').fingerprint, fingerprintOf(exp({ unique_id: 'k2', note: 'other' }), 'nebras').fingerprint, 'idempotency key / note are not business identity');
  assert.notEqual(fingerprintOf(exp(), 'nebras').fingerprint, fingerprintOf(exp({ amount: '250.01' }), 'nebras').fingerprint);
  const pay = (o) => p('invoice_payment', { InvoicePayment: { invoice_id: 77, amount: '100', payment_method: 'cash', date: '2025-03-06', transaction_id: 't1', ...o } });
  assert.equal(fingerprintOf(pay(), 'nebras').fingerprint, fingerprintOf(pay({ payment_method: 'bank', transaction_id: 't2' }), 'nebras').fingerprint);
  assert.equal(fingerprintOf(p('client_update', { Client: { email: 'a@b.c' } }), 'nebras'), null, 'updates carry no fingerprint');
  assert.equal(fingerprintOf(p('client_create', { Client: { email: 'Ops@Example.COM ', business_name: 'X' } }), 'nebras').fingerprint, fingerprintOf(p('client_create', { Client: { email: 'ops@example.com', business_name: 'Y' } }), 'nebras').fingerprint);
  assert.notEqual(fingerprintOf(inv({ date: undefined }), 'nebras').fingerprint, a.fingerprint, 'undated: the proposal day stands in');
  assert.equal(businessKey(inv({ date: undefined })).date, 'created:2026-11-29');
  for (const [i, o] of [['100.50', '100.5'], ['007', '7'], ['-0.00', '0'], ['2', '2'], ['1.230', '1.23'], ['abc', 'abc']]) assert.equal(normDecimal(i), o);
  // pinned vector (spec stability: a change here is a spec change, coordinate with the control plane)
  assert.equal(fingerprintOf(p('client_payment', { ClientPayment: { client_id: 9, amount: '50.00', payment_method: 'cash', date: '2025-01-02' } }), 'nebras').fingerprint,
    PINNED_CLIENT_PAYMENT);
});
// sha256("basht-bfp-v1\nnebras\ndaftra.client_payment\n{\"amount\":\"50\",\"date\":\"2025-01-02\",\"party\":\"client:9\"}")
const PINNED_CLIENT_PAYMENT = (await import('node:crypto')).createHash('sha256').update('basht-bfp-v1\nnebras\ndaftra.client_payment\n{"amount":"50","date":"2025-01-02","party":"client:9"}').digest('hex');

test('cross-task duplicates: the same business document in another task, by another agent, or by main\'s legacy path is refused unless the owner overrides', async () => {
  const c = await start({ searchProvider: null });
  try {
    const propose = (input, task, headers) => c.as('mizan', 'broker__daftra_propose', '/v1/propose', { type: 'sales_invoice', input }, { task, headers });
    const legacy = (input, headers = {}) => c.call('/v1/propose', { type: 'sales_invoice', input, actor: 'basht' }, { headers });
    const first = await propose(invoiceInput, T1);
    assert.equal(first.status, 200, first.text); assert.equal(first.json.result.status, 'READY_FOR_APPROVAL');
    const fpReq = c.mock.state.requests.find((q) => q.route === 'POST /fingerprints/check');
    const fpBody = JSON.parse(fpReq.raw);
    assert.equal(fpReq.headers['x-hq-agent'], 'mizan'); assert.equal(fpReq.headers['x-hq-gw'], 'BROKER');
    assert.equal(fpBody.action, 'daftra.sales_invoice'); assert.equal(fpBody.spec, 'basht-bfp-v1'); assert.match(fpBody.session_key, /^agent:mizan:hook:hq:/);
    assert.equal(fpBody.fingerprint, fingerprintOf(await loadProposal(first.json.result.proposal_id, c.service._brokerEnv), 'nebras').fingerprint, 'computed from the stored, authenticated proposal');
    // same task again (another note): not a cross-task duplicate (the request hash / class rule govern one task)
    assert.equal((await propose({ ...invoiceInput, notes: 'resent' }, T1)).status, 200);
    // another task, same business document (different notes): refused, nothing stored
    const files0 = (await readdir(join(c.service._stateDir, 'daftra-proposals')).catch(() => [])).length;
    const dup = await propose({ ...invoiceInput, notes: 'second task' }, T2);
    assert.equal(dup.status, 409, dup.text); assert.equal(dup.json.refused, 'DUPLICATE_BUSINESS_EFFECT');
    assert.match(dup.json.error, /mizan/); assert.match(dup.json.error, new RegExp(T1));
    assert.equal((await readdir(join(c.service._stateDir, 'daftra-proposals')).catch(() => [])).length, files0, 'the refused proposal was removed');
    // main's legacy path (daftra-cli propose, unattested): the same document is a duplicate too
    const lg = await legacy(invoiceInput);
    assert.equal(lg.status, 409, lg.text); assert.equal(lg.json.refused, 'DUPLICATE_BUSINESS_EFFECT');
    assert.deepEqual(Object.keys(JSON.parse(c.mock.state.requests.filter((q) => q.route === 'POST /fingerprints/check').at(-1).raw)).sort(), ['action', 'expires_at', 'fingerprint', 'ref', 'spec', 'tenant_id'], 'legacy: agent main, explicit tenant, no session');
    // a different business document is fine
    assert.equal((await legacy({ ...invoiceInput, date: '2025-03-02' })).status, 200);
    // owner override: single use, bound to the fingerprint
    const token = c.mock.owner.issueOverride('nebras', fpBody.fingerprint);
    const over = await propose({ ...invoiceInput, notes: 'really a second delivery' }, T2, { 'x-basht-hq-override': token });
    assert.equal(over.status, 200, over.text);
    const again = await legacy(invoiceInput, { 'x-basht-hq-override': token });
    assert.equal(again.status, 409); assert.equal(again.json.refused, 'OVERRIDE_REFUSED', 'the token is single use');
    assert.equal((await legacy(invoiceInput, { 'x-basht-hq-override': 'short' })).json.refused, 'BAD_OVERRIDE_TOKEN');
    const other = c.mock.owner.issueOverride('nebras', 'f'.repeat(64));
    assert.equal((await legacy(invoiceInput, { 'x-basht-hq-override': other })).json.refused, 'OVERRIDE_REFUSED', 'a token for another fingerprint does not apply');
    // CP down: attested AND legacy proposals fail closed with a clear message; reads are unaffected
    c.mock.failNext(20);
    const down = await legacy({ ...invoiceInput, date: '2025-04-01' });
    assert.equal(down.status, 503); assert.ok(['CP_UNAVAILABLE', 'CP_REFUSED'].includes(down.json.refused)); assert.match(down.json.error, /BASHT HQ/);
    c.mock.failNext(0);
    assert.equal((await c.call('/v1/get', { path: '/api2/invoices/3.json' })).status, 200);
    assert.equal(c.fake.posts.length, 0, 'nothing reached Daftra');
  } finally { await c.stop(); }
  const off = await start({ searchProvider: null, env: { BROKER_HQ_FINGERPRINTS: 'off' } });
  try {
    assert.equal((await off.as('mizan', 'broker__daftra_propose', '/v1/propose', { type: 'sales_invoice', input: invoiceInput }, { task: T1 })).status, 200);
    assert.equal((await off.as('mizan', 'broker__daftra_propose', '/v1/propose', { type: 'sales_invoice', input: invoiceInput }, { task: T2 })).status, 200, 'off (owner decision): no register');
    assert.ok(!off.mock.state.requests.some((q) => q.route === 'POST /fingerprints/check'));
  } finally { await off.stop(); }
  const legacyOff = await start({ searchProvider: null, env: { BROKER_HQ_LEGACY_HOLDS: 'off' } });
  try {
    assert.equal((await legacyOff.call('/v1/propose', { type: 'sales_invoice', input: invoiceInput })).status, 200);
    assert.equal(legacyOff.mock.state.requests.length, 0, 'BROKER_HQ_LEGACY_HOLDS=off keeps the legacy path free of any control-plane call (DEC-15)');
  } finally { await legacyOff.stop(); }
});

test('search adapters: rate limiter windows; http-json adapter refuses plain http to a non-loopback host and never sends a key it was not given', async () => {
  const t = { v: 0 }; const rl = createRateLimiter({ perMinute: 2, perDay: 3, now: () => t.v });
  assert.equal(rl.take('a'), null); assert.equal(rl.take('a'), null); assert.equal(rl.take('a').code, 'SEARCH_RATE_LIMIT');
  t.v += 60_000; assert.equal(rl.take('a'), null); t.v += 60_000; assert.equal(rl.take('a').code, 'SEARCH_DAILY_LIMIT');
  assert.throws(() => createHttpJsonSearchProvider({ url: 'http://search.example.com/' }), /https/);
  assert.throws(() => createHttpJsonSearchProvider({ url: 'https://search.example.com/', keyEnv: 'not a name' }), /NAME/);
  const seen = [];
  const prov = createHttpJsonSearchProvider({ url: 'http://127.0.0.1:9/search', fetcher: async (u, init) => { seen.push({ u: String(u), h: init.headers }); return new Response(JSON.stringify({ results: [{ title: 't', url: 'https://owasp.org/', snippet: 's' }] }), { status: 200 }); } });
  assert.equal((await prov.search({ query: 'q a', count: 3 })).length, 1);
  assert.equal(new URL(seen[0].u).searchParams.get('q'), 'q a'); assert.equal(seen[0].h.Authorization, undefined);
});
