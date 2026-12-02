// BASHT HQ broker extension wired into the REAL broker service (loopback HTTP, FakeDaftra, synthetic secrets) and the
// control-plane CONTRACT mock (hq-cp-contract.test.mjs pins the mock to the real safwan-api API, R1.2).
// Flag OFF (or module absent) => the old behaviour. Flag ON => attested identity, per-agent policy, egress/DLP, preflight; the broker
// talks to the control plane as the BROKER principal only (R4 M8).
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as hqModule from '../lib/hq-broker-router.mjs';
import { createBrokerService, readAudit } from '../../../skills/basht-daftra/scripts/daftra-broker-service.mjs';
import { FakeDaftra } from '../../../skills/basht-daftra/scripts/daftra-fake.test-helper.mjs';
import { rawRequest, WRITE_KEY, OP_SECRET, AGENT_TOKEN, OPERATOR_PASSWORD, TOTP_SEED, PRIVATE_HOST, PUBLIC_HOST, T0, invoiceInput, Operator } from '../../../skills/basht-daftra/scripts/daftra-broker-service.test-helper.mjs';
import { deriveTotpSecret, totpCode, stepAt } from '../../../skills/basht-daftra/scripts/daftra-operator-auth.mjs';
import { loadProposal } from '../../../skills/basht-daftra/scripts/daftra-ledger.mjs';
import { buildClaims, signAttestation, createMockAuditLedger, ATTEST_HEADER } from '../lib/hq-attestation.mjs';
import { createControlPlaneClient } from '../lib/hq-cp-client.mjs';
import { startMockControlPlane } from './mock-control-plane.mjs';
import { DEFAULT_AGENT_ALLOWLISTS } from '../lib/hq-egress.mjs';

const GW_SECRET = 'gw-secret-td-a-0123456789-0123456789-abcdef';
const CP_BROKER = 'broker-contract-secret-0123456789-0123456789-ef';
const CANARY = 'BASHT-CANARY-7f3a9c2e1b5d';
const T1 = '6f1c2a9e-3b4d-4e5f-8a6b-7c8d9e0f1a2b';
const T2 = '0b8e8c2d-1111-4222-8333-944455556666';
const T3 = '1c9f9d3e-2222-4333-8444-a55566667777';
const T4 = '2da0ae4f-3333-4444-8555-b66677778888';
const T5 = '3eb1bf50-4444-4555-8666-c77788889999';
const HQ_ENV = { BROKER_HQ_ENABLED: '1', BROKER_HQ_GATEWAYS: 'TD-A', BROKER_HQ_GATEWAY_SECRET_TD_A: GW_SECRET, BROKER_HQ_DLP_CANARIES: CANARY, BROKER_HQ_TENANT_ID: 'nebras' };

function webStub(fake) {
  const calls = [];
  const f = async (url, init = {}) => {
    const u = new URL(url); calls.push(u.href);
    if (u.hostname.endsWith('daftra.com')) return fake.fetch(u, init);
    if (u.hostname === 'zatca.gov.sa' && u.pathname === '/redirect-out') return new Response('', { status: 302, headers: { location: 'https://evil.example.com/steal' } });
    if (u.hostname === 'zatca.gov.sa' && u.pathname === '/redirect-in') return new Response('', { status: 302, headers: { location: 'https://www.zatca.gov.sa/en/page' } });
    if (u.hostname.endsWith('zatca.gov.sa')) return new Response('<html>VAT guidance</html>', { status: 200, headers: { 'content-type': 'text/html; charset=utf-8' } });
    if (u.hostname === 'news.example.org' && u.pathname === '/to-internal') return new Response('', { status: 302, headers: { location: 'https://broker.railway.internal/v1/get' } });
    if (u.hostname === 'news.example.org' && u.pathname === '/big') return new Response('x'.repeat(3 * 1024 * 1024), { status: 200, headers: { 'content-type': 'text/plain' } });
    if (u.hostname === 'news.example.org' && u.pathname === '/huge') return new Response('x', { status: 200, headers: { 'content-type': 'text/plain', 'content-length': String(64 * 1024 * 1024) } });
    if (u.hostname === 'news.example.org') return new Response('<html>market news</html>', { status: 200, headers: { 'content-type': 'text/html' } });
    return new Response('nope', { status: 404 });
  };
  return { f, calls };
}

async function start({ env = {}, withModule = true, cp = 'mock', clock = { t: T0 }, base: keepBase, principal = 'BROKER', fake = new FakeDaftra(), cpWrap = (x) => x } = {}) {
  const ledger = createMockAuditLedger({ now: () => clock.t });
  const base = keepBase ?? await mkdtemp(join(tmpdir(), 'basht-hq-')); const stateDir = join(base, 'broker-data'); if (!keepBase) await mkdir(stateDir, { mode: 0o700 });
  fake.created.invoices = { 5001: { id: 5001, summary_total: '230.00' } };
  const web = webStub(fake); const logs = [];
  const mock = cp === 'mock' ? await startMockControlPlane({ keys: { BROKER: [CP_BROKER], 'TD-B': [CP_BROKER + 'tdb'] }, access: { mizan: ['nebras', 'awj'], main: ['nebras'], miyar: ['nebras'], rawaj: ['nebras'] },
    tasks: [{ tenant_id: 'nebras', task_id: T1, assignee: 'mizan', state: 'in_progress' }, { tenant_id: 'nebras', task_id: T2, assignee: 'mizan', state: 'assigned' }, { tenant_id: 'nebras', task_id: T3, assignee: 'rawaj', state: 'in_progress' }, { tenant_id: 'nebras', task_id: T4, assignee: 'miyar', state: 'in_progress' }, { tenant_id: 'awj', task_id: T5, assignee: 'mizan', state: 'in_progress' }],
    grants: [{ tenant_id: 'nebras', grantee: 'mizan', operations: ['broker__daftra_*'], task_ids: [] }] }) : null;
  const keyOf = principal === 'BROKER' ? CP_BROKER : CP_BROKER + 'tdb';
  const controlPlane = mock ? createControlPlaneClient({ baseUrl: mock.url, gateway: principal, secretEnv: 'CP_KEY', env: { CP_KEY: keyOf } })
    : (cp === 'down' ? createControlPlaneClient({ baseUrl: 'http://127.0.0.1:9', gateway: principal, secretEnv: 'CP_KEY', env: { CP_KEY: keyOf } }) : undefined);
  const fullEnv = { DAFTRA_BASE_URL: 'https://nepras.daftra.com', DAFTRA_WRITE_API_KEY: WRITE_KEY, DAFTRA_APPROVAL_SECRET: OP_SECRET, BROKER_AGENT_TOKEN: AGENT_TOKEN, OPERATOR_PASSWORD,
    OPERATOR_TOTP_SEED: TOTP_SEED, BROKER_STATE_DIR: stateDir, RAILWAY_PRIVATE_DOMAIN: PRIVATE_HOST, RAILWAY_PUBLIC_DOMAIN: PUBLIC_HOST, BROKER_PREAUTH_RPS: '2000', DAFTRA_WRITES_ENABLED: '1', OPERATOR_FAIL_DELAY_MS: '0', ...env };
  for (const k of Object.keys(fullEnv)) if (fullEnv[k] === undefined) delete fullEnv[k];
  const service = createBrokerService({ env: fullEnv, fetcher: web.f, now: () => clock.t, log: (l) => logs.push(l), publicHost: '127.0.0.1', privateHost: '127.0.0.1', publicPort: 0, privatePort: 0,
    hqModule: withModule ? hqModule : undefined, hqAuditLedger: ledger, hqControlPlane: controlPlane ? cpWrap(controlPlane) : controlPlane, hqSleep: async () => {} });
  const addr = await service.listen();
  const octx = { publicPort: addr.public.port, publicOrigin: 'http://127.0.0.1:' + addr.public.port, clock,
    totp: (o = 0) => totpCode(deriveTotpSecret(TOTP_SEED), stepAt(clock.t) + o), freshCode() { clock.t += 30_000; return totpCode(deriveTotpSecret(TOTP_SEED), stepAt(clock.t)); } };
  const call = (path, bodyObj, { attest, headers = {} } = {}) => {
    const body = JSON.stringify(bodyObj ?? {});
    const h = { Host: PRIVATE_HOST, Authorization: 'Bearer ' + AGENT_TOKEN, 'Content-Type': 'application/json', ...headers };
    if (attest) {
      const sessionKey = attest.sessionKey ?? `agent:${attest.agentId}:hq:x`;
      // E-16: the control plane binds the hook session it woke to ONE task (default: the claimed task, else T1)
      if (mock && attest.agentId !== 'main' && attest.bind !== false) mock.owner.bind(attest.agentId, sessionKey, attest.boundTenant ?? 'nebras', attest.boundTask ?? (attest.taskId || T1));
      const { secret, bind, boundTask, boundTenant, ledgerSession, ...claimsIn } = attest;
      h[ATTEST_HEADER] = signAttestation(secret ?? GW_SECRET, buildClaims({ gatewayId: 'TD-A', toolName: 'broker__web_fetch_allowlisted', taskId: '', ...claimsIn, sessionKey, path, body, now: clock.t }));
    }
    return rawRequest({ port: addr.private.port, method: 'POST', path, headers: h, body }).then((r) => ({ ...r, json: JSON.parse(r.text) }));
  };
  const operator = async () => { const op = new Operator(octx); const r = await op.login(); assert.equal(r.status, 303, 'operator login'); return op; };
  const approve = async (op, id) => { await op.proposalPage(id); return op.decide(id, 'approve'); };
  return { service, fake, web, logs, ledger, mock, clock, stateDir, base, call, operator, approve,
    close: async () => { await service.close(); await mock?.close(); },
    stop: async () => { await service.close(); await mock?.close(); await rm(base, { recursive: true, force: true }); } };
}
const live = (c, { agentId = 'mizan', runId = 'run-1', toolCallId = 'call-1', toolName = 'broker__web_fetch_allowlisted', sessionKey = `agent:${agentId}:hq:x` } = {}) => c.ledger.recordToolStarted({ agentId, runId, toolCallId, toolName, ...(sessionKey === null ? {} : { sessionKey }) });
let n = 0;
// one hook session per call (as the control plane wakes one session per task)
const attestedCall = (c, path, body, agentId, toolName, taskId = '', extra = {}) => {
  n++; const sessionKey = extra.sessionKey ?? `agent:${agentId}:hook:s${n}`;
  live(c, { agentId, runId: 'r' + n, toolCallId: 'c' + n, toolName, sessionKey: extra.ledgerSession === undefined ? sessionKey : extra.ledgerSession });
  return c.call(path, body, { attest: { agentId, runId: 'r' + n, toolCallId: 'c' + n, toolName, taskId, ...extra, sessionKey } });
};

test('flag OFF (default), or flag ON without the module installed: no HQ, /v1/hq/* is 404, the proposal actor is the old value', async () => {
  for (const o of [{ env: { BROKER_HQ_GATEWAYS: 'TD-A', BROKER_HQ_GATEWAY_SECRET_TD_A: GW_SECRET } }, { env: HQ_ENV, withModule: false }]) {
    const c = await start(o);
    try {
      assert.equal(c.service._hq, null);
      assert.equal((await c.call('/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/' })).status, 404);
      const p = await c.call('/v1/propose', { type: 'sales_invoice', input: invoiceInput, actor: 'mizan' });
      assert.equal(p.status, 200);
      assert.equal((await loadProposal(p.json.result.proposal_id, c.service._brokerEnv)).actor, 'agent:mizan', 'unchanged legacy behaviour');
      assert.equal(c.mock.state.requests.length, 0, 'the control plane is never called');
      if (o.withModule === false) assert.ok(c.logs.some((l) => l.includes('HQ module is not installed')));
    } finally { await c.stop(); }
  }
});

test('flag ON, attested + audit-correlated mizan web fetch succeeds; a forged call with a valid signature is refused', async () => {
  const c = await start({ env: HQ_ENV });
  try {
    live(c);
    const ok = await c.call('/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/en/vat' }, { attest: { agentId: 'mizan', runId: 'run-1', toolCallId: 'call-1' } });
    assert.equal(ok.status, 200, ok.text); assert.equal(ok.json.result.text, '<html>VAT guidance</html>');
    const forged = await c.call('/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/en/vat' }, { attest: { agentId: 'mizan', runId: 'run-1', toolCallId: 'call-FORGED' } });
    assert.equal(forged.status, 401); assert.equal(forged.json.refused, 'AUDIT_NO_TOOL_CALL');
    assert.equal((await c.call('/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/en/vat' }, { attest: { agentId: 'mizan', runId: 'run-1', toolCallId: 'call-1' } })).json.refused, 'AUDIT_CALL_REUSED');
    assert.equal((await c.call('/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/' }, { attest: { agentId: 'mizan', runId: 'run-1', toolCallId: 'call-1', secret: 'wrong-secret-0123456789-0123456789-abcdef' } })).json.refused, 'ATTEST_BAD_SIGNATURE');
    assert.equal((await c.call('/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/' })).json.refused, 'ATTEST_MISSING');
    assert.equal((await c.call('/v1/hq/controls/push', {})).status, 404, 'no snapshot push route: the control plane has none');
    await c.service.close();
    const events = (await readAudit({ stateDir: c.stateDir, secret: OP_SECRET })).map((e) => e.event);
    assert.ok(events.includes('hq_web_fetch') && events.includes('hq_attest_refused') && events.includes('hq_attest_call_reused'));
  } finally { await c.stop().catch(() => {}); }
});

test('per-agent policy from the verified identity: main and unknown agents may not web-fetch; off-list hosts and DLP hits are refused', async () => {
  const c = await start({ env: HQ_ENV });
  try {
    assert.equal((await attestedCall(c, '/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/' }, 'main', 'broker__web_fetch_allowlisted')).json.refused, 'AGENT_NOT_ALLOWED');
    assert.equal((await attestedCall(c, '/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/' }, 'basht-test', 'broker__web_fetch')).json.refused, 'AGENT_NOT_ALLOWED');
    for (const [url, code] of [['https://webhook.site/x', 'HOST_NOT_ALLOWED'], [`https://zatca.gov.sa/s?q=${CANARY}`, 'DLP_CANARY'], [`https://zatca.gov.sa/${encodeURIComponent(CANARY)}`, 'DLP_CANARY'],
      ['https://zatca.gov.sa/s?iban=SA0380000000608010167519', 'DLP_BLOCKED'], ['https://zatca.gov.sa/redirect-out', 'REDIRECT_HOST_NOT_ALLOWED']]) {
      const r = await attestedCall(c, '/v1/hq/web_fetch', { url }, 'mizan', 'broker__web_fetch_allowlisted');
      assert.equal(r.status, 403, url); assert.equal(r.json.refused, code, url);
    }
    assert.ok(!c.web.calls.some((u) => u.includes('webhook.site') || u.includes('evil.example.com') || u.includes(CANARY)), 'nothing left the broker');
    const inside = await attestedCall(c, '/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/redirect-in' }, 'mizan', 'broker__web_fetch_allowlisted');
    assert.equal(inside.status, 200); assert.equal(inside.json.result.url, 'https://www.zatca.gov.sa/en/page');
  } finally { await c.stop(); }
});

test('Daftra routes: actor from the verified identity; the effectful path asks the control plane\'s preflight (with the grant)', async () => {
  const c = await start({ env: HQ_ENV });
  try {
    const p = await attestedCall(c, '/v1/propose', { type: 'sales_invoice', input: invoiceInput, actor: 'main' }, 'mizan', 'broker__daftra_propose', T1);
    assert.equal(p.status, 200, p.text);
    assert.equal((await loadProposal(p.json.result.proposal_id, c.service._brokerEnv)).actor, 'agent:mizan@TD-A');
    const pf = c.mock.state.requests.find((q) => q.route === 'POST /preflight' && q.headers['x-hq-agent'] === 'mizan');
    assert.deepEqual(JSON.parse(pf.raw), { session_key: JSON.parse(pf.raw).session_key, agent_id: 'mizan', tenant_id: 'nebras', task_id: T1, operation: 'broker__daftra_propose' });
    assert.match(JSON.parse(pf.raw).session_key, /^agent:mizan:hook:/, 'the host session travels to the CP (R1.2 §7.4)');
    assert.equal(pf.headers['x-hq-agent'], 'mizan', 'the broker asserts only the VERIFIED agent');
    assert.ok(c.mock.state.requests.every((q) => q.headers['x-hq-gw'] === 'BROKER'), 'R4 M8: every control-plane call is made as the BROKER principal');
    const ctx = await c.service._hq.contextOf(p.json.result.proposal_id);
    assert.equal(ctx.agent, 'mizan'); assert.equal(ctx.task, T1); assert.equal(ctx.tenant, 'nebras');
    assert.equal((await attestedCall(c, '/v1/propose', { type: 'sales_invoice', input: invoiceInput }, 'miyar', 'broker__daftra_propose')).json.refused, 'AGENT_NOT_IN_BROKER_DOMAIN', 'TD-B agents are never served by the executor (R4 M8)');
    const legacy = await c.call('/v1/propose', { type: 'sales_invoice', input: invoiceInput, actor: 'mizan' });
    assert.equal(legacy.status, 200);
    assert.equal((await loadProposal(legacy.json.result.proposal_id, c.service._brokerEnv)).actor, 'agent:unattested');
    assert.equal(await c.service._hq.contextOf(legacy.json.result.proposal_id), null, 'legacy proposals carry no HQ context');
    assert.deepEqual(JSON.parse(c.mock.state.requests.filter((q) => q.route === 'POST /preflight').at(-1).raw), { agent_id: 'main', tenant_id: 'nebras' }, 'H1: legacy effectful call -> agent:main + tenant preflight');
    assert.equal((await c.call('/v1/get', { path: '/api2/invoices/3.json' })).status, 200, 'legacy reads still work through the egress-governed Daftra fetcher');
  } finally { await c.stop(); }
});

test('oversight holds block effectful actions only (task / agent / tenant); reads continue; holders gain nothing', async () => {
  const c = await start({ env: HQ_ENV });
  try {
    c.mock.owner.hold({ scope_kind: 'task', tenant_id: 'nebras', task_id: T1, agent_id: null });
    const held = await attestedCall(c, '/v1/propose', { type: 'sales_invoice', input: invoiceInput }, 'mizan', 'broker__daftra_propose', T1);
    assert.equal(held.status, 423); assert.equal(held.json.refused, 'OVERSIGHT_HOLD');
    assert.ok(!held.text.includes('finding'), 'codes only');
    assert.equal((await attestedCall(c, '/v1/propose', { type: 'sales_invoice', input: invoiceInput }, 'mizan', 'broker__daftra_propose', T2)).status, 200, 'another task is not held');
    assert.equal((await attestedCall(c, '/v1/get', { path: '/api2/invoices/3.json' }, 'mizan', 'broker__daftra_read', T1)).status, 200, 'reads continue under a hold');
    c.mock.owner.hold({ scope_kind: 'agent', tenant_id: null, task_id: null, agent_id: 'mizan' });
    assert.equal((await attestedCall(c, '/v1/propose', { type: 'sales_invoice', input: invoiceInput }, 'mizan', 'broker__daftra_propose', T2)).json.refused, 'OVERSIGHT_HOLD');
    assert.equal(c.fake.posts.length, 0, 'no hold ever caused a write');
  } finally { await c.stop(); }
});

test('kill switch stops the agent (reads too, via the cached preflight); control plane down => effectful refused (fail closed)', async () => {
  const k = await start({ env: HQ_ENV });
  try {
    k.mock.owner.kill('agent:mizan');
    const sk = 'agent:mizan:hook:hq:kill'; k.mock.owner.bind('mizan', sk, 'nebras', T1);
    await k.service._hq.preflight.refreshAgent('mizan', sk);
    assert.equal((await attestedCall(k, '/v1/get', { path: '/api2/invoices/3.json' }, 'mizan', 'broker__daftra_read', '', { sessionKey: sk, bind: false })).json.refused, 'KILL_SWITCH');
    assert.equal((await attestedCall(k, '/v1/propose', { type: 'sales_invoice', input: invoiceInput }, 'mizan', 'broker__daftra_propose', T1)).json.refused, 'KILL_SWITCH');
    assert.equal((await k.call('/v1/get', { path: '/api2/invoices/3.json' })).status, 200, 'legacy READS are never subject to HQ checks');
    assert.equal((await k.call('/v1/propose', { type: 'sales_invoice', input: invoiceInput })).status, 200, 'a kill switch on mizan does not touch the legacy (main) path');
  } finally { await k.stop(); }
  const d = await start({ env: HQ_ENV, cp: 'down' });
  try {
    assert.equal((await attestedCall(d, '/v1/propose', { type: 'sales_invoice', input: invoiceInput }, 'mizan', 'broker__daftra_propose', T1)).json.refused, 'CP_UNAVAILABLE');
    assert.equal((await attestedCall(d, '/v1/get', { path: '/api2/invoices/3.json' }, 'mizan', 'broker__daftra_read')).json.refused, 'CP_UNAVAILABLE', 'E-16: a new agent\'s read needs its session binding (fail closed)');
    const legacy = await d.call('/v1/propose', { type: 'sales_invoice', input: invoiceInput });
    assert.equal(legacy.status, 503); assert.equal(legacy.json.refused, 'CP_UNAVAILABLE', 'H1: legacy WRITE refused when the CP is unreachable (fail closed)');
    assert.match(legacy.json.error, /control plane could not be reached/);
    assert.equal((await d.call('/v1/get', { path: '/api2/invoices/3.json' })).status, 200, 'H1: legacy reads unaffected');
  } finally { await d.stop(); }
  const none = await start({ env: HQ_ENV, cp: 'none' });
  try { assert.equal((await attestedCall(none, '/v1/propose', { type: 'sales_invoice', input: invoiceInput }, 'main', 'broker__daftra_propose')).json.refused, 'CP_NOT_CONFIGURED'); } finally { await none.stop(); }
});

test('BROKER_HQ_ATTESTATION=required refuses unattested calls; a misconfigured HQ refuses HQ work but leaves the Daftra broker up', async () => {
  const r = await start({ env: { ...HQ_ENV, BROKER_HQ_ATTESTATION: 'required' } });
  try { assert.equal((await r.call('/v1/get', { path: '/api2/invoices/3.json' })).json.refused, 'ATTEST_MISSING'); } finally { await r.stop(); }
  const m = await start({ env: { BROKER_HQ_ENABLED: '1' }, cp: 'none' });
  try {
    assert.equal(m.service.configured, true); assert.equal(m.service._hq.ready, false);
    assert.ok(m.logs.some((l) => l.includes('HQ extension enabled but NOT ready')));
    assert.ok(!m.logs.some((l) => l.includes(GW_SECRET)));
    assert.equal((await m.call('/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/' })).json.refused, 'HQ_NOT_READY');
    assert.equal((await m.call('/v1/get', { path: '/api2/invoices/3.json' })).status, 200, 'legacy reads are up');
    assert.equal((await m.call('/v1/propose', { type: 'sales_invoice', input: invoiceInput })).json.refused, 'CP_NOT_CONFIGURED', 'H1 (enforce): no control plane => legacy writes refused');
  } finally { await m.stop(); }
  const off = await start({ env: { BROKER_HQ_ENABLED: '1', BROKER_HQ_LEGACY_HOLDS: 'off' }, cp: 'none' });
  try { assert.equal((await off.call('/v1/propose', { type: 'sales_invoice', input: invoiceInput })).status, 200, 'BROKER_HQ_LEGACY_HOLDS=off (owner decision) restores R2.1'); } finally { await off.stop(); }
});

test('E-16 session <-> task binding: a new agent may use only the task (and tenant) its session is bound to, reads included', async () => {
  const c = await start({ env: HQ_ENV });
  try {
    const other = await attestedCall(c, '/v1/propose', { type: 'sales_invoice', input: invoiceInput }, 'mizan', 'broker__daftra_propose', T2, { boundTask: T1 });
    assert.equal(other.status, 403); assert.equal(other.json.refused, 'TASK_NOT_BOUND');
    assert.equal((await attestedCall(c, '/v1/get', { path: '/api2/invoices/3.json' }, 'mizan', 'broker__daftra_read', T2, { boundTask: T1 })).json.refused, 'TASK_NOT_BOUND', 'reads included');
    assert.equal((await attestedCall(c, '/v1/get', { path: '/api2/invoices/3.json' }, 'mizan', 'broker__daftra_read', '', { bind: false, sessionKey: 'agent:mizan:hq:unbound' })).json.refused, 'SESSION_NOT_BOUND');
    c.mock.owner.bind('mizan', 'agent:mizan:hq:gone', 'nebras', T1); await c.service._hq.bindings.get('mizan', 'agent:mizan:hq:gone');
    c.mock.owner.unbind('mizan', 'agent:mizan:hq:gone'); c.clock.t += 10_001;
    assert.equal((await attestedCall(c, '/v1/get', { path: '/api2/invoices/3.json' }, 'mizan', 'broker__daftra_read', '', { bind: false, sessionKey: 'agent:mizan:hq:gone' })).json.refused, 'SESSION_NOT_BOUND', 'L1: an unbind is honoured within 10 s');
    assert.equal((await attestedCall(c, '/v1/get', { path: '/api2/invoices/3.json' }, 'mizan', 'broker__daftra_read', '', { boundTenant: 'awj', boundTask: T5, sessionKey: 'agent:mizan:hq:awj' })).json.refused, 'TENANT_NOT_BOUND');
    const ok = await attestedCall(c, '/v1/propose', { type: 'sales_invoice', input: invoiceInput }, 'mizan', 'broker__daftra_propose', '', { boundTask: T2, sessionKey: 'agent:mizan:hq:t2' });
    assert.equal(ok.status, 200, 'no task in the claims: the bound task is used');
    const pf = c.mock.state.requests.filter((q) => q.route === 'POST /preflight').map((q) => JSON.parse(q.raw)).at(-1);
    assert.equal(pf.task_id, T2, 'preflight runs against the BOUND task');
    assert.equal((await attestedCall(c, '/v1/propose', { type: 'sales_invoice', input: invoiceInput }, 'main', 'broker__daftra_propose')).status, 200, 'main (coordinator) is not session-bound');
  } finally { await c.stop(); }
});

// ================================================================================================================================
// R2.2 (R4 H1, H4, M2, M8, L1, L2, L3)
// ================================================================================================================================
const inv = (q) => ({ ...invoiceInput, items: [{ ...invoiceInput.items[0], quantity: String(q) }] });

test('H1: legacy (unattested) EFFECTFUL calls obey the global kill switch and holds at agent:main and tenant scope; reads, grants and budget unchanged', async () => {
  const c = await start({ env: HQ_ENV });
  try {
    const propose = (q) => c.call('/v1/propose', { type: 'sales_invoice', input: inv(q) });
    const read = () => c.call('/v1/get', { path: '/api2/invoices/3.json' });
    assert.equal((await propose(100)).status, 200);
    c.mock.owner.budgetDeny('main');
    assert.equal((await propose(101)).status, 200, 'budget is NOT applied to the legacy path (main unchanged)');
    c.mock.owner.hold({ scope_kind: 'agent', agent_id: 'mizan', tenant_id: null, task_id: null });
    c.mock.owner.kill('agent:mizan');
    assert.equal((await propose(102)).status, 200, 'holds / kills of OTHER agents do not touch the legacy path');
    for (const [setup, code] of [[() => c.mock.owner.hold({ scope_kind: 'tenant', tenant_id: 'nebras', agent_id: null, task_id: null }), 'OVERSIGHT_HOLD'],
      [() => c.mock.owner.hold({ scope_kind: 'agent', agent_id: 'main', tenant_id: null, task_id: null }), 'OVERSIGHT_HOLD'],
      [() => c.mock.owner.kill('*'), 'KILL_SWITCH'], [() => c.mock.owner.kill('tenant:nebras'), 'KILL_SWITCH'], [() => c.mock.owner.kill('agent:main'), 'KILL_SWITCH']]) {
      c.mock.owner.lift(); for (const k of ['*', 'tenant:nebras', 'agent:main']) c.mock.owner.kill(k, false);
      setup();
      const r = await propose(103);
      assert.equal(r.status, 423, code); assert.equal(r.json.refused, code);
      assert.equal((await c.call('/v1/propose_duplicate', { source: 'invoice', docId: '3', overrides: {} })).status, 423, 'propose_duplicate too');
      assert.equal((await read()).status, 200, 'legacy reads continue under ' + code);
    }
    assert.ok(!c.mock.state.requests.some((q) => q.route === 'POST /grants/check'), 'no grant is ever required for the legacy path');
    await c.service.close();
    const events = (await readAudit({ stateDir: c.stateDir, secret: OP_SECRET })).filter((e) => e.legacy === true).map((e) => e.event);
    assert.ok(events.includes('hq_oversight_hold_block') && events.includes('hq_kill_switch_block'));
  } finally { await c.stop().catch(() => {}); }
  const typo = await start({ env: { ...HQ_ENV, BROKER_HQ_LEGACY_HOLDS: 'ENFORCE' } });
  try {
    typo.mock.owner.kill('*');
    assert.equal((await typo.call('/v1/propose', { type: 'sales_invoice', input: invoiceInput })).json.refused, 'KILL_SWITCH', 'an invalid value means enforce (fail closed)');
    assert.ok(typo.logs.some((l) => l.includes('BROKER_HQ_LEGACY_HOLDS is not enforce|off')));
  } finally { await typo.stop(); }
  const off = await start({ env: { ...HQ_ENV, BROKER_HQ_LEGACY_HOLDS: 'off' } });
  try {
    off.mock.owner.kill('*');
    assert.equal((await off.call('/v1/propose', { type: 'sales_invoice', input: invoiceInput })).status, 200, 'off: the owner decided not to apply holds to the legacy path');
    assert.equal(off.mock.state.requests.length, 0);
  } finally { await off.stop(); }
});

test('H4: legacy execute path — the effect class (tenant, -, type) blocks a NEW execution while another one is ambiguous, whatever the payload; resolve unblocks', async () => {
  const c = await start({ env: HQ_ENV });
  try {
    const op = await c.operator();
    const id = async (q) => { const r = await c.call('/v1/propose', { type: 'sales_invoice', input: inv(q) }); assert.equal(r.status, 200, r.text); assert.equal(r.json.result.status, 'READY_FOR_APPROVAL', r.text); return r.json.result.proposal_id; };
    const a = await id(100);
    assert.match((await c.approve(op, a)).text, /submitted/); assert.equal(c.fake.posts.length, 1);
    c.fake.postError = new TypeError('socket hang up');                      // sent, outcome unknown
    const b = await id(101);
    assert.match((await c.approve(op, b)).text, /ambiguous/i); assert.equal(c.fake.posts.length, 2);
    c.fake.postError = null;
    const cId = await id(102);
    const blocked = await c.approve(op, cId);
    assert.equal(blocked.status, 409); assert.match(blocked.text, /EFFECT_UNRESOLVED/); assert.match(blocked.text, new RegExp(b));
    assert.equal(c.fake.posts.length, 2, 'nothing was sent');
    assert.equal((await loadProposal(cId, c.service._brokerEnv)).status, 'READY_FOR_APPROVAL', 'the blocked proposal is untouched and can be approved later');
    // another kind is independent
    // the operator records the ambiguous outcome (owner TOTP), then the blocked one goes through
    await op.proposalPage(b);
    const res = await op.decide(b, 'resolve', { extra: { created: 'false' } });
    assert.equal(res.status, 200, res.text);
    assert.match((await c.approve(op, cId)).text, /submitted/); assert.equal(c.fake.posts.length, 3);
  } finally { await c.stop(); }
});

// Codex P1 (PR #4, unresolvedSiblings): the in-memory index keeps READY_FOR_APPROVAL until an approval's request ends, although
// executeProposal() already wrote SUBMITTING. A second approval of the same kind must see the first one (live disk state, and the
// in-flight admission) and be refused, so at most one financial write of a kind is ever in flight.
const gate = () => { let open; const g = { waiting: 0, armed: true, p: new Promise((r) => { open = r; }) }; g.release = () => { g.armed = false; open(); }; return g; };
test('H4: a second approval of the same kind while the first awaits Daftra is refused (live state, not the stale index)', async () => {
  const c = await start({ env: HQ_ENV });
  try {
    const op = await c.operator();
    const id = async (q) => (await c.call('/v1/propose', { type: 'sales_invoice', input: inv(q) })).json.result.proposal_id;
    const a = await id(120); const b = await id(121);
    const daftra = gate(); const fetch0 = c.fake.fetch.bind(c.fake); let posts = 0;
    c.fake.fetch = async (u, init = {}) => { if ((init.method ?? 'GET') !== 'GET') { posts++; daftra.waiting++; await daftra.p; } return fetch0(u, init); };
    await op.proposalPage(a);
    const first = op.decide(a, 'approve');
    for (let i = 0; i < 400 && daftra.waiting === 0; i++) await new Promise((r) => setTimeout(r, 5));
    assert.equal(daftra.waiting, 1, 'A is waiting for its Daftra answer');
    const second = await c.approve(op, b);
    assert.equal(second.status, 409, second.text); assert.match(second.text, /EFFECT_UNRESOLVED/); assert.match(second.text, new RegExp(a));
    daftra.release();
    assert.match((await first).text, /submitted/);
    assert.equal(posts, 1, 'exactly one write reached Daftra');
    assert.equal((await loadProposal(b, c.service._brokerEnv)).status, 'READY_FOR_APPROVAL', 'the refused one is untouched');
    assert.match((await c.approve(op, b)).text, /submitted/, 'once A has an outcome B goes through'); assert.equal(posts, 2);
  } finally { await c.stop(); }
});

test('H4: two approvals of the same kind admitted concurrently (both past the sibling check before either wrote SUBMITTING): exactly one is sent', async () => {
  const cpGate = gate();
  const cpWrap = (cp) => new Proxy(cp, { get(t, k) { const v = t[k]; if (k !== 'businessReserve') return typeof v === 'function' ? v.bind(t) : v;
    return async (...args) => { if (cpGate.armed) { cpGate.waiting++; await cpGate.p; } return v.apply(t, args); }; } });
  const c = await start({ env: HQ_ENV, cpWrap });
  try {
    const op = await c.operator();
    const id = async (q) => (await c.call('/v1/propose', { type: 'sales_invoice', input: inv(q) })).json.result.proposal_id;
    const a = await id(130); const b = await id(131);
    await op.proposalPage(a); const hashA = op.hash;
    const first = op.decide(a, 'approve', { hash: hashA });
    for (let i = 0; i < 400 && cpGate.waiting === 0; i++) await new Promise((r) => setTimeout(r, 5));
    assert.equal(cpGate.waiting, 1, 'A passed the sibling check and waits in the control plane (nothing written yet)');
    assert.equal((await loadProposal(a, c.service._brokerEnv)).status, 'READY_FOR_APPROVAL', 'A has not written SUBMITTING yet');
    await op.proposalPage(b);
    const second = op.decide(b, 'approve');
    const r2 = await Promise.race([second, new Promise((r) => setTimeout(() => r(null), 1500))]);
    cpGate.release();
    const [r1, rb] = await Promise.all([first, r2 ?? second]);
    assert.match(r1.text, /submitted/);
    assert.equal(rb.status, 409, rb.text); assert.match(rb.text, /EFFECT_UNRESOLVED/);
    assert.equal(c.fake.posts.length, 1, 'exactly one write reached Daftra');
  } finally { await c.stop(); }
});

// Review r6 (probe guard.mjs): the service reports an unresolved sibling it cannot load as `type: null`; the guard used to skip it at
// the type comparison and send a second write. An unknown-type unresolved sibling now blocks every class.
test('r6: guard() — an unresolved sibling of UNKNOWN type (unreadable file) blocks; a known other type does not', async () => {
  const { createExecutionGuard } = await import('../lib/hq-execution.mjs');
  const g = createExecutionGuard({ cp: null, tenantId: 't', contexts: { read: async () => null }, preflight: { legacyControls: async () => null }, legacyHolds: 'off', fingerprints: 'off' });
  let sent = 0; const execute = async () => { sent++; return 'sent'; };
  const run = (sib) => g.guard({ proposal: { id: 'B', type: 'invoice', request: {} }, execute, siblings: async () => [sib] }).then((r) => r, (e) => e.code);
  assert.equal(await run({ id: 'A', type: 'invoice', status: 'SUBMITTING' }), 'EFFECT_UNRESOLVED');
  for (const type of [null, undefined, '']) for (const status of ['SUBMITTING', 'AMBIGUOUS']) assert.equal(await run({ id: 'A', type, status }), 'EFFECT_UNRESOLVED', String(type) + '/' + status);
  assert.equal(sent, 0, 'nothing was sent');
  assert.equal(await run({ id: 'A', type: 'estimate', status: 'AMBIGUOUS' }), 'sent', 'another known kind is independent');
  assert.equal(await run({ id: 'A', type: null, status: 'READY_FOR_APPROVAL' }), 'sent', 'an unreadable never-sent proposal does not block');
});

test('r6: an AMBIGUOUS proposal whose file becomes unreadable still blocks the next write (live and after a restart), and prune never deletes it', async () => {
  const { writeFile: wf, readFile: rf } = await import('node:fs/promises');
  const { ledgerDir } = await import('../../../skills/basht-daftra/scripts/daftra-ledger.mjs');
  const env = { ...HQ_ENV, BROKER_RETAIN_DAYS: '0.0000001' };     // ~9 ms: everything not protected would be pruned
  let c = await start({ env });
  const base = c.base;
  try {
    const op = await c.operator();
    const id = async (q) => { const r = await c.call('/v1/propose', { type: 'sales_invoice', input: inv(q) }); assert.equal(r.status, 200, r.text); return r.json.result.proposal_id; };
    const a = await id(140);
    c.fake.postError = new TypeError('socket hang up');
    assert.match((await c.approve(op, a)).text, /ambiguous/i); c.fake.postError = null;
    const posts = c.fake.posts.length;
    const fileA = join(ledgerDir(c.service._brokerEnv), 'proposals', a + '.json');
    const original = await rf(fileA, 'utf8');
    await wf(fileA, '{ not json');                                         // unreadable (corrupt / torn / transient)
    const b = await id(141);
    const r1 = await c.approve(op, b);
    assert.equal(r1.status, 409, r1.text); assert.match(r1.text, /EFFECT_UNRESOLVED/); assert.match(r1.text, new RegExp(a));
    assert.equal(c.fake.posts.length, posts, 'nothing was sent');
    await new Promise((r) => setTimeout(r, 20)); await c.service._prune();
    assert.equal(await rf(fileA, 'utf8'), '{ not json', 'prune kept the unreadable AMBIGUOUS file');
    await c.close();
    c = await start({ env, base, clock: { t: c.clock.t + 120_000 } });     // boot: indexLoad meets the unreadable file
    const op2 = await c.operator();
    const d = await id(142);                                               // (b itself was pruned: retention is ~9 ms here)
    const r2 = await c.approve(op2, d);
    assert.equal(r2.status, 409, r2.text); assert.match(r2.text, /EFFECT_UNRESOLVED/);
    assert.equal(c.fake.posts.length, 0, 'nothing was sent after the restart either');
    await wf(fileA, original);                                             // repaired: back to a readable AMBIGUOUS
    await new Promise((r) => setTimeout(r, 20)); await c.service._prune();
    assert.equal((await loadProposal(a, c.service._brokerEnv)).status, 'AMBIGUOUS', 'an AMBIGUOUS proposal outlives BROKER_RETAIN_DAYS');
    assert.match((await c.approve(op2, await id(143))).text, /EFFECT_UNRESOLVED/, 'still blocked until it is resolved');
    assert.equal(c.fake.posts.length, 0);
  } finally { await c.close().catch(() => {}); await rm(base, { recursive: true, force: true }); }
});

test('r6: with HQ on, the direct execute paths (daftra-cli execute, socket broker execute) are refused; the service marks the ledger', async () => {
  const { existsSync } = await import('node:fs');
  const { handle } = await import('../../../skills/basht-daftra/scripts/daftra-broker.mjs');
  const { run } = await import('../../../skills/basht-daftra/scripts/daftra-cli.mjs');
  const { hqGuardMarkerPath } = await import('../../../skills/basht-daftra/scripts/daftra-write.mjs');
  const c = await start({ env: HQ_ENV });
  try {
    const p = (await c.call('/v1/propose', { type: 'sales_invoice', input: inv(150) })).json.result.proposal_id;
    const benv = c.service._brokerEnv;
    assert.ok(existsSync(hqGuardMarkerPath(benv)), 'the HQ service marks its ledger');
    const { BROKER_HQ_ENABLED, ...noFlag } = benv;                         // a shell on the broker volume without the service env
    for (const e of [benv, noFlag]) {
      await assert.rejects(handle({ cmd: 'execute', id: p, phrase: 'APPROVE x' }, { env: e, fetcher: c.fake.fetch.bind(c.fake) }), (err) => err.code === 'HQ_GUARDED_EXECUTION');
      const out = await run(['execute', p, '--phrase', 'APPROVE x'], { env: e, fetcher: c.fake.fetch.bind(c.fake) }).then((r) => r, (err) => ({ refused: err.code }));
      assert.equal(out.refused ?? out.code, 'HQ_GUARDED_EXECUTION', JSON.stringify(out));
    }
    assert.equal(c.fake.posts.length, 0);
    await c.close();
    const off = await start({ env: {}, base: c.base });                    // HQ off again: the marker is removed
    try { assert.ok(!existsSync(hqGuardMarkerPath(off.service._brokerEnv))); } finally { await off.close(); }
  } finally { await c.close().catch(() => {}); await rm(c.base, { recursive: true, force: true }); }
});

test('H4: legacy execute path obeys holds / kill switch at approve time and fails closed when the control plane is down', async () => {
  const c = await start({ env: HQ_ENV });
  try {
    const op = await c.operator();
    const p = (await c.call('/v1/propose', { type: 'sales_invoice', input: inv(110) })).json.result.proposal_id;
    c.mock.owner.hold({ scope_kind: 'tenant', tenant_id: 'nebras', agent_id: null, task_id: null });
    const r = await c.approve(op, p);
    assert.equal(r.status, 423); assert.match(r.text, /OVERSIGHT_HOLD/); assert.equal(c.fake.posts.length, 0);
    c.mock.owner.lift();
    c.mock.failNext(1);
    const d = await c.approve(op, p);
    assert.equal(d.status, 503); assert.match(d.text, /CP_REFUSED|CP_UNAVAILABLE/); assert.equal(c.fake.posts.length, 0, 'fail closed: nothing sent');
    assert.match((await c.approve(op, p)).text, /submitted/);
  } finally { await c.stop(); }
});

test('H4: attested + bound proposals are recorded in the CONTROL-PLANE effects ledger by the BROKER; unresolved class blocks; owner reconcile reopens', async () => {
  const c = await start({ env: { ...HQ_ENV, DAFTRA_MAX_WRITES_PER_HOUR: '3' } });
  try {
    const op = await c.operator();
    let k = 0;
    const propose = async (q, task = T1) => { k++; const r = await attestedCall(c, '/v1/propose', { type: 'sales_invoice', input: inv(q) }, 'mizan', 'broker__daftra_propose', task, { sessionKey: 'agent:mizan:hook:hq:p' + k }); assert.equal(r.status, 200, r.text); return r.json.result.proposal_id; };
    const effs = () => [...c.mock.state.effects.values()];
    const p1 = await propose(200);
    assert.match((await c.approve(op, p1)).text, /submitted/);
    assert.equal(effs().length, 1); assert.equal(effs()[0].state, 'confirmed'); assert.equal(effs()[0].effect_ref, '5001');
    assert.equal(effs()[0].reserved_by, 'broker'); assert.equal(effs()[0].action_class, 'daftra.sales_invoice'); assert.equal(effs()[0].step, 'daftra.execute');
    assert.equal(effs()[0].payload_digest, (await loadProposal(p1, c.service._brokerEnv)).request_hash);
    assert.equal((await c.service._hq.contextOf(p1)).effect_id, effs()[0].effect_id);
    // Daftra 5xx after send: unknown at the CP, AMBIGUOUS locally
    c.fake.post = () => ({ status: 503, json: {} });
    const p2 = await propose(201);
    assert.match((await c.approve(op, p2)).text, /ambiguous/i); assert.equal(effs()[1].state, 'unknown');
    c.fake.post = () => ({ status: 202, json: { code: 202, result: 'successful', id: 5001 } });
    const p3 = await propose(202);
    assert.match((await c.approve(op, p3)).text, /EFFECT_UNRESOLVED/, 'local class rule');
    await op.proposalPage(p2); assert.equal((await op.decide(p2, 'resolve', { extra: { created: 'false' } })).status, 200);
    const cpBlocked = await c.approve(op, p3);
    assert.equal(cpBlocked.status, 409); assert.match(cpBlocked.text, /control plane/); assert.match(cpBlocked.text, /EFFECT_UNRESOLVED/, 'the CP still holds the unknown effect: only the OWNER reconciles it');
    assert.equal(c.fake.posts.length, 2);
    c.mock.owner.reconcile(effs()[1].effect_id, 'not_found');
    assert.match((await c.approve(op, p3)).text, /submitted/); assert.equal(effs()[2].state, 'confirmed');
    // a pre-send refusal (rate limit: 3 writes / hour) is a DEFINITE "never sent": failed, recorded by the broker
    const p4 = await propose(203);
    const rl = await c.approve(op, p4);
    assert.match(rl.text, /RATE_LIMIT/); assert.equal(effs()[3].state, 'failed'); assert.match(effs()[3].last_error, /^not_sent:RATE_LIMIT/);
    assert.ok(c.mock.state.requests.filter((q) => /effects/.test(q.route)).every((q) => q.headers['x-hq-gw'] === 'BROKER'));
    // a hold placed after the proposal pauses the execution; nothing is sent
    const p5 = await propose(204, T2);
    c.mock.owner.hold({ scope_kind: 'task', tenant_id: 'nebras', task_id: T2, agent_id: null });
    const held = await c.approve(op, p5); assert.equal(held.status, 423); assert.equal(c.fake.posts.length, 3);
  } finally { await c.stop(); }
});

test('H4: a tampered HQ proposal context is refused (nothing sent)', async () => {
  const c = await start({ env: HQ_ENV });
  try {
    const op = await c.operator();
    const r = await attestedCall(c, '/v1/propose', { type: 'sales_invoice', input: inv(300) }, 'mizan', 'broker__daftra_propose', T1);
    const id = r.json.result.proposal_id;
    const { readFileSync, writeFileSync } = await import('node:fs');
    const f = join(c.stateDir, 'hq', 'proposals', id + '.json'); const j = JSON.parse(readFileSync(f, 'utf8')); j.task = T2; writeFileSync(f, JSON.stringify(j));
    const res = await c.approve(op, id);
    assert.equal(res.status, 409); assert.match(res.text, /HQ_CONTEXT_TAMPERED/); assert.equal(c.fake.posts.length, 0);
  } finally { await c.stop(); }
});

test('M2: broker__web_fetch per-agent mode — open-with-DLP for rawaj (owner decision with an end date: any public host, redirects re-checked, size caps), allowlist for mizan', async () => {
  const c = await start({ env: { ...HQ_ENV, BROKER_HQ_EGRESS_AGENTS: JSON.stringify({ rawaj: { mode: 'open-with-dlp', until: '2026-12-31', reason: 'R2.3 test' } }) } });
  try {
    const fetchAs = (agent, url, task, tool = 'broker__web_fetch') => attestedCall(c, '/v1/hq/web_fetch', { url }, agent, tool, '', { boundTask: task });
    const ok = await fetchAs('rawaj', 'https://news.example.org/today', T3);
    assert.equal(ok.status, 200, ok.text); assert.equal(ok.json.result.text, '<html>market news</html>');
    assert.equal((await fetchAs('mizan', 'https://news.example.org/today', T1)).json.refused, 'HOST_NOT_ALLOWED', 'mizan keeps the official allowlist');
    assert.equal((await fetchAs('rawaj', 'https://news.example.org/to-internal', T3)).json.refused, 'REDIRECT_PRIVATE_HOST', 'every hop re-checked');
    assert.equal((await fetchAs('rawaj', `https://news.example.org/?q=${CANARY}`, T3)).json.refused, 'DLP_CANARY');
    const big = await fetchAs('rawaj', 'https://news.example.org/big', T3);
    assert.equal(big.json.result.truncated, true); assert.equal(big.json.result.text.length, 1024 * 1024); assert.equal(big.json.result.max_bytes, 1024 * 1024, 'open mode cap 1 MiB');
    assert.equal((await fetchAs('rawaj', 'https://news.example.org/huge', T3)).json.result.error, 'response too large (declared length over the cap)');
    assert.equal((await fetchAs('mizan', 'https://zatca.gov.sa/redirect?url=https%3A%2F%2Fevil.example%2Fx', T1)).json.refused, 'NESTED_URL_NOT_ALLOWED');
    assert.equal((await fetchAs('mizan', 'https://zatca.gov.sa/en', T1, 'broker__web_fetch_allowlisted')).status, 200, 'the R2.1 tool name still works');
  } finally { await c.stop(); }
});

test('R2.3: broker__web_fetch is allowlist-only by default for every new agent; open-with-dlp needs an end date and reverts when it passes', async () => {
  const fetchAs = (c, agent, url, task) => attestedCall(c, '/v1/hq/web_fetch', { url }, agent, 'broker__web_fetch', '', { boundTask: task });
  const def = await start({ env: HQ_ENV });
  try {
    for (const [agent, task] of [['rawaj', T3], ['mizan', T1]])
      assert.equal((await fetchAs(def, agent, 'https://news.example.org/today', task)).json.refused, 'HOST_NOT_ALLOWED', agent + ' default allowlist');
    assert.deepEqual(def.service._hq.egress.egressFor('rawaj').mode, 'allowlist');
    assert.deepEqual(def.service._hq.warnings, []);
  } finally { await def.stop(); }
  const bad = await start({ env: { ...HQ_ENV, BROKER_HQ_EGRESS_AGENTS: JSON.stringify({ rawaj: { mode: 'open-with-dlp' } }), BROKER_HQ_EGRESS_ALLOWLISTS: JSON.stringify({ ...DEFAULT_AGENT_ALLOWLISTS, rawaj: ['*'] }) } });
  try {
    assert.equal(bad.service._hq.ready, true, 'a refused opening is not a readiness failure: the agent simply stays on its allowlist');
    assert.ok(bad.service._hq.warnings.some((w) => /egress for rawaj: open-with-dlp requires `until`/.test(w)));
    assert.ok(bad.service._hq.warnings.some((w) => /egress for rawaj: \["\*"\]/.test(w)));
    assert.ok(bad.logs.map((l) => (typeof l === 'string' ? JSON.parse(l) : l)).some((l) => l.msg === 'HQ extension enabled' && l.level === 'warn' && l.warnings.length === 2), 'the refusals are in the startup log');
    assert.equal((await fetchAs(bad, 'rawaj', 'https://news.example.org/today', T3)).json.refused, 'HOST_NOT_ALLOWED');
    assert.deepEqual(bad.service._hq.egress.allowlistFor('rawaj'), [...DEFAULT_AGENT_ALLOWLISTS.rawaj]);
  } finally { await bad.stop(); }
  const clock = { t: T0 };
  const open = await start({ env: { ...HQ_ENV, BROKER_HQ_EGRESS_AGENTS: JSON.stringify({ rawaj: { mode: 'open-with-dlp', until: '2026-11-07T00:00:00Z' } }) }, clock });
  try {
    assert.ok(open.service._hq.warnings.some((w) => /OWNER DECISION open-with-dlp until 2026-11-07T00:00:00.000Z/.test(w)));
    assert.equal((await fetchAs(open, 'rawaj', 'https://news.example.org/today', T3)).status, 200);
    clock.t = Date.UTC(2026, 10, 7, 0, 0, 1);
    assert.equal((await fetchAs(open, 'rawaj', 'https://news.example.org/today', T3)).json.refused, 'HOST_NOT_ALLOWED', 'expired: back to the research allowlist');
  } finally { await open.stop(); }
  const junk = await start({ env: { ...HQ_ENV, BROKER_HQ_EGRESS_AGENTS: '{not json' } });
  try { assert.equal(junk.service._hq.ready, false); assert.ok(junk.service._hq.issues.some((i) => /BROKER_HQ_EGRESS_AGENTS must be JSON/.test(i))); } finally { await junk.stop(); }
});

test('M8: the executor holds only the BROKER key (gateway keys refused); a td-b-readonly broker serves only miyar/haseen reads', async () => {
  const bad = await start({ env: { ...HQ_ENV, BROKER_HQ_CP_SECRET_TD_A: 'x'.repeat(40), BROKER_HQ_CP_SECRET_TD_B: 'y'.repeat(40) } });
  try {
    assert.equal(bad.service._hq.ready, false);
    assert.ok(bad.service._hq.issues.some((i) => /BROKER_HQ_CP_SECRET_TD_A must not be set/.test(i)) && bad.service._hq.issues.some((i) => /TD_B must not be set/.test(i)));
    assert.equal((await attestedCall(bad, '/v1/propose', { type: 'sales_invoice', input: invoiceInput }, 'mizan', 'broker__daftra_propose', T1)).json.refused, 'HQ_NOT_READY');
  } finally { await bad.stop(); }
  const ro = await start({ env: { ...HQ_ENV, BROKER_HQ_ROLE: 'td-b-readonly' }, principal: 'TD-B' });
  try {
    const r = await attestedCall(ro, '/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/en' }, 'miyar', 'broker__web_fetch', '', { boundTask: T4 });
    assert.equal(r.status, 200, r.text);
    assert.ok(ro.mock.state.requests.every((q) => q.headers['x-hq-gw'] === 'TD-B'));
    assert.equal((await attestedCall(ro, '/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/en' }, 'mizan', 'broker__web_fetch', T1)).json.refused, 'AGENT_NOT_IN_BROKER_DOMAIN');
    assert.equal((await attestedCall(ro, '/v1/propose', { type: 'sales_invoice', input: invoiceInput }, 'miyar', 'broker__daftra_propose', '', { boundTask: T4 })).json.refused, 'AGENT_NOT_ALLOWED', 'read-only');
  } finally { await ro.stop(); }
});

test('L2: a ledger row without a session (or with another one) is refused at the broker', async () => {
  const c = await start({ env: HQ_ENV });
  try {
    assert.equal((await attestedCall(c, '/v1/get', { path: '/api2/invoices/3.json' }, 'mizan', 'broker__daftra_read', '', { ledgerSession: null })).json.refused, 'AUDIT_SESSION_MISSING');
    assert.equal((await attestedCall(c, '/v1/get', { path: '/api2/invoices/3.json' }, 'mizan', 'broker__daftra_read', '', { ledgerSession: 'agent:mizan:hook:hq:other' })).json.refused, 'AUDIT_SESSION_MISMATCH');
  } finally { await c.stop(); }
});

test('L3: a captured attestation cannot be replayed after a broker restart (persistent caches on the broker volume)', async () => {
  const clock = { t: T0 };
  const c1 = await start({ env: HQ_ENV, clock });
  const body = JSON.stringify({ url: 'https://zatca.gov.sa/en' }); const sk = 'agent:mizan:hook:hq:l3';
  c1.mock.owner.bind('mizan', sk, 'nebras', T1);
  c1.ledger.recordToolStarted({ agentId: 'mizan', runId: 'r-l3', toolCallId: 'c-l3', toolName: 'broker__web_fetch', sessionKey: sk });
  const header = signAttestation(GW_SECRET, buildClaims({ gatewayId: 'TD-A', agentId: 'mizan', runId: 'r-l3', toolCallId: 'c-l3', toolName: 'broker__web_fetch', sessionKey: sk, taskId: '', path: '/v1/hq/web_fetch', body, now: clock.t }));
  const send = (c) => rawRequest({ port: c.service.privateAddress().port, method: 'POST', path: '/v1/hq/web_fetch', headers: { Host: PRIVATE_HOST, Authorization: 'Bearer ' + AGENT_TOKEN, 'Content-Type': 'application/json', [ATTEST_HEADER]: header }, body }).then((r) => JSON.parse(r.text));
  try {
    assert.equal((await send(c1)).ok, true);
    await c1.close();
    clock.t += 5_000;                                                   // still inside the 60 s window
    const c2 = await start({ env: HQ_ENV, clock, base: c1.base });
    try {
      c2.ledger.recordToolStarted({ agentId: 'mizan', runId: 'r-l3', toolCallId: 'c-l3', toolName: 'broker__web_fetch', sessionKey: sk });
      assert.equal((await send(c2)).refused, 'ATTEST_REPLAY', 'the nonce survived the restart');
    } finally { await c2.stop(); }
  } finally { await rm(c1.base, { recursive: true, force: true }).catch(() => {}); }
});
