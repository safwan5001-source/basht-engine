// BASHT HQ broker extension wired into the REAL broker service (loopback HTTP, FakeDaftra, synthetic secrets) and the
// control-plane CONTRACT mock (hq-cp-contract.test.mjs pins the mock to the real safwan-api API).
// Flag OFF (or module absent) => the old behaviour. Flag ON => attested identity, per-agent policy, egress/DLP, preflight.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as hqModule from '../lib/hq-broker-router.mjs';
import { createBrokerService, readAudit } from '../../../skills/basht-daftra/scripts/daftra-broker-service.mjs';
import { FakeDaftra } from '../../../skills/basht-daftra/scripts/daftra-fake.test-helper.mjs';
import { rawRequest, WRITE_KEY, OP_SECRET, AGENT_TOKEN, OPERATOR_PASSWORD, TOTP_SEED, PRIVATE_HOST, PUBLIC_HOST, T0, invoiceInput } from '../../../skills/basht-daftra/scripts/daftra-broker-service.test-helper.mjs';
import { loadProposal } from '../../../skills/basht-daftra/scripts/daftra-ledger.mjs';
import { buildClaims, signAttestation, createMockAuditLedger, ATTEST_HEADER } from '../lib/hq-attestation.mjs';
import { createControlPlaneClient } from '../lib/hq-cp-client.mjs';
import { startMockControlPlane } from './mock-control-plane.mjs';

const GW_SECRET = 'gw-secret-td-a-0123456789-0123456789-abcdef';
const CP_TDA = 'tda-contract-secret-0123456789-0123456789-ab';
const CANARY = 'BASHT-CANARY-7f3a9c2e1b5d';
const T1 = '6f1c2a9e-3b4d-4e5f-8a6b-7c8d9e0f1a2b';
const T2 = '0b8e8c2d-1111-4222-8333-944455556666';
const HQ_ENV = { BROKER_HQ_ENABLED: '1', BROKER_HQ_GATEWAYS: 'TD-A', BROKER_HQ_GATEWAY_SECRET_TD_A: GW_SECRET, BROKER_HQ_DLP_CANARIES: CANARY, BROKER_HQ_TENANT_ID: 'nebras' };

function webStub(fake) {
  const calls = [];
  const f = async (url, init = {}) => {
    const u = new URL(url); calls.push(u.href);
    if (u.hostname.endsWith('daftra.com')) return fake.fetch(u, init);
    if (u.hostname === 'zatca.gov.sa' && u.pathname === '/redirect-out') return new Response('', { status: 302, headers: { location: 'https://evil.example.com/steal' } });
    if (u.hostname === 'zatca.gov.sa' && u.pathname === '/redirect-in') return new Response('', { status: 302, headers: { location: 'https://www.zatca.gov.sa/en/page' } });
    if (u.hostname.endsWith('zatca.gov.sa')) return new Response('<html>VAT guidance</html>', { status: 200, headers: { 'content-type': 'text/html; charset=utf-8' } });
    return new Response('nope', { status: 404 });
  };
  return { f, calls };
}

async function start({ env = {}, withModule = true, cp = 'mock', clock = { t: T0 } } = {}) {
  const ledger = createMockAuditLedger({ now: () => clock.t });
  const base = await mkdtemp(join(tmpdir(), 'basht-hq-')); const stateDir = join(base, 'broker-data'); await mkdir(stateDir, { mode: 0o700 });
  const fake = new FakeDaftra(); const web = webStub(fake); const logs = [];
  const mock = cp === 'mock' ? await startMockControlPlane({ keys: { 'TD-A': [CP_TDA] }, access: { mizan: ['nebras'], main: ['nebras'], miyar: ['nebras'] },
    tasks: [{ tenant_id: 'nebras', task_id: T1, assignee: 'mizan', state: 'in_progress' }, { tenant_id: 'nebras', task_id: T2, assignee: 'mizan', state: 'assigned' }],
    grants: [{ tenant_id: 'nebras', grantee: 'mizan', operations: ['broker__daftra_*'], task_ids: [] }] }) : null;
  const controlPlane = mock ? { 'TD-A': createControlPlaneClient({ baseUrl: mock.url, gateway: 'TD-A', secretEnv: 'CP_KEY', env: { CP_KEY: CP_TDA } }) }
    : (cp === 'down' ? { 'TD-A': createControlPlaneClient({ baseUrl: 'http://127.0.0.1:9', gateway: 'TD-A', secretEnv: 'CP_KEY', env: { CP_KEY: CP_TDA } }) } : undefined);
  const fullEnv = { DAFTRA_BASE_URL: 'https://nepras.daftra.com', DAFTRA_WRITE_API_KEY: WRITE_KEY, DAFTRA_APPROVAL_SECRET: OP_SECRET, BROKER_AGENT_TOKEN: AGENT_TOKEN, OPERATOR_PASSWORD,
    OPERATOR_TOTP_SEED: TOTP_SEED, BROKER_STATE_DIR: stateDir, RAILWAY_PRIVATE_DOMAIN: PRIVATE_HOST, RAILWAY_PUBLIC_DOMAIN: PUBLIC_HOST, BROKER_PREAUTH_RPS: '2000', ...env };
  const service = createBrokerService({ env: fullEnv, fetcher: web.f, now: () => clock.t, log: (l) => logs.push(l), publicHost: '127.0.0.1', privateHost: '127.0.0.1', publicPort: 0, privatePort: 0,
    hqModule: withModule ? hqModule : undefined, hqAuditLedger: ledger, hqControlPlane: controlPlane, hqSleep: async () => {} });
  const addr = await service.listen();
  const call = (path, bodyObj, { attest, headers = {} } = {}) => {
    const body = JSON.stringify(bodyObj ?? {});
    const h = { Host: PRIVATE_HOST, Authorization: 'Bearer ' + AGENT_TOKEN, 'Content-Type': 'application/json', ...headers };
    if (attest) {
      const sessionKey = attest.sessionKey ?? `agent:${attest.agentId}:hq:x`;
      // E-16: the control plane binds the hook session it woke to ONE task (default: the claimed task, else T1)
      if (mock && attest.agentId !== 'main' && attest.bind !== false) mock.owner.bind(attest.agentId, sessionKey, attest.boundTenant ?? 'nebras', attest.boundTask ?? (attest.taskId || T1));
      const { secret, bind, boundTask, boundTenant, ...claimsIn } = attest;
      h[ATTEST_HEADER] = signAttestation(secret ?? GW_SECRET, buildClaims({ gatewayId: 'TD-A', toolName: 'broker__web_fetch_allowlisted', taskId: '', ...claimsIn, sessionKey, path, body, now: clock.t }));
    }
    return rawRequest({ port: addr.private.port, method: 'POST', path, headers: h, body }).then((r) => ({ ...r, json: JSON.parse(r.text) }));
  };
  return { service, fake, web, logs, ledger, mock, clock, stateDir, call, stop: async () => { await service.close(); await mock?.close(); await rm(base, { recursive: true, force: true }); } };
}
const live = (c, { agentId = 'mizan', runId = 'run-1', toolCallId = 'call-1', toolName = 'broker__web_fetch_allowlisted', sessionKey = `agent:${agentId}:hq:x` } = {}) => c.ledger.recordToolStarted({ agentId, runId, toolCallId, toolName, sessionKey });
let n = 0;
// one hook session per call (as the control plane wakes one session per task)
const attestedCall = (c, path, body, agentId, toolName, taskId = '', extra = {}) => {
  n++; const sessionKey = extra.sessionKey ?? `agent:${agentId}:hook:s${n}`;
  live(c, { agentId, runId: 'r' + n, toolCallId: 'c' + n, toolName, sessionKey });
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

test('per-agent policy from the verified identity: main and rawaj may not web-fetch; off-list hosts and DLP hits are refused', async () => {
  const c = await start({ env: HQ_ENV });
  try {
    assert.equal((await attestedCall(c, '/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/' }, 'main', 'broker__web_fetch_allowlisted')).json.refused, 'AGENT_NOT_ALLOWED');
    assert.equal((await attestedCall(c, '/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/' }, 'rawaj', 'broker__web_fetch_allowlisted')).json.refused, 'AGENT_NOT_ALLOWED');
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
    const pf = c.mock.state.requests.find((q) => q.route === 'POST /preflight');
    assert.deepEqual(JSON.parse(pf.raw), { agent_id: 'mizan', tenant_id: 'nebras', task_id: T1, operation: 'broker__daftra_propose' });
    assert.equal(pf.headers['x-hq-agent'], 'mizan', 'the broker asserts only the VERIFIED agent');
    assert.equal((await attestedCall(c, '/v1/propose', { type: 'sales_invoice', input: invoiceInput }, 'miyar', 'broker__daftra_propose')).json.refused, 'AGENT_NOT_ALLOWED', 'miyar is read-only');
    const legacy = await c.call('/v1/propose', { type: 'sales_invoice', input: invoiceInput, actor: 'mizan' });
    assert.equal(legacy.status, 200);
    assert.equal((await loadProposal(legacy.json.result.proposal_id, c.service._brokerEnv)).actor, 'agent:unattested');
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
    await k.service._hq.preflight.refreshAgent('mizan');
    assert.equal((await attestedCall(k, '/v1/get', { path: '/api2/invoices/3.json' }, 'mizan', 'broker__daftra_read')).json.refused, 'KILL_SWITCH');
    assert.equal((await attestedCall(k, '/v1/propose', { type: 'sales_invoice', input: invoiceInput }, 'mizan', 'broker__daftra_propose', T1)).json.refused, 'KILL_SWITCH');
    assert.equal((await k.call('/v1/get', { path: '/api2/invoices/3.json' })).status, 200, 'unattested legacy calls are not subject to HQ checks');
  } finally { await k.stop(); }
  const d = await start({ env: HQ_ENV, cp: 'down' });
  try {
    assert.equal((await attestedCall(d, '/v1/propose', { type: 'sales_invoice', input: invoiceInput }, 'mizan', 'broker__daftra_propose', T1)).json.refused, 'CP_UNAVAILABLE');
    assert.equal((await attestedCall(d, '/v1/get', { path: '/api2/invoices/3.json' }, 'mizan', 'broker__daftra_read')).json.refused, 'CP_UNAVAILABLE', 'E-16: a new agent\'s read needs its session binding (fail closed)');
  } finally { await d.stop(); }
  const none = await start({ env: HQ_ENV, cp: 'none' });
  try { assert.equal((await attestedCall(none, '/v1/propose', { type: 'sales_invoice', input: invoiceInput }, 'main', 'broker__daftra_propose')).json.refused, 'CP_NOT_CONFIGURED'); } finally { await none.stop(); }
});

test('BROKER_HQ_ATTESTATION=required refuses unattested calls; a misconfigured HQ refuses HQ work but leaves the Daftra broker up', async () => {
  const r = await start({ env: { ...HQ_ENV, BROKER_HQ_ATTESTATION: 'required' } });
  try { assert.equal((await r.call('/v1/get', { path: '/api2/invoices/3.json' })).json.refused, 'ATTEST_MISSING'); } finally { await r.stop(); }
  const m = await start({ env: { BROKER_HQ_ENABLED: '1' } });
  try {
    assert.equal(m.service.configured, true); assert.equal(m.service._hq.ready, false);
    assert.ok(m.logs.some((l) => l.includes('HQ extension enabled but NOT ready')));
    assert.ok(!m.logs.some((l) => l.includes(GW_SECRET)));
    assert.equal((await m.call('/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/' })).json.refused, 'HQ_NOT_READY');
    assert.equal((await m.call('/v1/propose', { type: 'sales_invoice', input: invoiceInput })).status, 200);
  } finally { await m.stop(); }
});

test('E-16 session <-> task binding: a new agent may use only the task (and tenant) its session is bound to, reads included', async () => {
  const c = await start({ env: HQ_ENV });
  try {
    const other = await attestedCall(c, '/v1/propose', { type: 'sales_invoice', input: invoiceInput }, 'mizan', 'broker__daftra_propose', T2, { boundTask: T1 });
    assert.equal(other.status, 403); assert.equal(other.json.refused, 'TASK_NOT_BOUND');
    assert.equal((await attestedCall(c, '/v1/get', { path: '/api2/invoices/3.json' }, 'mizan', 'broker__daftra_read', T2, { boundTask: T1 })).json.refused, 'TASK_NOT_BOUND', 'reads included');
    assert.equal((await attestedCall(c, '/v1/get', { path: '/api2/invoices/3.json' }, 'mizan', 'broker__daftra_read', '', { bind: false, sessionKey: 'agent:mizan:hq:unbound' })).json.refused, 'SESSION_NOT_BOUND');
    assert.equal((await attestedCall(c, '/v1/get', { path: '/api2/invoices/3.json' }, 'mizan', 'broker__daftra_read', '', { boundTenant: 'awj', sessionKey: 'agent:mizan:hq:awj' })).json.refused, 'TENANT_NOT_BOUND');
    const ok = await attestedCall(c, '/v1/propose', { type: 'sales_invoice', input: invoiceInput }, 'mizan', 'broker__daftra_propose', '', { boundTask: T2, sessionKey: 'agent:mizan:hq:t2' });
    assert.equal(ok.status, 200, 'no task in the claims: the bound task is used');
    const pf = c.mock.state.requests.filter((q) => q.route === 'POST /preflight').map((q) => JSON.parse(q.raw)).at(-1);
    assert.equal(pf.task_id, T2, 'preflight runs against the BOUND task');
    assert.equal((await attestedCall(c, '/v1/propose', { type: 'sales_invoice', input: invoiceInput }, 'main', 'broker__daftra_propose')).status, 200, 'main (coordinator) is not session-bound');
  } finally { await c.stop(); }
});
