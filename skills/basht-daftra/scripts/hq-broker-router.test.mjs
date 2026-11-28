// BASHT HQ broker extension wired into the REAL broker service (loopback HTTP, FakeDaftra, synthetic secrets).
// Flag OFF => byte-for-byte the old behaviour. Flag ON => attested identity, per-agent policy, egress/DLP, holds, kill switch.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createBrokerService, readAudit } from './daftra-broker-service.mjs';
import { FakeDaftra } from './daftra-fake.test-helper.mjs';
import { rawRequest, WRITE_KEY, OP_SECRET, AGENT_TOKEN, OPERATOR_PASSWORD, TOTP_SEED, PRIVATE_HOST, PUBLIC_HOST, T0, invoiceInput } from './daftra-broker-service.test-helper.mjs';
import { buildClaims, signAttestation, createMockAuditLedger, ATTEST_HEADER } from './hq-attestation.mjs';
import { createControlsCache, signSnapshot } from './hq-controls.mjs';
import { loadProposal } from './daftra-ledger.mjs';

const GW_SECRET = 'gw-secret-td-a-0123456789-0123456789-abcdef';
const CONTROLS_SECRET = 'controls-secret-0123456789-0123456789-abcdef';
const CANARY = 'BASHT-CANARY-7f3a9c2e1b5d';
const HQ_ENV = { BROKER_HQ_ENABLED: '1', BROKER_HQ_GATEWAYS: 'td-a', BROKER_HQ_GATEWAY_SECRET_TD_A: GW_SECRET, BROKER_HQ_CONTROLS_SECRET: CONTROLS_SECRET, BROKER_HQ_DLP_CANARIES: CANARY, BROKER_HQ_TENANT_ID: 'nebras' };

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

async function start({ env = {}, controls, ledger = createMockAuditLedger({ now: () => clock.t }), clock = { t: T0 } } = {}) {
  const base = await mkdtemp(join(tmpdir(), 'basht-hq-')); const stateDir = join(base, 'broker-data'); await mkdir(stateDir, { mode: 0o700 });
  const fake = new FakeDaftra(); const web = webStub(fake); const logs = [];
  const fullEnv = { DAFTRA_BASE_URL: 'https://nepras.daftra.com', DAFTRA_WRITE_API_KEY: WRITE_KEY, DAFTRA_APPROVAL_SECRET: OP_SECRET, BROKER_AGENT_TOKEN: AGENT_TOKEN, OPERATOR_PASSWORD,
    OPERATOR_TOTP_SEED: TOTP_SEED, BROKER_STATE_DIR: stateDir, RAILWAY_PRIVATE_DOMAIN: PRIVATE_HOST, RAILWAY_PUBLIC_DOMAIN: PUBLIC_HOST, BROKER_PREAUTH_RPS: '2000', ...env };
  const service = createBrokerService({ env: fullEnv, fetcher: web.f, now: () => clock.t, log: (l) => logs.push(l), publicHost: '127.0.0.1', privateHost: '127.0.0.1', publicPort: 0, privatePort: 0,
    hqAuditLedger: ledger, hqControls: controls, hqSleep: async () => {} });
  const addr = await service.listen();
  const call = (path, bodyObj, { attest, headers = {} } = {}) => {
    const body = JSON.stringify(bodyObj ?? {});
    const h = { Host: PRIVATE_HOST, Authorization: 'Bearer ' + AGENT_TOKEN, 'Content-Type': 'application/json', ...headers };
    if (attest) h[ATTEST_HEADER] = signAttestation(attest.secret ?? GW_SECRET, buildClaims({ gatewayId: 'td-a', toolName: 'broker__web_fetch_allowlisted', sessionKey: '', taskId: '', ...attest, secret: undefined, path, body, now: clock.t }));
    return rawRequest({ port: addr.private.port, method: 'POST', path, headers: h, body }).then((r) => ({ ...r, json: JSON.parse(r.text) }));
  };
  return { service, fake, web, logs, ledger, clock, stateDir, call, stop: async () => { await service.close(); await rm(base, { recursive: true, force: true }); } };
}
const live = (c, { agentId = 'mizan', runId = 'run-1', toolCallId = 'call-1', toolName = 'broker__web_fetch_allowlisted' } = {}) => c.ledger.recordToolStarted({ agentId, runId, toolCallId, toolName, sessionKey: `agent:${agentId}:hq:x` });
const freshControls = (snapshot = {}) => {
  const c = createControlsCache({ secret: CONTROLS_SECRET, now: () => T0 });
  const s = { version: 1, issued_at: '2026-11-06T12:00:00.000Z', kill: [], holds: [], ...snapshot }; c.applyPush(s, signSnapshot(CONTROLS_SECRET, s)); return c;
};

test('flag OFF (default): no HQ router, /v1/hq/* is 404, the proposal actor is the old free-text value', async () => {
  const c = await start({ env: { BROKER_HQ_GATEWAYS: 'td-a', BROKER_HQ_GATEWAY_SECRET_TD_A: GW_SECRET } });
  try {
    assert.equal(c.service._hq, null);
    assert.equal((await c.call('/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/' })).status, 404);
    assert.equal((await c.call('/v1/hq/controls/push', {})).status, 404);
    const p = await c.call('/v1/propose', { type: 'sales_invoice', input: invoiceInput, actor: 'mizan' });
    assert.equal(p.status, 200);
    assert.equal((await loadProposal(p.json.result.proposal_id, c.service._brokerEnv)).actor, 'agent:mizan', 'unchanged legacy behaviour');
    assert.equal(c.web.calls.every((u) => u.startsWith('https://nepras.daftra.com/')), true);
  } finally { await c.stop(); }
});

test('flag ON, attested + audit-correlated mizan web fetch succeeds; a forged call with a valid signature is refused', async () => {
  const c = await start({ env: HQ_ENV, controls: freshControls() });
  try {
    live(c);
    const ok = await c.call('/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/en/vat' }, { attest: { agentId: 'mizan', runId: 'run-1', toolCallId: 'call-1' } });
    assert.equal(ok.status, 200, ok.text); assert.equal(ok.json.result.text, '<html>VAT guidance</html>');
    const forged = await c.call('/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/en/vat' }, { attest: { agentId: 'mizan', runId: 'run-1', toolCallId: 'call-FORGED' } });
    assert.equal(forged.status, 401); assert.equal(forged.json.refused, 'AUDIT_NO_TOOL_CALL');
    const reused = await c.call('/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/en/vat' }, { attest: { agentId: 'mizan', runId: 'run-1', toolCallId: 'call-1' } });
    assert.equal(reused.json.refused, 'AUDIT_CALL_REUSED');
    const badKey = await c.call('/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/' }, { attest: { agentId: 'mizan', runId: 'run-1', toolCallId: 'call-1', secret: 'wrong-secret-0123456789-0123456789-abcdef' } });
    assert.equal(badKey.json.refused, 'ATTEST_BAD_SIGNATURE');
    const unattested = await c.call('/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/' });
    assert.equal(unattested.json.refused, 'ATTEST_MISSING');
    await c.service.close();                                                  // flush the chained audit before reading it
    const events = (await readAudit({ stateDir: c.stateDir, secret: OP_SECRET })).map((e) => e.event);
    assert.ok(events.includes('hq_web_fetch') && events.includes('hq_attest_refused') && events.includes('hq_attest_call_reused'));
  } finally { await c.stop().catch(() => {}); }
});

test('per-agent policy from the verified identity: main and rawaj may not web-fetch; off-list hosts and DLP hits are refused', async () => {
  const c = await start({ env: HQ_ENV, controls: freshControls() });
  try {
    live(c, { agentId: 'main', runId: 'rm', toolCallId: 'cm' });
    assert.equal((await c.call('/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/' }, { attest: { agentId: 'main', runId: 'rm', toolCallId: 'cm' } })).json.refused, 'AGENT_NOT_ALLOWED');
    live(c, { agentId: 'rawaj', runId: 'rr', toolCallId: 'cr' });
    assert.equal((await c.call('/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/' }, { attest: { agentId: 'rawaj', runId: 'rr', toolCallId: 'cr' } })).json.refused, 'AGENT_NOT_ALLOWED');
    const cases = [['https://webhook.site/x', 'HOST_NOT_ALLOWED'], [`https://zatca.gov.sa/s?q=${CANARY}`, 'DLP_CANARY'], [`https://zatca.gov.sa/${encodeURIComponent(CANARY)}`, 'DLP_CANARY'],
      ['https://zatca.gov.sa/s?iban=SA0380000000608010167519', 'DLP_BLOCKED'], ['https://zatca.gov.sa/redirect-out', 'REDIRECT_HOST_NOT_ALLOWED']];
    let n = 0;
    for (const [url, code] of cases) {
      n++; live(c, { runId: 'r' + n, toolCallId: 'c' + n });
      const r = await c.call('/v1/hq/web_fetch', { url }, { attest: { agentId: 'mizan', runId: 'r' + n, toolCallId: 'c' + n } });
      assert.equal(r.status, 403, url); assert.equal(r.json.refused, code, url);
    }
    assert.ok(!c.web.calls.some((u) => u.includes('webhook.site') || u.includes('evil.example.com') || u.includes(CANARY)), 'nothing left the broker');
    live(c, { runId: 'r9', toolCallId: 'c9' });
    const inside = await c.call('/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/redirect-in' }, { attest: { agentId: 'mizan', runId: 'r9', toolCallId: 'c9' } });
    assert.equal(inside.status, 200); assert.equal(inside.json.result.url, 'https://www.zatca.gov.sa/en/page');
  } finally { await c.stop(); }
});

test('Daftra routes: attested actor is derived from the verified identity (body actor ignored); unattested => agent:unattested', async () => {
  const c = await start({ env: HQ_ENV, controls: freshControls() });
  try {
    live(c, { toolName: 'broker__daftra_propose' });
    const p = await c.call('/v1/propose', { type: 'sales_invoice', input: invoiceInput, actor: 'main' }, { attest: { agentId: 'mizan', runId: 'run-1', toolCallId: 'call-1', toolName: 'broker__daftra_propose', taskId: 't1' } });
    assert.equal(p.status, 200, p.text);
    assert.equal((await loadProposal(p.json.result.proposal_id, c.service._brokerEnv)).actor, 'agent:mizan@td-a');
    live(c, { agentId: 'miyar', runId: 'ry', toolCallId: 'cy', toolName: 'broker__daftra_propose' });
    const miyar = await c.call('/v1/propose', { type: 'sales_invoice', input: invoiceInput }, { attest: { agentId: 'miyar', runId: 'ry', toolCallId: 'cy', toolName: 'broker__daftra_propose' } });
    assert.equal(miyar.json.refused, 'AGENT_NOT_ALLOWED', 'miyar is read-only');
    const legacy = await c.call('/v1/propose', { type: 'sales_invoice', input: invoiceInput, actor: 'mizan' });
    assert.equal(legacy.status, 200);
    assert.equal((await loadProposal(legacy.json.result.proposal_id, c.service._brokerEnv)).actor, 'agent:unattested');
    const get = await c.call('/v1/get', { path: '/api2/invoices/3.json' });
    assert.equal(get.status, 200, 'legacy reads still work through the egress-governed Daftra fetcher');
  } finally { await c.stop(); }
});

test('oversight holds block effectful actions only, scoped to task / agent / tenant; holders gain nothing', async () => {
  const c = await start({ env: HQ_ENV, controls: freshControls({ holds: [{ hold_id: 'h-task', scope: 'task', id: 't-held', active: true, action: 'execute', tool: 'exec' }] }) });
  try {
    live(c, { toolName: 'broker__daftra_propose' });
    const held = await c.call('/v1/propose', { type: 'sales_invoice', input: invoiceInput }, { attest: { agentId: 'mizan', runId: 'run-1', toolCallId: 'call-1', toolName: 'broker__daftra_propose', taskId: 't-held' } });
    assert.equal(held.status, 423); assert.equal(held.json.refused, 'OVERSIGHT_HOLD');
    live(c, { runId: 'r2', toolCallId: 'c2', toolName: 'broker__daftra_propose' });
    assert.equal((await c.call('/v1/propose', { type: 'sales_invoice', input: invoiceInput }, { attest: { agentId: 'mizan', runId: 'r2', toolCallId: 'c2', toolName: 'broker__daftra_propose', taskId: 't-other' } })).status, 200);
    live(c, { runId: 'r3', toolCallId: 'c3', toolName: 'broker__daftra_read' });
    assert.equal((await c.call('/v1/get', { path: '/api2/invoices/3.json' }, { attest: { agentId: 'mizan', runId: 'r3', toolCallId: 'c3', toolName: 'broker__daftra_read', taskId: 't-held' } })).status, 200, 'reads continue under a hold');
    // tenant hold pushed by the control plane (signed) blocks even legacy unattested proposals for this tenant
    const s = { version: 2, issued_at: '2026-11-06T12:00:01.000Z', kill: [], holds: [{ hold_id: 'h-ten', scope: 'tenant', id: 'nebras', active: true }] };
    assert.equal((await c.call('/v1/hq/controls/push', { snapshot: s, signature: 'v1=' + '0'.repeat(64) })).status, 400, 'unsigned push refused');
    assert.equal((await c.call('/v1/hq/controls/push', { snapshot: s, signature: signSnapshot(CONTROLS_SECRET, s) })).status, 200);
    assert.equal((await c.call('/v1/propose', { type: 'sales_invoice', input: invoiceInput })).json.refused, 'OVERSIGHT_HOLD');
    assert.equal((await c.call('/v1/get', { path: '/api2/invoices/3.json' })).status, 200);
    assert.equal(c.fake.posts.length, 0, 'no hold ever caused a write');
  } finally { await c.stop(); }
});

test('kill switch stops the agent (reads too); stale controls block effectful actions of NEW agents only', async () => {
  const k = await start({ env: HQ_ENV, controls: freshControls({ kill: [{ scope: 'agent:mizan', active: true }] }) });
  try {
    live(k, { toolName: 'broker__daftra_read' });
    assert.equal((await k.call('/v1/get', { path: '/api2/invoices/3.json' }, { attest: { agentId: 'mizan', runId: 'run-1', toolCallId: 'call-1', toolName: 'broker__daftra_read' } })).json.refused, 'KILL_SWITCH');
    assert.equal((await k.call('/v1/get', { path: '/api2/invoices/3.json' })).status, 200, 'an agent-scoped kill does not stop other callers');
  } finally { await k.stop(); }
  const s = await start({ env: HQ_ENV });                                // no controls ever received => stale
  try {
    live(s, { toolName: 'broker__daftra_propose' });
    assert.equal((await s.call('/v1/propose', { type: 'sales_invoice', input: invoiceInput }, { attest: { agentId: 'mizan', runId: 'run-1', toolCallId: 'call-1', toolName: 'broker__daftra_propose' } })).json.refused, 'CONTROLS_STALE');
    live(s, { agentId: 'main', runId: 'rm', toolCallId: 'cm', toolName: 'broker__daftra_propose' });
    assert.equal((await s.call('/v1/propose', { type: 'sales_invoice', input: invoiceInput }, { attest: { agentId: 'main', runId: 'rm', toolCallId: 'cm', toolName: 'broker__daftra_propose' } })).status, 200, 'main is not blocked by staleness');
    live(s, { runId: 'r2', toolCallId: 'c2', toolName: 'broker__daftra_read' });
    assert.equal((await s.call('/v1/get', { path: '/api2/invoices/3.json' }, { attest: { agentId: 'mizan', runId: 'r2', toolCallId: 'c2', toolName: 'broker__daftra_read' } })).status, 200, 'reads are not blocked by staleness');
  } finally { await s.stop(); }
});

test('BROKER_HQ_ATTESTATION=required refuses unattested calls; a misconfigured HQ refuses HQ work but leaves the Daftra broker up', async () => {
  const r = await start({ env: { ...HQ_ENV, BROKER_HQ_ATTESTATION: 'required' }, controls: freshControls() });
  try { assert.equal((await r.call('/v1/get', { path: '/api2/invoices/3.json' })).json.refused, 'ATTEST_MISSING'); } finally { await r.stop(); }
  const m = await start({ env: { BROKER_HQ_ENABLED: '1' } });
  try {
    assert.equal(m.service.configured, true);
    assert.equal(m.service._hq.ready, false);
    assert.ok(m.logs.some((l) => l.includes('HQ extension enabled but NOT ready')));
    assert.ok(!m.logs.some((l) => l.includes(GW_SECRET)));
    assert.equal((await m.call('/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/' })).json.refused, 'HQ_NOT_READY');
    assert.equal((await m.call('/v1/propose', { type: 'sales_invoice', input: invoiceInput })).status, 200);
  } finally { await m.stop(); }
});
