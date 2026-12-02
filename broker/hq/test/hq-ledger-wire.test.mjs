// Codex P1 (PR #4): with BROKER_HQ_ENABLED=1 and the default BROKER_HQ_AUDIT_CORRELATION=activity the production broker had no Gateway
// audit ledger, so HQ was never ready and every attested request answered HQ_NOT_READY. The broker now reads the ledger through the
// OpenClaw wrapper's signed private endpoint (src/audit-ledger-endpoint.js) with hq-ledger-client.mjs.
//   * client config + signature handling (fail closed)
//   * broker wiring: ready with BROKER_HQ_LEDGER_URL + BASHT_AUDIT_LEDGER_SECRET, NOT ready without (correlation is never dropped)
//   * end to end: broker service <-> the REAL wrapper endpoint <-> the REAL gateway link over a fake gateway WebSocket whose audit
//     ledger is the documented V1 mock
import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { mkdtemp, mkdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as hqModule from '../lib/hq-broker-router.mjs';
import { ledgerConfigFromEnv, createLedgerRpc, auditLedgerFromEnv, ledgerResponseCanonical, LEDGER_PATH } from '../lib/hq-ledger-client.mjs';
import { buildClaims, signAttestation, createMockAuditLedger, createAuditCorrelator, ATTEST_HEADER, AttestationRefused } from '../lib/hq-attestation.mjs';
import { createControlPlaneClient } from '../lib/hq-cp-client.mjs';
import { startMockControlPlane } from './mock-control-plane.mjs';
import { createBrokerService } from '../../../skills/basht-daftra/scripts/daftra-broker-service.mjs';
import { rawRequest, WRITE_KEY, OP_SECRET, AGENT_TOKEN, OPERATOR_PASSWORD, TOTP_SEED, PRIVATE_HOST, PUBLIC_HOST, T0 } from '../../../skills/basht-daftra/scripts/daftra-broker-service.test-helper.mjs';
import { createAuditLedgerEndpoint, startAuditLedgerServer } from '../../../src/audit-ledger-endpoint.js';
import { createGatewayLink, LINK_SCOPES } from '../../../src/gateway-link.js';

const GW_SECRET = 'gw-secret-td-a-0123456789-0123456789-abcdef';
const CP_BROKER = 'broker-contract-secret-0123456789-0123456789-ef';
const LEDGER_SECRET = 'ledger-secret-0123456789-0123456789-abcdef';
const T1 = '6f1c2a9e-3b4d-4e5f-8a6b-7c8d9e0f1a2b';
const HQ_ENV = { BROKER_HQ_ENABLED: '1', BROKER_HQ_GATEWAYS: 'TD-A', BROKER_HQ_GATEWAY_SECRET_TD_A: GW_SECRET, BROKER_HQ_TENANT_ID: 'nebras' };
const keepAlive = setInterval(() => {}, 1000);
after(() => clearInterval(keepAlive));
const until = async (fn, ms = 3000) => { const t = Date.now(); while (!(await fn())) { if (Date.now() - t > ms) throw new Error('timeout'); await new Promise((r) => setTimeout(r, 5)); } };

test('client config: URL must be a bare private-network (or loopback) origin, the secret >= 32 characters', () => {
  assert.match(ledgerConfigFromEnv({}).issues.join(), /BROKER_HQ_LEDGER_URL is not set/);
  assert.match(ledgerConfigFromEnv({}).issues.join(), /BASHT_AUDIT_LEDGER_SECRET is missing/);
  const ok = ledgerConfigFromEnv({ BROKER_HQ_LEDGER_URL: 'http://openclaw.railway.internal:8091', BASHT_AUDIT_LEDGER_SECRET: LEDGER_SECRET });
  assert.deepEqual(ok.issues, []); assert.equal(ok.url, 'http://openclaw.railway.internal:8091' + LEDGER_PATH);
  for (const u of ['https://openclaw-production.up.railway.app', 'http://evil.example.com:8091', 'http://openclaw.railway.internal:8091/x', 'http://u:p@openclaw.railway.internal:8091', 'ftp://openclaw.railway.internal', 'nonsense'])
    assert.ok(ledgerConfigFromEnv({ BROKER_HQ_LEDGER_URL: u, BASHT_AUDIT_LEDGER_SECRET: LEDGER_SECRET }).issues.length > 0, u);
  assert.ok(ledgerConfigFromEnv({ BROKER_HQ_LEDGER_URL: 'http://openclaw.railway.internal:8091', BASHT_AUDIT_LEDGER_SECRET: 'short' }).issues.length);
  assert.ok(ledgerConfigFromEnv({ BROKER_HQ_LEDGER_URL: 'http://openclaw.railway.internal:8091', BASHT_AUDIT_LEDGER_SECRET: LEDGER_SECRET, BASHT_AUDIT_LEDGER_SECRET_PREVIOUS: 'short' }).issues.length);
  assert.equal(auditLedgerFromEnv({}).ledger, null);
});

test('client: only a 200 signed for THIS request is accepted; anything else throws and the correlator fails closed (AUDIT_UNAVAILABLE)', async () => {
  const url = 'http://127.0.0.1:1' + LEDGER_PATH;
  const sign = (nonce, status, body, key = LEDGER_SECRET) => createHmac('sha256', key).update(ledgerResponseCanonical({ nonce, status, body })).digest('hex');
  const answer = (mode) => async (_u, init) => {
    const nonce = init.headers['x-basht-ledger-nonce'];
    const body = JSON.stringify({ ok: true, result: { events: [] } });
    if (mode === 'down') throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } });
    if (mode === '503') return new Response(JSON.stringify({ ok: false, code: 'LEDGER_LINK_DOWN' }), { status: 503 });
    if (mode === 'unsigned') return new Response(body, { status: 200 });
    if (mode === 'other-nonce') return new Response(body, { status: 200, headers: { 'x-basht-ledger-response-signature': sign('another-nonce-000000', 200, body) } });
    if (mode === 'wrong-key') return new Response(body, { status: 200, headers: { 'x-basht-ledger-response-signature': sign(nonce, 200, body, 'x'.repeat(40)) } });
    return new Response(body, { status: 200, headers: { 'x-basht-ledger-response-signature': sign(nonce, 200, body) } });
  };
  assert.deepEqual(await createLedgerRpc({ url, secrets: [LEDGER_SECRET], fetcher: answer('ok') })('audit.run.inspect', { runId: 'r' }), { events: [] });
  for (const [mode, code] of [['down', 'LEDGER_UNREACHABLE'], ['503', 'LEDGER_LINK_DOWN'], ['unsigned', 'LEDGER_BAD_RESPONSE_SIGNATURE'], ['other-nonce', 'LEDGER_BAD_RESPONSE_SIGNATURE'], ['wrong-key', 'LEDGER_BAD_RESPONSE_SIGNATURE']])
    await assert.rejects(createLedgerRpc({ url, secrets: [LEDGER_SECRET], fetcher: answer(mode) })('audit.run.inspect', { runId: 'r' }), { code }, mode);
  await assert.rejects(createLedgerRpc({ url, secrets: [LEDGER_SECRET], fetcher: answer('ok') })('sessions.list', {}), { code: 'LEDGER_METHOD_NOT_ALLOWED' });
  const { ledger } = auditLedgerFromEnv({ BROKER_HQ_LEDGER_URL: 'http://127.0.0.1:1', BASHT_AUDIT_LEDGER_SECRET: LEDGER_SECRET }, { fetcher: answer('503') });
  const corr = createAuditCorrelator({ ledger, mode: 'activity', sleep: async () => {} });
  const claims = buildClaims({ gatewayId: 'TD-A', agentId: 'mizan', runId: 'r1', toolCallId: 'c1', toolName: 'broker__web_fetch', sessionKey: 'agent:mizan:x', path: '/v1/hq/web_fetch', body: '{}' });
  await assert.rejects(corr.correlate(claims), (e) => e instanceof AttestationRefused && e.code === 'AUDIT_UNAVAILABLE');
});

// ---- a fake OpenClaw gateway WebSocket whose audit ledger is the documented V1 mock ------------------------------------------------
function fakeGateway(ledger) {
  const sockets = []; const methods = [];
  class FakeWS {
    constructor() { this.closed = false; sockets.push(this); setImmediate(() => this.emit({ type: 'event', event: 'connect.challenge', payload: { nonce: 'n', ts: 1 } })); }
    emit(f) { if (!this.closed) this.onmessage?.({ data: JSON.stringify(f) }); }
    send(raw) {
      if (this.closed) throw new Error('closed');
      const f = JSON.parse(raw); methods.push(f.method);
      const reply = (ok, payload, error) => setImmediate(() => this.emit({ type: 'res', id: f.id, ok, payload, error }));
      if (f.method === 'connect') return reply(true, { type: 'hello-ok', protocol: 4, auth: { role: 'operator', scopes: [...LINK_SCOPES] }, policy: { tickIntervalMs: 15000 } });
      if (f.method === 'audit.activity.list') return void ledger.listActivity(f.params).then((p) => reply(true, p), () => reply(false, undefined, { code: 'UNAVAILABLE', message: 'x' }));
      if (f.method === 'audit.run.inspect') return void ledger.inspectRun(f.params).then((p) => reply(true, p));
      if (/approval\.list$/.test(f.method)) return reply(true, []);
      reply(false, undefined, { code: 'INVALID_REQUEST', message: 'unknown method' });
    }
    close() { if (this.closed) return; this.closed = true; setImmediate(() => this.onclose?.({ code: 1000 })); }
  }
  return { FakeWS, sockets, methods };
}

async function start({ clock = { t: T0 }, ledgerEnv = 'wrapper', correlation, agents = ['mizan', 'main'] } = {}) {
  const gwLedger = createMockAuditLedger({ now: () => clock.t });
  const gw = fakeGateway(gwLedger);
  const link = createGatewayLink({ url: 'ws://127.0.0.1:1', token: 'synthetic-gateway-token-0123456789abcdef', WebSocketImpl: gw.FakeWS, auditLedger: true });
  link.start(); await until(() => link.isUp());
  const wlogs = [];
  const endpoint = createAuditLedgerEndpoint({ secrets: [LEDGER_SECRET], getLink: () => link, allowedHosts: ['127.0.0.1'], agents, now: () => clock.t, log: { warn: (...a) => wlogs.push(a.join(' ')) } });
  const wrapper = await startAuditLedgerServer({ endpoint, port: 0, host: '127.0.0.1' });
  const base = await mkdtemp(join(tmpdir(), 'basht-hq-ledger-')); const stateDir = join(base, 'broker-data'); await mkdir(stateDir, { mode: 0o700 });
  const mock = await startMockControlPlane({ keys: { BROKER: [CP_BROKER] }, access: { mizan: ['nebras'] }, tasks: [{ tenant_id: 'nebras', task_id: T1, assignee: 'mizan', state: 'in_progress' }],
    grants: [{ tenant_id: 'nebras', grantee: 'mizan', operations: ['broker__daftra_*'], task_ids: [] }] });
  const controlPlane = createControlPlaneClient({ baseUrl: mock.url, gateway: 'BROKER', secretEnv: 'CP_KEY', env: { CP_KEY: CP_BROKER } });
  const ledgerVars = ledgerEnv === 'wrapper' ? { BROKER_HQ_LEDGER_URL: 'http://127.0.0.1:' + wrapper.address().port, BASHT_AUDIT_LEDGER_SECRET: LEDGER_SECRET } : ledgerEnv;
  const web = []; const logs = [];
  const fetcher = async (url, init) => {
    const u = new URL(url); web.push(u.hostname);
    if (u.hostname === '127.0.0.1') return fetch(url, init);                         // the wrapper's internal endpoint (real HTTP)
    if (u.hostname.endsWith('zatca.gov.sa')) return new Response('<html>VAT guidance</html>', { status: 200, headers: { 'content-type': 'text/html' } });
    return new Response('nope', { status: 404 });
  };
  const env = { DAFTRA_BASE_URL: 'https://nepras.daftra.com', DAFTRA_WRITE_API_KEY: WRITE_KEY, DAFTRA_APPROVAL_SECRET: OP_SECRET, BROKER_AGENT_TOKEN: AGENT_TOKEN, OPERATOR_PASSWORD,
    OPERATOR_TOTP_SEED: TOTP_SEED, BROKER_STATE_DIR: stateDir, RAILWAY_PRIVATE_DOMAIN: PRIVATE_HOST, RAILWAY_PUBLIC_DOMAIN: PUBLIC_HOST, BROKER_PREAUTH_RPS: '2000', OPERATOR_FAIL_DELAY_MS: '0',
    ...HQ_ENV, ...ledgerVars, ...(correlation ? { BROKER_HQ_AUDIT_CORRELATION: correlation } : {}) };
  // NO hqAuditLedger injection: the production wiring
  const service = createBrokerService({ env, fetcher, now: () => clock.t, log: (l) => logs.push(l), publicHost: '127.0.0.1', privateHost: '127.0.0.1', publicPort: 0, privatePort: 0,
    hqModule, hqControlPlane: controlPlane, hqSleep: async () => {} });
  const addr = await service.listen();
  let n = 0;
  const fetchAs = ({ agentId = 'mizan', live = true, toolCallId } = {}) => {
    n++; const sessionKey = `agent:${agentId}:hook:s${n}`; const runId = 'run-' + n; const call = toolCallId ?? 'call-' + n; const toolName = 'broker__web_fetch_allowlisted';
    mock.owner.bind(agentId, sessionKey, 'nebras', T1);
    if (live) gwLedger.recordToolStarted({ agentId, runId, toolCallId: call, toolName, sessionKey });
    const path = '/v1/hq/web_fetch'; const body = JSON.stringify({ url: 'https://zatca.gov.sa/en/vat' });
    const headers = { Host: PRIVATE_HOST, Authorization: 'Bearer ' + AGENT_TOKEN, 'Content-Type': 'application/json',
      [ATTEST_HEADER]: signAttestation(GW_SECRET, buildClaims({ gatewayId: 'TD-A', agentId, runId, toolCallId: call, toolName, sessionKey, path, body, now: clock.t })) };
    return rawRequest({ port: addr.private.port, method: 'POST', path, headers, body }).then((r) => ({ ...r, json: JSON.parse(r.text) }));
  };
  return { service, link, gw, gwLedger, wrapper, wlogs, logs, web, fetchAs, clock,
    stop: async () => { await service.close(); await new Promise((r) => wrapper.close(r)); link.stop(); await mock.close(); await rm(base, { recursive: true, force: true }); } };
}

test('broker wiring: correlation on (default) WITHOUT ledger config => HQ not ready, attested requests HQ_NOT_READY; WITH it => ready', async () => {
  const off = await start({ ledgerEnv: {} });
  try {
    assert.equal(off.service._hq.ready, false);
    assert.ok(off.service._hq.issues.some((i) => /no Gateway audit ledger client is configured/.test(i) && /BROKER_HQ_LEDGER_URL/.test(i)), off.service._hq.issues.join('|'));
    const r = await off.fetchAs();
    assert.equal(r.status, 503); assert.equal(r.json.refused, 'HQ_NOT_READY');
    assert.ok(off.logs.some((l) => l.includes('NOT ready')), 'startup says why');
    assert.ok(!off.logs.join('\n').includes(LEDGER_SECRET));
  } finally { await off.stop(); }
  const half = await start({ ledgerEnv: { BROKER_HQ_LEDGER_URL: 'http://openclaw.railway.internal:8091' } });
  try { assert.equal(half.service._hq.ready, false); assert.ok(half.service._hq.issues.some((i) => /BASHT_AUDIT_LEDGER_SECRET/.test(i))); } finally { await half.stop(); }
  const on = await start();
  try { assert.equal(on.service._hq.ready, true, on.service._hq.issues.join('|')); assert.ok(!on.logs.join('\n').includes(LEDGER_SECRET), 'the ledger secret is scrubbed from logs'); } finally { await on.stop(); }
});

test('end to end: broker -> wrapper endpoint -> gateway link -> gateway audit ledger: a live tool call passes, a forged one is refused, link down fails closed', async () => {
  const c = await start();
  try {
    const ok = await c.fetchAs();
    assert.equal(ok.status, 200, ok.text); assert.equal(ok.json.result.text, '<html>VAT guidance</html>');
    assert.ok(c.gw.methods.includes('audit.activity.list'), 'the read went over the gateway link');
    const forged = await c.fetchAs({ live: false });
    assert.equal(forged.status, 401); assert.equal(forged.json.refused, 'AUDIT_NO_TOOL_CALL');
    assert.ok(!c.gw.methods.some((m) => m && !/^(connect|audit\.activity\.list|audit\.run\.inspect|.*approval\.list)$/.test(m)), 'no other gateway method: ' + [...new Set(c.gw.methods)].join(','));
    c.link.stop();
    const down = await c.fetchAs();
    assert.equal(down.status, 503); assert.equal(down.json.refused, 'AUDIT_UNAVAILABLE');
    assert.ok(c.wlogs.some((l) => l.includes('LEDGER_LINK_DOWN')));
    assert.ok(!c.wlogs.join('\n').includes('mizan') && !c.wlogs.join('\n').includes('run-'), 'the wrapper logs no identifiers');
  } finally { await c.stop(); }
});

test('end to end with activity+inspect: run inspection goes through the same endpoint', async () => {
  const c = await start({ correlation: 'activity+inspect' });
  try {
    c.gwLedger.setInspect('run-1', { schemaVersion: 1, run: { runId: 'run-1' }, identity: { state: 'present', context: { runId: 'run-1', agentPrincipal: { kind: 'agent', principalRef: 'mizan' } } } });
    const ok = await c.fetchAs();
    assert.equal(ok.status, 200, ok.text);
    assert.ok(c.gw.methods.includes('audit.run.inspect'));
    const noIdentity = await c.fetchAs();
    assert.equal(noIdentity.status, 401); assert.equal(noIdentity.json.refused, 'AUDIT_IDENTITY_MISMATCH');
  } finally { await c.stop(); }
});

test('review r6: the wrapper serves activity only for its configured HQ agents; another agent fails closed at the broker (AUDIT_UNAVAILABLE)', async () => {
  const c = await start({ agents: ['main'] });
  try {
    const r = await c.fetchAs({ agentId: 'mizan' });
    assert.equal(r.status, 503, r.text); assert.equal(r.json.refused, 'AUDIT_UNAVAILABLE');
    assert.ok(!c.gw.methods.includes('audit.activity.list'), 'the refused read never reached the gateway');
    assert.ok(c.wlogs.some((l) => l.includes('LEDGER_AGENT_NOT_ALLOWED')));
  } finally { await c.stop(); }
});
