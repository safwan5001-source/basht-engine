// CONTRACT tests: the HQ control-plane client and the effects executor against a mock built from the REAL control plane's route
// list, pydantic models and status codes (safwan-api app/hq/{router,auth,store}.py; R1 + R1.1 + R1.2, coordination doc §7). The fixed
// vectors below were computed with the control plane's own Python functions (app.hq.auth.gw_sign / broker_sign,
// app.hq.store.digest_of / effect_key).
// R2.2: the broker is the BROKER principal (no gateway key, R4 M8); gateways (the plugin) carry the host session key on tenant data
// (R1.2 §7.4); effect outcomes are broker-only and unknown/failed leave only through the owner (R4 H4).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createControlPlaneClient, cpCanonical, cpSign, ControlPlaneError, verifyGatewayRequest } from '../lib/hq-cp-client.mjs';
import { createPreflightCache, denialOf } from '../lib/hq-preflight.mjs';
import { executeEffectViaControlPlane, reconcileLookup, payloadDigest, effectKey, fingerprintOf, EffectRejected, createDaftraDraftTarget } from '../lib/hq-effects.mjs';
import { startMockControlPlane, R1_ROUTES, PREFIX } from './mock-control-plane.mjs';

const TDA = 'tda-contract-secret-0123456789-0123456789-ab';
const TDB = 'tdb-contract-secret-0123456789-0123456789-cd';
const BRK = 'broker-contract-secret-0123456789-0123456789-ef';
const TENANT = 'nebras';
const T1 = '6f1c2a9e-3b4d-4e5f-8a6b-7c8d9e0f1a2b';
const T2 = '0b8e8c2d-1111-4222-8333-944455556666';
const SK = 'agent:mizan:hook:hq:t1';                                   // the host session key the CP bound to T1
const env = { BASHT_HQ_CP_SECRET: TDA, BASHT_HQ_CP_SECRET_TDB: TDB, BASHT_HQ_BROKER_SECRET: BRK };

test('wire format: signatures, digest and effect key equal the control plane\'s own Python output', () => {
  const body = JSON.stringify({ agent_id: 'mizan', tenant_id: 'nebras', task_id: T1, operation: 'broker__daftra_propose' });
  const sha = (s) => createHash('sha256').update(s).digest('hex');
  assert.equal(cpSign(TDA, cpCanonical({ gateway: 'TD-A', method: 'POST', target: '/internal/v1/hq/preflight', ts: 1790000000, nonce: 'n'.repeat(22), bodySha256: sha(body), agent: 'mizan' })),
    'da1cda81018a45047570607c9b1436a5692d90c3a4c35ab0a20aae793ee940b8');
  assert.equal(cpSign(TDA, cpCanonical({ gateway: 'TD-A', method: 'GET', target: '/internal/v1/hq/agents', ts: 1790000000, nonce: 'm'.repeat(22), bodySha256: sha(''), agent: 'main' })),
    '8ccd0c317564d0f3b8037bc6648f27ac051ccede302799aa968833c2a127b1f0');
  const sample = { b: 1, a: 'شركة نبراس', n: [1, 2, { z: true, y: null }] };
  assert.equal(payloadDigest(sample), '342f85f30e33c96d7b64498cea4488d7e2946159b08d4272566e6d3184465ebb', 'json.dumps(sort_keys, compact, ensure_ascii=False)');
  assert.equal(effectKey({ agentId: 'mizan', taskId: T1.toUpperCase(), step: 'create_draft', payloadDigest: payloadDigest(sample) }), 'f5f0d98b97d08438d8337009cde6df304b7e35fe1ed6bd516f3348e0bf29695c', 'task UUID canonicalised like uuid.UUID()');
  assert.throws(() => payloadDigest({ amount: 1.5 }), /safe integers/, 'floats print differently in Python and JS: refused');
  // BROKER principal (R1.2 §7.2): app.hq.auth.broker_sign
  const rb = '{"session_key":"agent:mizan:hook:hq:abc","step":"daftra.execute","payload_digest":"' + 'a'.repeat(64) + '","action":"daftra.sales_invoice"}';
  assert.equal(cpSign(BRK, cpCanonical({ gateway: 'BROKER', method: 'POST', target: '/internal/v1/hq/effects/reserve', ts: 1790000000, nonce: 'b'.repeat(22), bodySha256: sha(rb), agent: 'mizan' })),
    '32047f00ebdbeda9cc63e639a6cfb970808456fd06e99e8c4d6f87e5e3d5626c');
  assert.ok(cpCanonical({ gateway: 'BROKER', method: 'POST', target: '/x', ts: 1, nonce: 'n', bodySha256: 'h', agent: 'mizan' }).startsWith('basht-hq-broker-v1\nBROKER\n'));
});

async function setup(o = {}) {
  const cp = await startMockControlPlane({ keys: { 'TD-A': [TDA], 'TD-B': [TDB], BROKER: [BRK] }, access: { mizan: [TENANT], miyar: [TENANT], main: [TENANT], rawaj: [TENANT] },
    tasks: [{ tenant_id: TENANT, task_id: T1, assignee: 'mizan', state: 'in_progress', title: 'x' }, { tenant_id: TENANT, task_id: T2, assignee: 'rawaj', state: 'done', title: 'y' }],
    grants: [{ tenant_id: TENANT, grantee: 'mizan', operations: ['broker__daftra_propose', 'daftra.draft*'], task_ids: [T1] }], ...o });
  cp.owner.bind('mizan', SK, TENANT, T1);
  const a = createControlPlaneClient({ baseUrl: cp.url, gateway: 'TD-A', secretEnv: 'BASHT_HQ_CP_SECRET', env });
  const b = createControlPlaneClient({ baseUrl: cp.url, gateway: 'TD-B', secretEnv: 'BASHT_HQ_CP_SECRET_TDB', env });
  const k = createControlPlaneClient({ baseUrl: cp.url, gateway: 'BROKER', secretEnv: 'BASHT_HQ_BROKER_SECRET', env });
  return { cp, a, b, k };
}
const code = (c) => (e) => e instanceof ControlPlaneError && e.code === c;

test('every client call hits a control-plane route with the x-hq-* headers; gateway calls carry the host session key', async () => {
  const { cp, a, k } = await setup();
  try {
    await a.getTask('mizan', { session_key: SK });
    await a.checkGrant('mizan', { session_key: SK, operation: 'broker__daftra_propose' });
    const pf = await a.preflight('mizan', { session_key: SK, operation: 'broker__daftra_propose' });
    assert.deepEqual(pf, { decision: 'allow', reasons: [], tenant_id: TENANT, task_id: T1 }, 'tenant / task derived from the binding');
    await a.checkBudget('mizan'); await a.recordUsage('mizan', { session_key: SK, cost_usd: 0.01 });
    const r = await a.reserveEffect('mizan', { session_key: SK, step: 's1', action: 'daftra.draft_create', payload_digest: payloadDigest({ x: 1 }) });
    await a.getEffect('mizan', { session_key: SK, effect_id: r.effect.effect_id });
    await a.markEffectUnknown('mizan', { session_key: SK, effect_id: r.effect.effect_id, error: 'gateway: not sure' });
    const ap = await a.requestApproval('mizan', { session_key: SK, action: 'broker__daftra_propose', payload_digest: payloadDigest({ y: 1 }), summary: { what: 'draft' } });
    await assert.rejects(a.consumeApproval('mizan', { session_key: SK, request_id: ap.approval.request_id, action: 'broker__daftra_propose', payload_digest: payloadDigest({ y: 1 }) }), code('approval_not_approved'));
    await a.appendToolEvent('mizan', { tool: 'hq__task_read', risk: 'read', params_digest: 'a'.repeat(64), outcome: 'ok', session_key: SK });
    await k.getSessionBinding('mizan', { session_key: SK }); await k.preflight('mizan', { session_key: SK });
    await k.brokerEvent('mizan', { session_key: SK, event: 'daftra.execute', outcome: 'confirmed' });
    for (const q of cp.state.requests) {
      assert.ok(R1_ROUTES.includes(q.route), q.route);
      assert.equal(q.headers['x-hq-agent'], 'mizan'); assert.ok(['TD-A', 'BROKER'].includes(q.headers['x-hq-gw']));
      assert.match(q.headers['x-hq-ts'], /^\d{10}$/); assert.match(q.headers['x-hq-nonce'], /^[A-Za-z0-9_-]{22,64}$/); assert.match(q.headers['x-hq-sig'], /^[0-9a-f]{64}$/);
      if (!['POST /budget/check', 'POST /sessions/binding'].includes(q.route)) assert.equal(JSON.parse(q.raw).session_key, SK, q.route + ' carries the session');
    }
    assert.deepEqual(cp.state.refused, ['approval_not_approved']);
    assert.equal(cp.state.toolEvents[0].task_id, T1, 'the CP attributes the event to the bound task');
  } finally { await cp.close(); }
});

test('R1.2 session rule: a non-main gateway call without the session is refused; a contradicting tenant/task is refused; main names its tenant', async () => {
  const { cp, a, k } = await setup();
  try {
    await assert.rejects(a.getTask('mizan', { tenant_id: TENANT, task_id: T1 }), code('session_binding_required'));
    await assert.rejects(a.preflight('mizan', { tenant_id: TENANT }), code('session_binding_required'));
    await assert.rejects(a.preflight('mizan', { session_key: SK, tenant_id: 'awj' }), code('tenant_not_bound'));
    await assert.rejects(a.getTask('mizan', { session_key: SK, task_id: T2 }), code('task_not_bound'));
    await assert.rejects(a.preflight('mizan', { session_key: 'agent:mizan:hook:hq:other' }), code('session_not_bound'));
    await assert.rejects(a.preflight('main', {}), code('tenant_required'), 'main must name the tenant (never a merged read)');
    assert.equal((await a.preflight('main', { tenant_id: TENANT })).decision, 'allow');
    assert.equal((await k.preflight('main', { tenant_id: TENANT })).decision, 'allow', 'the broker acts for unbound main with an explicit tenant');
    cp.owner.unbind('mizan', SK);
    await assert.rejects(a.preflight('mizan', { session_key: SK }), code('session_not_bound'), 'unbind is honoured at once by the CP');
  } finally { await cp.close(); }
});

test('auth contract: wrong key / replay -> 401 service_auth_failed; domain binding enforced locally and by the server', async () => {
  const { cp, a, b } = await setup();
  try {
    const wrong = createControlPlaneClient({ baseUrl: cp.url, gateway: 'TD-A', secretEnv: 'WRONG_KEY', env: { WRONG_KEY: 'x'.repeat(40) } });
    await assert.rejects(wrong.checkBudget('mizan'), (e) => e.status === 401 && e.code === 'service_auth_failed');
    await assert.rejects(a.checkBudget('miyar'), code('agent_not_in_gateway_domain'), 'TD-A never asserts miyar');
    await assert.rejects(b.checkBudget('mizan'), code('agent_not_in_gateway_domain'), 'TD-B asserts only miyar/haseen');
    assert.equal((await b.checkBudget('miyar')).decision, 'allow');
    const sent = cp.state.requests.at(-1);                                         // replay the exact captured request
    const res = await fetch(cp.url + PREFIX + '/budget/check', { method: 'POST', headers: Object.fromEntries(['x-hq-gw', 'x-hq-agent', 'x-hq-ts', 'x-hq-nonce', 'x-hq-sig'].map((h) => [h, sent.headers[h]])), body: sent.raw });
    assert.equal(res.status, 401); assert.deepEqual(await res.json(), { detail: { code: 'service_auth_failed' } });
    await assert.rejects(a.preflight('mizan', { agent_id: 'rawaj', session_key: SK }), code('preflight_of_another_agent'));
    await assert.rejects(a.request('POST', '/oversight/holds/list', { active_only: true }, { agent: 'main' }), code('oversight_endpoint_forbidden'));
    await assert.rejects(a.request('POST', '/audit/list', { limit: 5 }, { agent: 'main' }), code('oversight_endpoint_forbidden'));
    await assert.rejects(a.request('POST', '/kill-switch', { scope: '*', active: false }, { agent: 'main' }), code('owner_only'));
    await assert.rejects(a.request('POST', '/effects/reconcile', { tenant_id: TENANT, effect_id: T1, result: 'found', found_ref: 'x' }, { agent: 'mizan' }), code('owner_only'));
    await assert.rejects(a.request('POST', '/tasks/get', { session_key: SK, extra: 1 }, { agent: 'mizan' }), (e) => e.status === 422);
    await assert.rejects(a.request('POST', '/no-such-route', {}, { agent: 'mizan' }), (e) => e.status === 404);
    // the client's own verifier mirror agrees with the mock
    const seen = new Set();
    assert.deepEqual(verifyGatewayRequest({ keys: { 'TD-B': [TDB] }, method: 'POST', target: PREFIX + '/budget/check', headers: sent.headers, body: sent.raw, seen }), { ok: true, gateway: 'TD-B', agent: 'miyar' });
    assert.equal(verifyGatewayRequest({ keys: { 'TD-B': [TDB] }, method: 'POST', target: PREFIX + '/budget/check', headers: sent.headers, body: sent.raw, seen }).code, 'service_auth_failed', 'replay');
  } finally { await cp.close(); }
});

test('BROKER principal (R4 M8): own key, TD-A agents only, route allowlist; it cannot use a gateway key nor a gateway its key', async () => {
  const { cp, a, k } = await setup();
  try {
    assert.equal(k.isBroker, true); assert.equal(k.principal, 'BROKER');
    await assert.rejects(k.preflight('miyar', { tenant_id: TENANT }), code('agent_not_in_gateway_domain'), 'never asserts miyar/haseen (local)');
    const raw = createControlPlaneClient({ baseUrl: cp.url, gateway: 'BROKER', secretEnv: 'BASHT_HQ_BROKER_SECRET', env });
    for (const [path, body] of [['/tasks/get', { session_key: SK }], ['/oversight/holds/list', {}], ['/kill-switch', { scope: '*' }], ['/gateway/tool-events', {}], ['/effects/reconcile', {}]])
      await assert.rejects(raw.request('POST', path, body, { agent: 'mizan' }), code('broker_route_forbidden'), path + ' is refused locally');
    const signedTasks = await fetch(cp.url + PREFIX + '/tasks/get', { method: 'POST', headers: signedHeaders('BROKER', BRK, '/tasks/get', { session_key: SK }), body: JSON.stringify({ session_key: SK }) });
    assert.equal(signedTasks.status, 403); assert.equal((await signedTasks.json()).detail.code, 'broker_route_forbidden', 'and by the server');
    // a TD-A key presented as BROKER (or the broker key as TD-A) is a 401: the principals are not interchangeable
    const tdaAsBroker = createControlPlaneClient({ baseUrl: cp.url, gateway: 'BROKER', secretEnv: 'KEY_X', env: { KEY_X: TDA } });
    await assert.rejects(tdaAsBroker.preflight('mizan', { session_key: SK }), (e) => e.status === 401);
    const brokerAsTda = createControlPlaneClient({ baseUrl: cp.url, gateway: 'TD-A', secretEnv: 'KEY_X', env: { KEY_X: BRK } });
    await assert.rejects(brokerAsTda.preflight('mizan', { session_key: SK }), (e) => e.status === 401);
    // effect OUTCOMES are broker-only: the plugin (gateway) is refused locally, and by the server if it tries anyway
    const r = await a.reserveEffect('mizan', { session_key: SK, step: 'x', action: 'daftra.x', payload_digest: payloadDigest({ q: 1 }) });
    for (const fn of ['markEffectInFlight', 'confirmEffect', 'failEffect', 'retryEffect']) await assert.rejects(a[fn]('mizan', { session_key: SK, effect_id: r.effect.effect_id, effect_ref: 'x', error: 'x' }), code('effect_outcome_broker_only'), fn);
    const fb = { session_key: SK, effect_id: r.effect.effect_id, error: 'x' };
    const sent = await fetch(cp.url + PREFIX + '/effects/fail', { method: 'POST', headers: signedHeaders('TD-A', TDA, '/effects/fail', fb), body: JSON.stringify(fb) });
    assert.equal(sent.status, 403); assert.equal((await sent.json()).detail.code, 'effect_outcome_broker_only', 'server-side too (R4 P3)');
  } finally { await cp.close(); }
});

// raw signed headers (to prove the SERVER refuses what the client refuses locally)
function signedHeaders(gateway, key, path, body) {
  const ts = Math.floor(Date.now() / 1000); const nonce = createHash('sha256').update(String(Math.random())).digest('base64url').slice(0, 30);
  const h = createHash('sha256').update(JSON.stringify(body)).digest('hex');
  return { 'content-type': 'application/json', 'x-hq-gw': gateway, 'x-hq-agent': 'mizan', 'x-hq-ts': String(ts), 'x-hq-nonce': nonce, 'x-hq-sig': cpSign(key, cpCanonical({ gateway, method: 'POST', target: PREFIX + path, ts, nonce, bodySha256: h, agent: 'mizan' })) };
}

test('preflight reasons map to refusals: kill switch, oversight hold, budget, readiness, tenant, grant (codes only)', async () => {
  const { cp, a } = await setup();
  try {
    const pf = createPreflightCache({ cp: a });
    assert.equal(await pf.live({ agentId: 'mizan', sessionKey: SK, operation: 'broker__daftra_propose' }), null);
    assert.equal((await pf.live({ agentId: 'mizan', sessionKey: SK, operation: 'broker__github_pr_open' })).code, 'NO_GRANT');
    assert.equal((await pf.live({ agentId: 'main', tenantId: 'awj' })).code, 'TENANT_FORBIDDEN');
    cp.owner.bind('mimar', 'agent:mimar:hook:hq:m', TENANT, T1);
    assert.equal((await pf.live({ agentId: 'main', tenantId: TENANT })), null);
    cp.owner.hold({ scope_kind: 'task', tenant_id: TENANT, task_id: T1, agent_id: null, reason: 'finding text', evidence_refs: ['e1'] });
    const held = await a.preflight('mizan', { session_key: SK });
    assert.deepEqual(held, { decision: 'deny', reasons: ['oversight_hold'], tenant_id: TENANT, task_id: T1 }, 'codes only: no finding, no evidence');
    assert.equal(denialOf(held).code, 'OVERSIGHT_HOLD');
    cp.owner.budgetDeny('mizan'); cp.owner.kill('agent:mizan');
    assert.equal((await pf.live({ agentId: 'mizan', sessionKey: SK })).code, 'KILL_SWITCH', 'kill switch outranks the rest');
    assert.equal(pf.agentState('mizan', SK).blockReads.code, 'KILL_SWITCH', 'live result feeds the read cache');
    assert.equal(denialOf({ decision: 'deny', reasons: ['something_new'] }).code, 'CP_DENY', 'unknown reason = deny');
    assert.equal(denialOf({ decision: 'allow', reasons: [] }), null);
    assert.equal(denialOf({ decision: 'maybe' }).code, 'CP_BAD_REPLY');
    assert.equal(denialOf({ decision: 'allow', reasons: ['budget_exhausted'] }).code, 'BUDGET_EXCEEDED', 'any reason denies');
  } finally { await cp.close(); }
});

// ---- effects through the control plane ledger (R1.2 §7.5: BROKER executes; outcomes broker-only; owner reconciles) ------------
function mockDaftra() {
  const invoices = []; let mode = 'ok'; let id = 9000;
  const created = () => new Date().toISOString().slice(0, 19).replace('T', ' ');
  const fetchImpl = async (url, init = {}) => {
    if (init.method === 'POST') {
      if (mode === 'reject') return new Response('{}', { status: 422 });
      if (mode === 'down') throw new TypeError('fetch failed');
      const inv = { ...JSON.parse(init.body).Invoice, id: id++, created: created() }; invoices.push(inv);
      if (mode === 'crash_after_send') throw new TypeError('socket hang up');
      return new Response(JSON.stringify({ id: inv.id }), { status: 202 });
    }
    const rows = invoices.slice().reverse(); return new Response(JSON.stringify({ data: rows.map((r) => ({ Invoice: r })), pagination: { next: null } }), { status: 200 });
  };
  return { invoices, fetch: fetchImpl, set mode(m) { mode = m; } };
}
const target0 = (d) => createDaftraDraftTarget({ baseUrl: 'https://nepras.daftra.com', fetcher: d.fetch, listVerified: true });
const run = (k, target, o = {}) => executeEffectViaControlPlane({ cp: k, agentId: 'mizan', sessionKey: SK, step: 'create_draft', action: 'daftra.draft_create', payload: { Invoice: { client_id: 4 } }, perform: target.perform, lookup: target.lookup, ...o });
const effects = (cp) => [...cp.state.effects.values()];

test('effects: only the BROKER principal executes; one execute per key; concurrent duplicates never send twice', async () => {
  const { cp, a, k } = await setup(); const d = mockDaftra(); const target = target0(d);
  try {
    await assert.rejects(run(a, target), /BROKER principal only/, 'a gateway client cannot drive an execution');
    const r1 = await run(k, target);
    assert.equal(r1.status, 'confirmed'); assert.equal(d.invoices.length, 1); assert.ok(d.invoices[0].notes.includes(fingerprintOf(r1.effectId)));
    assert.equal(effects(cp)[0].effect_ref, '9000'); assert.equal(effects(cp)[0].reserved_by, 'broker');
    const r2 = await run(k, target); assert.equal(r2.status, 'confirmed'); assert.equal(r2.replay, true); assert.equal(d.invoices.length, 1);
    let sends = 0; const slow = { ...target, perform: async (x) => { sends++; await new Promise((r) => setTimeout(r, 15)); return target.perform(x); } };
    const many = await Promise.all(Array.from({ length: 12 }, () => run(k, slow, { step: 'other', action: 'daftra.other' })));
    assert.equal(sends, 1); assert.equal(many.filter((x) => x.status === 'confirmed' && !x.replay).length, 1);
    assert.ok(many.every((x) => ['confirmed', 'in_progress', 'effect_unresolved'].includes(x.status)), JSON.stringify(many.map((m) => m.status)));
  } finally { await cp.close(); }
});

test('H4 class rule: while an effect of (tenant, task, action) is unresolved, a different payload OR step is refused (R4 P2)', async () => {
  const { cp, k } = await setup(); const d = mockDaftra(); const target = target0(d);
  try {
    d.mode = 'crash_after_send';
    assert.equal((await run(k, target)).status, 'effect_unknown');
    d.mode = 'ok';
    const variants = [{ payload: { Invoice: { client_id: 4, notes: 'x' } } }, { step: 'create_draft_2' }, { step: 'create_invoice_2', payload: { Invoice: { client_id: 5 } } }];
    for (const v of variants) { const r = await run(k, target, v); assert.equal(r.status, 'effect_unresolved', JSON.stringify(v)); assert.equal(r.blocking.blocking_state, 'unknown'); }
    assert.equal(d.invoices.length, 1, 'nothing else was sent');
    assert.equal((await run(k, target, { action: 'daftra.payment_create', step: 'pay' })).status, 'confirmed', 'another action class is independent');
  } finally { await cp.close(); }
});

test('effects: crash after send -> unknown; never retried; owner reconcile (found) -> replay', async () => {
  const { cp, k } = await setup(); const d = mockDaftra(); const target = target0(d);
  try {
    d.mode = 'crash_after_send';
    const r1 = await run(k, target); assert.equal(r1.status, 'effect_unknown');
    const eff = effects(cp)[0]; assert.equal(eff.state, 'unknown'); assert.equal(d.invoices.length, 1);
    d.mode = 'ok';
    for (let i = 0; i < 3; i++) assert.equal((await run(k, target)).status, 'requires_owner_reconcile');
    assert.equal(d.invoices.length, 1);
    await assert.rejects(k.retryEffect('mizan', { session_key: SK, effect_id: eff.effect_id }), code('effect_requires_owner_reconcile'));
    const body = await reconcileLookup({ tenantId: TENANT, effectId: eff.effect_id, lookup: target.lookup, since: Date.now() - 60_000 });
    assert.deepEqual(body, { tenant_id: TENANT, effect_id: eff.effect_id, result: 'found', found_ref: '9000' });
    cp.owner.reconcile(body.effect_id, body.result, body.found_ref);                   // the owner principal submits it
    const after = await run(k, target); assert.equal(after.status, 'confirmed'); assert.equal(after.replay, true); assert.equal(d.invoices.length, 1);
  } finally { await cp.close(); }
});

test('effects: never arrived -> owner reconcile not_found -> retry re-checks the target, then sends once (attempt 2)', async () => {
  const { cp, k } = await setup(); const d = mockDaftra(); const target = target0(d);
  try {
    d.mode = 'down';
    const r1 = await run(k, target); assert.equal(r1.status, 'effect_unknown'); assert.equal(d.invoices.length, 0);
    d.mode = 'ok';
    const body = await reconcileLookup({ tenantId: TENANT, effectId: r1.effectId, lookup: target.lookup, since: Date.now() - 60_000 }); assert.equal(body.result, 'not_found');
    cp.owner.reconcile(body.effect_id, 'not_found');
    const r2 = await run(k, target); assert.equal(r2.status, 'confirmed'); assert.equal(r2.attempt, 2); assert.equal(d.invoices.length, 1);
  } finally { await cp.close(); }
});

test('H4/P3: a definite failure is recorded by the broker only and is NOT retryable until the owner reconciles; lease expiry -> unknown', async () => {
  const { cp, a, k } = await setup(); const d = mockDaftra(); const target = target0(d);
  try {
    d.mode = 'reject';
    const r1 = await run(k, target); assert.equal(r1.status, 'failed'); assert.equal(effects(cp)[0].state, 'failed');
    d.mode = 'ok';
    assert.equal((await run(k, target)).status, 'requires_owner_reconcile', 'failed -> retry only after the owner reconciles');
    cp.owner.reconcile(r1.effectId, 'not_found');
    const r2 = await run(k, target); assert.equal(r2.status, 'confirmed'); assert.equal(r2.attempt, 2);
    // the plugin (gateway) reserves and dies: pending; it can never move it to failed itself, and the lease turns it unknown
    const g = await a.reserveEffect('mizan', { session_key: SK, step: 'crash', action: 'daftra.crash', payload_digest: payloadDigest({ Invoice: { client_id: 4 } }) });
    await assert.rejects(a.failEffect('mizan', { session_key: SK, effect_id: g.effect.effect_id, error: 'x' }), code('effect_outcome_broker_only'));
    cp.owner.expireLeases();
    assert.equal((await run(k, target, { step: 'crash', action: 'daftra.crash' })).status, 'requires_owner_reconcile');
    const rej = await run(k, { perform: async () => { throw new EffectRejected('no'); }, lookup: target.lookup }, { step: 'r3', action: 'daftra.r3' });
    assert.equal(rej.status, 'failed');
  } finally { await cp.close(); }
});

test('effects: an oversight hold / kill switch pauses the reservation (423 effect_paused with reasons); nothing is sent', async () => {
  const { cp, k } = await setup(); const d = mockDaftra(); const target = target0(d);
  try {
    cp.owner.hold({ scope_kind: 'tenant', tenant_id: TENANT, task_id: null, agent_id: null });
    const r = await run(k, target); assert.equal(r.status, 'paused'); assert.equal(r.code, 'effect_paused'); assert.deepEqual(r.reasons, ['oversight_hold']);
    assert.equal(d.invoices.length, 0); assert.equal(cp.state.effects.size, 0);
    cp.owner.lift();
    const p = await k.reserveEffect('mizan', { session_key: SK, step: 'later', action: 'daftra.later', payload_digest: payloadDigest(1) });
    cp.owner.kill('*');
    await assert.rejects(k.markEffectInFlight('mizan', { session_key: SK, effect_id: p.effect.effect_id }), (e) => e.status === 423, 'in_flight re-checks the kill switch');
    cp.owner.kill('*', false);
    cp.owner.bind('rawaj', 'agent:rawaj:hook:hq:r', TENANT, T2);
  } finally { await cp.close(); }
});

test('approvals: verify_and_consume is single-use and digest-bound; reserve consumes the approval in the same step', async () => {
  const { cp, a, k } = await setup(); const d = mockDaftra(); const target = target0(d);
  try {
    const payload = { Invoice: { client_id: 4 } }; const dg = payloadDigest(payload);
    const ap = (await a.requestApproval('mizan', { session_key: SK, action: 'daftra.draft_create', payload_digest: dg, summary: { client: 4 } })).approval;
    cp.owner.approve(ap.request_id);
    const r = await run(k, target, { approvalRequestId: ap.request_id, action: 'daftra.draft_create', payload });
    assert.equal(r.status, 'confirmed'); assert.equal(cp.state.approvals.get(ap.request_id).status, 'used');
    await assert.rejects(k.consumeApproval('mizan', { session_key: SK, request_id: ap.request_id, action: 'daftra.draft_create', payload_digest: dg }), code('approval_already_used'));
    const ap2 = (await a.requestApproval('mizan', { session_key: SK, action: 'daftra.draft_create', payload_digest: dg, summary: {} })).approval;
    cp.owner.approve(ap2.request_id);
    await assert.rejects(k.consumeApproval('mizan', { session_key: SK, request_id: ap2.request_id, action: 'daftra.draft_create', payload_digest: payloadDigest({ other: 1 }) }), code('approval_digest_mismatch'));
    assert.equal((await k.consumeApproval('mizan', { session_key: SK, request_id: ap2.request_id, action: 'daftra.draft_create', payload_digest: dg })).status, 'used');
  } finally { await cp.close(); }
});

test('client configuration and failures fail closed without leaking the key', async () => {
  await assert.rejects(createControlPlaneClient({ gateway: 'TD-A' }).checkBudget('mizan'), code('CP_NOT_CONFIGURED'));
  await assert.rejects(createControlPlaneClient({ baseUrl: 'http://127.0.0.1:9', env: {} }).checkBudget('mizan'), (e) => e.code === 'CP_NOT_CONFIGURED' && !e.message.includes(TDA));
  await assert.rejects(createControlPlaneClient({ baseUrl: 'http://127.0.0.1:9', env }).checkBudget('mizan'), code('CP_UNREACHABLE'));
  await assert.rejects(createControlPlaneClient({ baseUrl: 'http://127.0.0.1:9', env }).checkBudget('Bad Agent'), code('CP_BAD_AGENT'));
  assert.throws(() => createControlPlaneClient({ baseUrl: 'http://cp.example.com' }), /https/);
  assert.throws(() => createControlPlaneClient({ baseUrl: 'https://cp.example.com/internal' }), /bare origin/);
  assert.throws(() => createControlPlaneClient({ baseUrl: 'https://cp.example.com', gateway: 'td-a' }), /TD-A, TD-B or BROKER/);
  await assert.rejects(createControlPlaneClient({ baseUrl: 'http://127.0.0.1:9', env }).preflight('mizan', { session_key: 'bad key with spaces' }), code('CP_BAD_SESSION'));
});

test('E-16 (R1.1): session binding lookup — bound (logical or agent-scoped key), not bound (404), another agent (403), unbind', async () => {
  const { cp, a } = await setup();
  try {
    await assert.rejects(a.getSessionBinding('mizan', { session_key: 'agent:mizan:hook:abc' }), (e) => e.status === 404 && e.code === 'session_not_bound');
    cp.owner.bind('mizan', 'hook:abc', TENANT, T1.toUpperCase());
    const b = await a.getSessionBinding('mizan', { session_key: 'agent:mizan:hook:abc' });
    assert.equal(b.task_id, T1); assert.equal(b.tenant_id, TENANT); assert.equal(b.agent_id, 'mizan'); assert.equal(b.session_key, 'agent:mizan:hook:abc', 'echoed as asked');
    assert.equal((await a.getSessionBinding('mizan', { session_key: 'hook:abc' })).task_id, T1, 'the logical key resolves too');
    await assert.rejects(a.request('POST', '/sessions/binding', { agent_id: 'rawaj', session_key: 'agent:mizan:hook:abc' }, { agent: 'mizan' }), code('binding_of_another_agent'));
    await assert.rejects(a.request('POST', '/sessions/bind', { agent_id: 'mizan', session_key: 'x', tenant_id: TENANT, task_id: T1 }, { agent: 'main' }), code('owner_only'), 'gateways never write bindings');
    await assert.rejects(a.request('POST', '/sessions/unbind', { binding_id: T1 }, { agent: 'main' }), code('owner_only'));
    cp.owner.unbind('mizan', 'hook:abc');
    await assert.rejects(a.getSessionBinding('mizan', { session_key: 'hook:abc' }), (e) => e.status === 404);
    cp.owner.bind('mizan', 'hook:done', TENANT, T1); cp.owner.setTaskState(TENANT, T1, 'done');
    await assert.rejects(a.getSessionBinding('mizan', { session_key: 'hook:done' }), (e) => e.status === 404, 'a finished task ends the binding');
  } finally { await cp.close(); }
});
