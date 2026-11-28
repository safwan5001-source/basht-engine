// CONTRACT tests: the HQ control-plane client and the effects executor against a mock built from the REAL control plane's route
// list, pydantic models and status codes (safwan-api app/hq/{router,auth,store}.py; R1_control_plane.md). The fixed vectors below
// were computed with the control plane's own Python functions (app.hq.auth.gw_sign, app.hq.store.digest_of / effect_key).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createControlPlaneClient, cpCanonical, cpSign, ControlPlaneError, verifyGatewayRequest } from '../lib/hq-cp-client.mjs';
import { createPreflightCache, denialOf } from '../lib/hq-preflight.mjs';
import { executeEffectViaControlPlane, reconcileLookup, payloadDigest, effectKey, fingerprintOf, EffectRejected, createDaftraDraftTarget } from '../lib/hq-effects.mjs';
import { startMockControlPlane, R1_ROUTES, PREFIX } from './mock-control-plane.mjs';

const TDA = 'tda-contract-secret-0123456789-0123456789-ab';
const TDB = 'tdb-contract-secret-0123456789-0123456789-cd';
const TENANT = 'nebras';
const T1 = '6f1c2a9e-3b4d-4e5f-8a6b-7c8d9e0f1a2b';
const T2 = '0b8e8c2d-1111-4222-8333-944455556666';
const env = { BASHT_HQ_CP_SECRET: TDA, BASHT_HQ_CP_SECRET_TDB: TDB };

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
});

async function setup(o = {}) {
  const cp = await startMockControlPlane({ keys: { 'TD-A': [TDA], 'TD-B': [TDB] }, access: { mizan: [TENANT], miyar: [TENANT], main: [TENANT], rawaj: [TENANT] },
    tasks: [{ tenant_id: TENANT, task_id: T1, assignee: 'mizan', state: 'in_progress', title: 'x' }, { tenant_id: TENANT, task_id: T2, assignee: 'rawaj', state: 'done', title: 'y' }],
    grants: [{ tenant_id: TENANT, grantee: 'mizan', operations: ['broker__daftra_propose', 'daftra.draft*'], task_ids: [T1] }], ...o });
  const a = createControlPlaneClient({ baseUrl: cp.url, gateway: 'TD-A', secretEnv: 'BASHT_HQ_CP_SECRET', env });
  const b = createControlPlaneClient({ baseUrl: cp.url, gateway: 'TD-B', secretEnv: 'BASHT_HQ_CP_SECRET_TDB', env });
  return { cp, a, b };
}
const code = (c) => (e) => e instanceof ControlPlaneError && e.code === c;

test('every client call hits an R1 route with the x-hq-* headers (seconds timestamp, >= 22-char nonce)', async () => {
  const { cp, a } = await setup();
  try {
    await a.getTask('mizan', { tenant_id: TENANT, task_id: T1 });
    await a.checkGrant('mizan', { tenant_id: TENANT, operation: 'broker__daftra_propose', task_id: T1 });
    await a.preflight('mizan', { tenant_id: TENANT, task_id: T1, operation: 'broker__daftra_propose' });
    await a.checkBudget('mizan'); await a.recordUsage('mizan', { tenant_id: TENANT, cost_usd: 0.01 });
    const r = await a.reserveEffect('mizan', { tenant_id: TENANT, task_id: T1, step: 's1', payload_digest: payloadDigest({ x: 1 }) });
    await a.getEffect('mizan', { tenant_id: TENANT, effect_id: r.effect.effect_id });
    await a.confirmEffect('mizan', { tenant_id: TENANT, effect_id: r.effect.effect_id, effect_ref: 'daftra:invoice:9000' });
    const ap = await a.requestApproval('mizan', { tenant_id: TENANT, task_id: T1, action: 'broker__daftra_propose', payload_digest: payloadDigest({ y: 1 }), summary: { what: 'draft' } });
    await assert.rejects(a.consumeApproval('mizan', { tenant_id: TENANT, task_id: T1, request_id: ap.approval.request_id, action: 'broker__daftra_propose', payload_digest: payloadDigest({ y: 1 }) }), code('approval_not_approved'));
    for (const q of cp.state.requests) {
      assert.ok(R1_ROUTES.includes(q.route), q.route);
      assert.equal(q.headers['x-hq-gw'], 'TD-A'); assert.equal(q.headers['x-hq-agent'], 'mizan');
      assert.match(q.headers['x-hq-ts'], /^\d{10}$/); assert.match(q.headers['x-hq-nonce'], /^[A-Za-z0-9_-]{22,64}$/); assert.match(q.headers['x-hq-sig'], /^[0-9a-f]{64}$/);
    }
    assert.deepEqual(cp.state.refused, ['approval_not_approved']);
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
    await assert.rejects(a.preflight('mizan', { agent_id: 'rawaj' }), code('preflight_of_another_agent'));
    await assert.rejects(a.request('POST', '/oversight/holds/list', { active_only: true }, { agent: 'main' }), code('oversight_endpoint_forbidden'));
    await assert.rejects(a.request('POST', '/audit/list', { limit: 5 }, { agent: 'main' }), code('oversight_endpoint_forbidden'));
    await assert.rejects(a.request('POST', '/kill-switch', { scope: '*', active: false }, { agent: 'main' }), code('owner_only'));
    await assert.rejects(a.request('POST', '/effects/reconcile', { tenant_id: TENANT, effect_id: T1, result: 'found', found_ref: 'x' }, { agent: 'mizan' }), code('owner_only'));
    await assert.rejects(a.request('POST', '/tasks/get', { tenant_id: TENANT, task_id: T1, extra: 1 }, { agent: 'mizan' }), (e) => e.status === 422);
    await assert.rejects(a.request('POST', '/no-such-route', {}, { agent: 'mizan' }), (e) => e.status === 404);
    // the client's own verifier mirror agrees with the mock
    const seen = new Set();
    assert.deepEqual(verifyGatewayRequest({ keys: { 'TD-B': [TDB] }, method: 'POST', target: PREFIX + '/budget/check', headers: sent.headers, body: sent.raw, seen }), { ok: true, gateway: 'TD-B', agent: 'miyar' });
    assert.equal(verifyGatewayRequest({ keys: { 'TD-B': [TDB] }, method: 'POST', target: PREFIX + '/budget/check', headers: sent.headers, body: sent.raw, seen }).code, 'service_auth_failed', 'replay');
  } finally { await cp.close(); }
});

test('preflight reasons map to refusals: kill switch, oversight hold, budget, readiness, tenant, grant (codes only)', async () => {
  const { cp, a } = await setup();
  try {
    const pf = createPreflightCache({ cp: a });
    assert.equal(await pf.live({ agentId: 'mizan', tenantId: TENANT, taskId: T1, operation: 'broker__daftra_propose' }), null);
    assert.equal((await pf.live({ agentId: 'mizan', tenantId: TENANT, taskId: T1, operation: 'broker__github_pr_open' })).code, 'NO_GRANT');
    assert.equal((await pf.live({ agentId: 'mizan', tenantId: 'awj' })).code, 'TENANT_FORBIDDEN');
    assert.equal((await pf.live({ agentId: 'mimar', tenantId: TENANT })).code, 'AGENT_NOT_READY', 'readiness target');
    cp.owner.hold({ scope_kind: 'task', tenant_id: TENANT, task_id: T1, agent_id: null, reason: 'finding text', evidence_refs: ['e1'] });
    const held = await a.preflight('mizan', { tenant_id: TENANT, task_id: T1 });
    assert.deepEqual(held, { decision: 'deny', reasons: ['oversight_hold'] }, 'codes only: no finding, no evidence');
    assert.equal(denialOf(held).code, 'OVERSIGHT_HOLD');
    cp.owner.budgetDeny('mizan'); cp.owner.kill('agent:mizan');
    assert.equal((await pf.live({ agentId: 'mizan', tenantId: TENANT, taskId: T1 })).code, 'KILL_SWITCH', 'kill switch outranks the rest');
    assert.equal(pf.agentState('mizan').blockReads.code, 'KILL_SWITCH', 'live result feeds the read cache');
    assert.equal(denialOf({ decision: 'deny', reasons: ['something_new'] }).code, 'CP_DENY', 'unknown reason = deny');
    assert.equal(denialOf({ decision: 'allow', reasons: [] }), null);
    assert.equal(denialOf({ decision: 'maybe' }).code, 'CP_BAD_REPLY');
    assert.equal(denialOf({ decision: 'allow', reasons: ['budget_exhausted'] }).code, 'BUDGET_EXCEEDED', 'any reason denies');
  } finally { await cp.close(); }
});

// ---- effects through the control plane ledger -------------------------------------------------------------------------
function mockDaftra() {
  const invoices = []; let mode = 'ok'; let id = 9000;
  const fetchImpl = async (url, init = {}) => {
    const u = new URL(url);
    if (init.method === 'POST') {
      if (mode === 'reject') return new Response('{}', { status: 422 });
      if (mode === 'down') throw new TypeError('fetch failed');
      const inv = { ...JSON.parse(init.body).Invoice, id: id++ }; invoices.push(inv);
      if (mode === 'crash_after_send') throw new TypeError('socket hang up');
      return new Response(JSON.stringify({ id: inv.id }), { status: 202 });
    }
    const rows = invoices.slice().reverse(); return new Response(JSON.stringify({ data: rows.map((r) => ({ Invoice: r })), pagination: { next: null } }), { status: 200 });
  };
  return { invoices, fetch: fetchImpl, set mode(m) { mode = m; } };
}
const run = (a, target, o = {}) => executeEffectViaControlPlane({ cp: a, agentId: 'mizan', tenantId: TENANT, taskId: T1, step: 'create_draft', payload: { Invoice: { client_id: 4 } }, perform: target.perform, lookup: target.lookup, ...o });

test('effects: one execute per key; duplicates and concurrent duplicates never send twice', async () => {
  const { cp, a } = await setup(); const d = mockDaftra(); const target = createDaftraDraftTarget({ baseUrl: 'https://nepras.daftra.com', fetcher: d.fetch });
  try {
    const r1 = await run(a, target);
    assert.equal(r1.status, 'confirmed'); assert.equal(d.invoices.length, 1); assert.ok(d.invoices[0].notes.includes(fingerprintOf(r1.effectId)));
    assert.equal([...cp.state.effects.values()][0].effect_ref, '9000');
    const r2 = await run(a, target); assert.equal(r2.status, 'confirmed'); assert.equal(r2.replay, true); assert.equal(d.invoices.length, 1);
    let sends = 0; const slow = { ...target, perform: async (x) => { sends++; await new Promise((r) => setTimeout(r, 15)); return target.perform(x); } };
    const many = await Promise.all(Array.from({ length: 12 }, () => run(a, slow, { step: 'other' })));
    assert.equal(sends, 1); assert.equal(many.filter((x) => x.status === 'confirmed' && !x.replay).length, 1);
    assert.ok(many.every((x) => ['confirmed', 'in_progress'].includes(x.status)));
  } finally { await cp.close(); }
});

test('effects: crash after send -> unknown on the control plane; never retried; owner reconcile (found) -> replay', async () => {
  const { cp, a } = await setup(); const d = mockDaftra(); const target = createDaftraDraftTarget({ baseUrl: 'https://nepras.daftra.com', fetcher: d.fetch });
  try {
    d.mode = 'crash_after_send';
    const r1 = await run(a, target); assert.equal(r1.status, 'effect_unknown');
    const eff = [...cp.state.effects.values()][0]; assert.equal(eff.state, 'unknown'); assert.equal(d.invoices.length, 1);
    d.mode = 'ok';
    for (let i = 0; i < 3; i++) assert.equal((await run(a, target)).status, 'effect_unknown');
    assert.equal(d.invoices.length, 1);
    await assert.rejects(a.retryEffect('mizan', { tenant_id: TENANT, effect_id: eff.effect_id }), code('effect_unknown_requires_reconcile'));
    const body = await reconcileLookup({ tenantId: TENANT, effectId: eff.effect_id, lookup: target.lookup });
    assert.deepEqual(body, { tenant_id: TENANT, effect_id: eff.effect_id, result: 'found', found_ref: '9000' });
    cp.owner.reconcile(body.effect_id, body.result, body.found_ref);                   // the owner principal submits it
    const after = await run(a, target); assert.equal(after.status, 'confirmed'); assert.equal(after.replay, true); assert.equal(d.invoices.length, 1);
  } finally { await cp.close(); }
});

test('effects: never arrived -> owner reconcile not_found -> retry re-checks the target, then sends once (attempt 2)', async () => {
  const { cp, a } = await setup(); const d = mockDaftra(); const target = createDaftraDraftTarget({ baseUrl: 'https://nepras.daftra.com', fetcher: d.fetch });
  try {
    d.mode = 'down';
    const r1 = await run(a, target); assert.equal(r1.status, 'effect_unknown'); assert.equal(d.invoices.length, 0);
    d.mode = 'ok';
    const body = await reconcileLookup({ tenantId: TENANT, effectId: r1.effectId, lookup: target.lookup }); assert.equal(body.result, 'not_found');
    cp.owner.reconcile(body.effect_id, 'not_found');
    const r2 = await run(a, target); assert.equal(r2.status, 'confirmed'); assert.equal(r2.attempt, 2); assert.equal(d.invoices.length, 1);
  } finally { await cp.close(); }
});

test('effects: definite rejection -> failed -> retry; a crash before confirm leaves pending -> lease expiry -> unknown', async () => {
  const { cp, a } = await setup(); const d = mockDaftra(); const target = createDaftraDraftTarget({ baseUrl: 'https://nepras.daftra.com', fetcher: d.fetch });
  try {
    d.mode = 'reject';
    const r1 = await run(a, target); assert.equal(r1.status, 'failed'); assert.equal([...cp.state.effects.values()][0].state, 'failed');
    d.mode = 'ok';
    const r2 = await run(a, target); assert.equal(r2.status, 'confirmed'); assert.equal(r2.attempt, 2);
    // the broker dies after reserve: the effect stays pending; the lease turns it unknown, never a fresh execute
    await a.reserveEffect('mizan', { tenant_id: TENANT, task_id: T1, step: 'crash', payload_digest: payloadDigest({ Invoice: { client_id: 4 } }) });
    cp.owner.expireLeases();
    assert.equal((await run(a, target, { step: 'crash' })).status, 'effect_unknown');
    const rej = await run(a, { perform: async () => { throw new EffectRejected('no'); }, lookup: target.lookup }, { step: 'r3' });
    assert.equal(rej.status, 'failed');
  } finally { await cp.close(); }
});

test('effects: an oversight hold / kill switch pauses the reservation (423 effect_paused with reasons); nothing is sent', async () => {
  const { cp, a } = await setup(); const d = mockDaftra(); const target = createDaftraDraftTarget({ baseUrl: 'https://nepras.daftra.com', fetcher: d.fetch });
  try {
    cp.owner.hold({ scope_kind: 'tenant', tenant_id: TENANT, task_id: null, agent_id: null });
    const r = await run(a, target); assert.equal(r.status, 'paused'); assert.equal(r.code, 'effect_paused'); assert.deepEqual(r.reasons, ['oversight_hold']);
    assert.equal(d.invoices.length, 0); assert.equal(cp.state.effects.size, 0);
    await assert.rejects(a.reserveEffect('mizan', { tenant_id: TENANT, task_id: T2, step: 's', payload_digest: payloadDigest(1) }), code('task_not_executable_by_agent'));
  } finally { await cp.close(); }
});

test('approvals: verify_and_consume is single-use and digest-bound; reserve consumes the approval in the same step', async () => {
  const { cp, a } = await setup(); const d = mockDaftra(); const target = createDaftraDraftTarget({ baseUrl: 'https://nepras.daftra.com', fetcher: d.fetch });
  try {
    const payload = { Invoice: { client_id: 4 } }; const dg = payloadDigest(payload);
    const ap = (await a.requestApproval('mizan', { tenant_id: TENANT, task_id: T1, action: 'daftra.draft_create', payload_digest: dg, summary: { client: 4 } })).approval;
    cp.owner.approve(ap.request_id);
    const r = await run(a, target, { approvalRequestId: ap.request_id, action: 'daftra.draft_create', payload });
    assert.equal(r.status, 'confirmed'); assert.equal(cp.state.approvals.get(ap.request_id).status, 'used');
    await assert.rejects(a.consumeApproval('mizan', { tenant_id: TENANT, task_id: T1, request_id: ap.request_id, action: 'daftra.draft_create', payload_digest: dg }), code('approval_already_used'));
    const ap2 = (await a.requestApproval('mizan', { tenant_id: TENANT, task_id: T1, action: 'daftra.draft_create', payload_digest: dg, summary: {} })).approval;
    cp.owner.approve(ap2.request_id);
    await assert.rejects(a.consumeApproval('mizan', { tenant_id: TENANT, task_id: T1, request_id: ap2.request_id, action: 'daftra.draft_create', payload_digest: payloadDigest({ other: 1 }) }), code('approval_digest_mismatch'));
    assert.equal((await a.consumeApproval('mizan', { tenant_id: TENANT, task_id: T1, request_id: ap2.request_id, action: 'daftra.draft_create', payload_digest: dg })).status, 'used');
  } finally { await cp.close(); }
});

test('client configuration and failures fail closed without leaking the key', async () => {
  await assert.rejects(createControlPlaneClient({ gateway: 'TD-A' }).checkBudget('mizan'), code('CP_NOT_CONFIGURED'));
  await assert.rejects(createControlPlaneClient({ baseUrl: 'http://127.0.0.1:9', env: {} }).checkBudget('mizan'), (e) => e.code === 'CP_NOT_CONFIGURED' && !e.message.includes(TDA));
  await assert.rejects(createControlPlaneClient({ baseUrl: 'http://127.0.0.1:9', env }).checkBudget('mizan'), code('CP_UNREACHABLE'));
  await assert.rejects(createControlPlaneClient({ baseUrl: 'http://127.0.0.1:9', env }).checkBudget('Bad Agent'), code('CP_BAD_AGENT'));
  assert.throws(() => createControlPlaneClient({ baseUrl: 'http://cp.example.com' }), /https/);
  assert.throws(() => createControlPlaneClient({ baseUrl: 'https://cp.example.com/internal' }), /bare origin/);
  assert.throws(() => createControlPlaneClient({ baseUrl: 'https://cp.example.com', gateway: 'td-a' }), /TD-A or TD-B/);
});

test('E-16 (PROPOSED, not in R1): session binding lookup — bound, not bound (404), another agent (403)', async () => {
  const { cp, a } = await setup();
  try {
    await assert.rejects(a.getSessionBinding('mizan', { session_key: 'agent:mizan:hook:abc' }), (e) => e.status === 404 && e.code === 'session_not_bound');
    cp.owner.bind('mizan', 'agent:mizan:hook:abc', TENANT, T1.toUpperCase());
    const b = await a.getSessionBinding('mizan', { session_key: 'agent:mizan:hook:abc' });
    assert.equal(b.task_id, T1); assert.equal(b.tenant_id, TENANT); assert.equal(b.agent_id, 'mizan');
    await assert.rejects(a.request('POST', '/sessions/binding', { agent_id: 'rawaj', session_key: 'agent:mizan:hook:abc' }, { agent: 'mizan' }), code('binding_of_another_agent'));
    await assert.rejects(a.request('POST', '/sessions/bind', { agent_id: 'mizan', session_key: 'x', tenant_id: TENANT, task_id: T1 }, { agent: 'main' }), code('owner_only'), 'gateways never write bindings');
  } finally { await cp.close(); }
});
