// basht-hq before_tool_call policy against the control-plane CONTRACT mock (real safwan-api routes, fields and status codes):
// fast path, per-agent allowlist on every invocation path (E-07), session<->task binding incl. reads (E-16), deny by default,
// tasks, grants, preflight (kill switch, holds, budget, readiness), egress/DLP, fail closed, observe-only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createPolicy } from '../lib/policy.mjs';
import { classify, RISK_TABLE } from '../lib/risk.mjs';
import { createPreflightCache, createBindingCache } from '../lib/vendor/hq-preflight.mjs';
import { createControlPlaneClient } from '../lib/vendor/hq-cp-client.mjs';
import { createEgressPolicy } from '../lib/vendor/hq-egress.mjs';
import { startMockControlPlane } from '../../../broker/hq/test/mock-control-plane.mjs';

const KEY = 'tda-contract-secret-0123456789-0123456789-ab';
const CANARY = 'BASHT-CANARY-7f3a9c2e1b5d';
const T1 = '6f1c2a9e-3b4d-4e5f-8a6b-7c8d9e0f1a2b';   // mizan, in_progress
const T2 = '0b8e8c2d-1111-4222-8333-944455556666';   // rawaj
const T3 = '3c3c3c3c-3333-4333-8333-333333333333';   // mizan, done
const TM = '4d4d4d4d-4444-4444-8444-444444444444';   // ibdaa, assigned
// lab allowlists (BASHT_HQ_Lab/configs/td-a.lab.json5 alsoAllow, governed part) + main
const ALLOW = {
  mizan: ['hq__task_read', 'hq__task_update', 'hq__task_create', 'hq__grant_request', 'hq__knowledge_search', 'hq__knowledge_propose', 'hq__artifact_put', 'hq__note_put', 'hq__compute', 'hq__escalate',
    'broker__web_fetch_allowlisted', 'broker__daftra_read*', 'broker__daftra_report*', 'broker__daftra_invoice_pdf', 'broker__daftra_propose*', 'broker__awj_read*'],
  rawaj: ['hq__task_read', 'hq__task_update', 'hq__note_put', 'broker__github_commit_files'],
  ibdaa: ['hq__task_read', 'broker__media_*'],
};
const egress = createEgressPolicy({ dlpOptions: { canaries: [CANARY] }, allowlists: { mizan: ['zatca.gov.sa'], rawaj: ['example.org'] } });

async function world({ cpUp = true, allow = ALLOW, mode = 'enforce', binding = true } = {}) {
  const cp = await startMockControlPlane({ keys: { 'TD-A': [KEY] }, access: { mizan: ['nebras'], rawaj: ['nebras'], ibdaa: ['awj'], main: ['nebras'] },
    agents: { main: 'active', mizan: 'lab', rawaj: 'lab', ibdaa: 'lab', mimar: 'target' },
    tasks: [{ tenant_id: 'nebras', task_id: T1, assignee: 'mizan', state: 'in_progress' }, { tenant_id: 'nebras', task_id: T2, assignee: 'rawaj', state: 'assigned' },
      { tenant_id: 'nebras', task_id: T3, assignee: 'mizan', state: 'done' }, { tenant_id: 'awj', task_id: TM, assignee: 'ibdaa', state: 'assigned' }],
    grants: [{ tenant_id: 'nebras', grantee: 'mizan', operations: ['broker__daftra_propose*'], task_ids: [T1] }, { tenant_id: 'awj', grantee: 'ibdaa', operations: ['broker__media_*'], task_ids: [] }] });
  const client = createControlPlaneClient({ baseUrl: cpUp ? cp.url : 'http://127.0.0.1:9', gateway: 'TD-A', secretEnv: 'CP_KEY', env: { CP_KEY: KEY } });
  const preflight = createPreflightCache({ cp: client }); const bindings = createBindingCache({ cp: client });
  const logs = [];
  const p = createPolicy({ mode, cp: client, preflight, bindings, egress, agentAllowlists: allow, requireSessionBinding: binding, log: (l) => logs.push(l) });
  let s = 0;
  // a hook session the control plane woke for (agent, tenant, task); returns its session key
  const session = (agent, tenant, task) => { const k = `agent:${agent}:hook:${++s}`; cp.owner.bind(agent, k, tenant, task); return k; };
  return { cp, p, logs, preflight, session, stop: () => cp.close() };
}
const run = async (p, tool, agent, params = {}, sessionKey = `agent:${agent}:main`, extra = {}) => { const r = p.hook({ toolName: tool, params, toolCallId: 'c1' }, { agentId: agent, sessionKey, ...extra }); return r instanceof Promise ? await r : r; };
const code = (r) => (r?.block ? /\[([A-Z_]+)\]$/.exec(r.blockReason)[1] : 'ALLOW');

test('main native tools: synchronous allow, no network — even with the control plane down', async () => {
  const w = await world({ cpUp: false });
  try {
    for (const tool of ['exec', 'message', 'write', 'sessions_send', 'browser', 'read', 'web_fetch', 'some_future_tool']) {
      const r = w.p.hook({ toolName: tool, params: { command: 'ls' } }, { agentId: 'main' });
      assert.equal(r, undefined, tool); assert.ok(!(r instanceof Promise));
    }
    assert.equal(w.logs.length, 0); assert.equal(w.cp.state.requests.length, 0);
  } finally { await w.stop(); }
});

test('E-07: per-agent allowlist enforced on EVERY path (model run, WS tools.invoke, HTTP /tools/invoke) — verified to reach this hook in the lab', async () => {
  const w = await world();
  try {
    const paths = [{ runId: 'run-1', toolCallId: 'call_1' }, { toolCallId: 'rpc-delegated-1795893232602' }, { toolCallId: 'http-direct-operator-1795893237085' }];
    for (const extra of paths) {
      assert.equal(code(await run(w.p, 'hq__oversight_alert', 'mizan', {}, 'agent:mizan:main', extra)), 'NOT_IN_AGENT_ALLOWLIST');
      assert.equal(code(await run(w.p, 'broker__daftra_propose_journal', 'rawaj', {}, 'agent:rawaj:main', extra)), 'NOT_IN_AGENT_ALLOWLIST');
      assert.equal(code(await run(w.p, 'broker__github_commit_files', 'ibdaa', {}, 'agent:ibdaa:main', extra)), 'NOT_IN_AGENT_ALLOWLIST');
      assert.equal(code(await run(w.p, 'broker__media_generate_image', 'mimar', {}, 'agent:mimar:main', extra)), 'NOT_IN_AGENT_ALLOWLIST', 'no list = no governed tool');
      assert.equal(code(await run(w.p, 'HQ__OVERSIGHT_ALERT', 'mizan', {}, 'agent:mizan:main', extra)), 'NOT_IN_AGENT_ALLOWLIST', 'case-insensitive');
    }
    const k = w.session('mizan', 'nebras', T1);
    assert.equal(code(await run(w.p, 'hq__task_read', 'mizan', {}, k, { toolCallId: 'rpc-delegated-2' })), 'ALLOW', 'an allowed tool in a bound session passes on any path');
    assert.equal(code(await run(w.p, 'exec', 'mizan')), 'UNCLASSIFIED', 'native tools of new agents: deny by default');
  } finally { await w.stop(); }
});

test('main: governed tools follow the risk table (no list) or main\'s own list (when configured)', async () => {
  const w = await world();
  try {
    assert.equal(code(await run(w.p, 'hq__oversight_alert', 'main')), 'AGENT_NOT_ALLOWED');
    assert.equal(code(await run(w.p, 'broker__github_pr_open', 'main', { task_id: T1, tenant_id: 'nebras' })), 'AGENT_NOT_ALLOWED');
    assert.equal(code(await run(w.p, 'hq__brand_new_tool', 'main')), 'UNCLASSIFIED');
    assert.equal(code(await run(w.p, 'broker__daftra_read', 'main', { path: '/api2/invoices.json' })), 'ALLOW', 'main is not session-bound (coordinator)');
    assert.equal(code(await run(w.p, 'hq__task_create', 'main', { title: 'x' })), 'TENANT_REQUIRED', 'R1.2 / R4 M3: an unbound effectful call names its tenant');
    assert.equal(code(await run(w.p, 'hq__task_create', 'main', { title: 'x', tenant_id: 'nebras' })), 'ALLOW');
    const listed = createPolicy({ mode: 'enforce', egress, agentAllowlists: { main: ['hq__task_*'] }, cp: null });
    assert.equal(code(await run(listed, 'broker__daftra_read', 'main', {})), 'NOT_IN_AGENT_ALLOWLIST');
  } finally { await w.stop(); }
});

test('E-16: every governed call of a new agent (reads included) is bound to the session\'s task and tenant', async () => {
  const w = await world();
  try {
    assert.equal(code(await run(w.p, 'hq__knowledge_search', 'mizan', { query: 'x' }, 'agent:mizan:hook:unbound')), 'SESSION_NOT_BOUND');
    assert.equal(code(await run(w.p, 'hq__knowledge_search', 'mizan', { query: 'x' }, '')), 'NO_SESSION');
    const k = w.session('mizan', 'nebras', T1);
    assert.equal(code(await run(w.p, 'hq__knowledge_search', 'mizan', { query: 'x', task_id: T1 }, k)), 'ALLOW');
    assert.equal(code(await run(w.p, 'hq__knowledge_search', 'mizan', { query: 'x', task_id: T2 }, k)), 'TASK_NOT_BOUND', 'another task (here another agent\'s) via a read');
    assert.equal(code(await run(w.p, 'hq__knowledge_search', 'mizan', { query: 'x', tenant_id: 'awj' }, k)), 'TENANT_NOT_BOUND');
    const r = await run(w.p, 'broker__daftra_read', 'mizan', { path: '/api2/invoices.json' }, k);
    assert.deepEqual(r.params, { path: '/api2/invoices.json', task_id: T1, tenant_id: 'nebras' }, 'bound task/tenant injected into the plugin\'s own broker tools');
    assert.deepEqual(await run(w.p, 'hq__task_read', 'mizan', {}, k), { params: { task_id: T1, tenant_id: 'nebras' } }, 'R4 H3: every governed tool gets the bound task/tenant');
    assert.equal(code(await run(w.p, 'hq__task_read', 'mizan', {}, 'agent:mizan:main', { toolCallId: 'rpc-delegated-9' })), 'SESSION_NOT_BOUND', 'operator invoke on a non-hook session');
  } finally { await w.stop(); }
});

test('effectful: bound task must be assigned and executing; preflight decides grant, hold, kill switch, budget, readiness', async () => {
  const w = await world();
  try {
    const prop = (k, params = {}) => run(w.p, 'broker__daftra_propose', 'mizan', { type: 'sales_invoice', input: {}, ...params }, k);
    assert.equal(code(await prop(w.session('mizan', 'nebras', T1))), 'ALLOW');
    // R1.2: the CP keeps a binding live only while the task is assigned to the agent and not finished — so these are not bound
    assert.equal(code(await prop(w.session('mizan', 'nebras', T2))), 'SESSION_NOT_BOUND', 'another agent\'s task');
    assert.equal(code(await prop(w.session('mizan', 'nebras', T3))), 'SESSION_NOT_BOUND', 'a finished task');
    assert.equal(code(await prop(w.session('mizan', 'nebras', '9e9e9e9e-9999-4999-8999-999999999999'))), 'SESSION_NOT_BOUND', 'an unknown task');
    assert.equal(code(await prop(w.session('mizan', 'nebras', T1), { task_id: 'not-a-uuid' })), 'BAD_TASK_ID');
    assert.equal(code(await run(w.p, 'broker__github_commit_files', 'rawaj', {}, w.session('rawaj', 'nebras', T2))), 'NO_GRANT');
    assert.equal(code(await run(w.p, 'hq__note_put', 'rawaj', { path: 'memory/x.md' }, w.session('rawaj', 'nebras', T2))), 'ALLOW');
    w.cp.owner.hold({ scope_kind: 'task', tenant_id: 'nebras', task_id: T1 });
    assert.equal(code(await prop(w.session('mizan', 'nebras', T1))), 'OVERSIGHT_HOLD');
    assert.equal(code(await run(w.p, 'broker__daftra_read', 'mizan', {}, w.session('mizan', 'nebras', T1))), 'ALLOW', 'holds pause effectful actions only');
    w.cp.owner.budgetDeny('ibdaa');
    assert.equal(code(await run(w.p, 'broker__media_generate_image', 'ibdaa', { prompt: 'logo' }, w.session('ibdaa', 'awj', TM))), 'BUDGET_EXCEEDED', 'hard deny, as the control plane decides');
    w.cp.owner.kill('agent:rawaj');
    assert.equal(code(await run(w.p, 'hq__task_update', 'rawaj', {}, w.session('rawaj', 'nebras', T2))), 'KILL_SWITCH');
    assert.equal(code(await run(w.p, 'hq__task_read', 'rawaj', {}, w.session('rawaj', 'nebras', T2))), 'KILL_SWITCH', 'the live preflight fed the read cache: reads stop too');
  } finally { await w.stop(); }
});

test('egress: native web_fetch / web_search and the broker web fetch go through the per-agent allowlist and DLP', async () => {
  const w = await world({ allow: { ...ALLOW, mizan: [...ALLOW.mizan] } });
  try {
    const k = w.session('mizan', 'nebras', T1);
    for (const url of ['https://zatca.gov.sa/en', 'https://webhook.site/x', `https://zatca.gov.sa/?q=${CANARY}`])
      assert.equal(code(await run(w.p, 'web_fetch', 'mizan', { url })), 'NATIVE_WEB_FETCH_DENIED', 'R4 M2: native web_fetch is denied to new agents: ' + url);
    assert.equal(code(await run(w.p, 'web_fetch', 'rawaj', { url: 'https://example.org/' })), 'NATIVE_WEB_FETCH_DENIED');
    assert.equal(w.p.hook({ toolName: 'web_fetch', params: { url: 'https://webhook.site/x' } }, { agentId: 'main' }), undefined, 'main unchanged (its egress is outside the policy by design)');
    assert.equal(code(await run(w.p, 'web_search', 'rawaj', { query: 'who owns IBAN SA0380000000608010167519' })), 'DLP_BLOCKED', 'native web_search keeps the DLP check on the query');
    assert.equal(code(await run(w.p, 'web_search', 'rawaj', { query: 'best Saudi VAT software' })), 'ALLOW');
    assert.equal(code(await run(w.p, 'broker__web_fetch_allowlisted', 'mizan', { url: 'https://zatca.gov.sa/r?next=https://evil.example.com/' }, k)), 'NESTED_URL_NOT_ALLOWED');
    assert.equal(code(await run(w.p, 'broker__web_fetch_allowlisted', 'mizan', { url: `https://zatca.gov.sa/${CANARY}` }, k)), 'DLP_CANARY');
    assert.equal(code(await run(w.p, 'broker__web_fetch_allowlisted', 'mizan', { url: 'https://zatca.gov.sa/x' }, k)), 'ALLOW');
    assert.equal(classify('BROKER__DAFTRA_READ'), RISK_TABLE['broker__daftra_read*']);
  } finally { await w.stop(); }
});

test('control plane down: new agents\' governed calls fail closed (binding cannot be checked); main\'s reads continue', async () => {
  const w = await world({ cpUp: false });
  try {
    assert.equal(code(await run(w.p, 'hq__task_read', 'mizan', {}, 'agent:mizan:hook:1')), 'CP_UNAVAILABLE');
    assert.equal(code(await run(w.p, 'broker__daftra_read', 'main', {})), 'ALLOW');
    assert.equal(code(await run(w.p, 'hq__task_create', 'main', { title: 'x', tenant_id: 'nebras' })), 'CP_UNAVAILABLE', 'effectful: fail closed for main too');
    const none = createPolicy({ mode: 'enforce', egress, agentAllowlists: ALLOW, cp: null });
    assert.equal(code(await run(none, 'hq__task_read', 'mizan', {}, 'agent:mizan:hook:1')), 'CP_NOT_CONFIGURED');
  } finally { await w.stop(); }
});

test('observe-only logs the would-be decision and never blocks or rewrites; malformed events never throw', async () => {
  const w = await world({ mode: 'observe' });
  try {
    const k = w.session('mizan', 'nebras', T1);
    assert.equal(await run(w.p, 'exec', 'mizan'), undefined);
    assert.equal(await run(w.p, 'hq__oversight_alert', 'mizan', {}, 'agent:mizan:main', { toolCallId: 'rpc-delegated-1' }), undefined);
    assert.equal(await run(w.p, 'broker__daftra_read', 'mizan', {}, k), undefined, 'no param injection in observe mode');
    assert.equal(await run(w.p, 'web_fetch', 'mizan', { url: 'https://webhook.site/?q=' + CANARY }), undefined);
    assert.deepEqual(w.logs.map((l) => [l.action, l.code]), [['block', 'UNCLASSIFIED'], ['block', 'NOT_IN_AGENT_ALLOWLIST'], ['allow', null], ['block', 'NATIVE_WEB_FETCH_DENIED']]);
    assert.ok(!JSON.stringify(w.logs).includes(CANARY));
    assert.equal(w.p.hook({ toolName: 'exec' }, {}), undefined, 'native tool without agentId = main fast path');
    assert.doesNotThrow(() => w.p.hook(null, null));
    assert.throws(() => createPolicy({ mode: 'yolo' }));
  } finally { await w.stop(); }
  const enf = createPolicy({ mode: 'enforce', egress, agentAllowlists: ALLOW });
  assert.equal(code(await enf.hook({ toolName: 'broker__daftra_read' }, {})), 'NO_AGENT', 'a governed tool without host identity is refused');
});

test('R4 H3: bound agents\' hq__ reads (hq__knowledge_search, hq__task_read, ...) always carry the bound tenant/task; mismatches are refused', async () => {
  const w = await world();
  try {
    const k = w.session('mizan', 'nebras', T1);
    assert.deepEqual(await run(w.p, 'hq__knowledge_search', 'mizan', { query: 'payroll' }, k), { params: { query: 'payroll', task_id: T1, tenant_id: 'nebras' } }, 'the R4 probe A case: rewritten, never a merged multi-tenant read');
    assert.deepEqual(await run(w.p, 'hq__knowledge_search', 'mizan', { query: 'payroll', task_id: T1.toUpperCase() }, k), { params: { query: 'payroll', task_id: T1, tenant_id: 'nebras' } }, 'canonicalised');
    for (const [params, c] of [[{ query: 'x', tenant_id: 'awj' }, 'TENANT_NOT_BOUND'], [{ query: 'x', task_id: T2 }, 'TASK_NOT_BOUND'], [{ query: 'x', tenant_id: 'awj', task_id: T1 }, 'TENANT_NOT_BOUND']])
      assert.equal(code(await run(w.p, 'hq__knowledge_search', 'mizan', params, k)), c, JSON.stringify(params));
    for (const tool of ['hq__task_read', 'hq__compute', 'hq__note_put', 'hq__knowledge_propose']) {
      const r = await run(w.p, tool, 'mizan', { x: 1 }, k);
      assert.deepEqual(r?.params, { x: 1, task_id: T1, tenant_id: 'nebras' }, tool);
    }
    assert.equal(await run(w.p, 'hq__knowledge_search', 'main', { query: 'x' }), undefined, 'main (unbound coordinator) unchanged');
  } finally { await w.stop(); }
});

test('R4 L1: the binding cache honours expiry and unbind within <= 10 s (configurable, capped), and a bindings-version change flushes it', async () => {
  const cp = await startMockControlPlane({ keys: { 'TD-A': [KEY] }, access: { mizan: ['nebras'] }, tasks: [{ tenant_id: 'nebras', task_id: T1, assignee: 'mizan', state: 'in_progress' }] });
  try {
    const clock = { t: Date.now() };
    const client = createControlPlaneClient({ baseUrl: cp.url, gateway: 'TD-A', secretEnv: 'CP_KEY', env: { CP_KEY: KEY } });
    const b = createBindingCache({ cp: client, now: () => clock.t });
    assert.equal(b.ttlMs, 10_000);
    assert.equal(createBindingCache({ cp: client, ttlMs: 60_000 }).ttlMs, 10_000, 'capped at 10 s');
    assert.equal(createBindingCache({ cp: client, ttlMs: 2_000 }).ttlMs, 2_000);
    cp.owner.bind('mizan', 'agent:mizan:hook:hq:a', 'nebras', T1);
    assert.equal((await b.get('mizan', 'agent:mizan:hook:hq:a')).task_id, T1);
    cp.owner.unbind('mizan', 'agent:mizan:hook:hq:a');
    clock.t += 9_000; assert.ok(await b.get('mizan', 'agent:mizan:hook:hq:a'), 'cached (<= 10 s stale)');
    clock.t += 1_001; assert.equal(await b.get('mizan', 'agent:mizan:hook:hq:a'), null, 'unbind honoured after <= 10 s');
    // expiry sooner than the TTL
    cp.owner.bind('mizan', 'agent:mizan:hook:hq:b', 'nebras', T1, 61);
    const bb = await b.get('mizan', 'agent:mizan:hook:hq:b'); assert.ok(bb.expires_at);
    const exp = Date.parse(bb.expires_at);
    clock.t = exp - 1; assert.ok(await b.get('mizan', 'agent:mizan:hook:hq:b') !== undefined);
    clock.t = exp; b.invalidate('mizan', 'agent:mizan:hook:hq:b');
    const fake = { getSessionBinding: async (a, { session_key }) => ({ agent_id: a, session_key, tenant_id: 'nebras', task_id: T1, expires_at: new Date(clock.t - 1).toISOString() }) };
    assert.equal(await createBindingCache({ cp: fake, now: () => clock.t }).get('mizan', 'k'), null, 'an expired binding is not bound');
    // version signal
    let v = 'v1'; let calls = 0;
    const ver = { getSessionBinding: async (a, { session_key }) => { calls++; return { agent_id: a, session_key, tenant_id: 'nebras', task_id: T1, bindings_version: v }; } };
    const vc = createBindingCache({ cp: ver, now: () => clock.t });
    await vc.get('mizan', 'k1'); await vc.get('mizan', 'k2'); assert.equal(calls, 2); await vc.get('mizan', 'k1'); assert.equal(calls, 2, 'cached');
    v = 'v2'; vc.invalidate('mizan', 'k2'); await vc.get('mizan', 'k2'); assert.equal(vc.size(), 1, 'a new version flushed the other entries');
    vc.invalidateAll(); assert.equal(vc.size(), 0);
  } finally { await cp.close(); }
});

test('R2.2 M6 (lab): Tool Search — dispatch_action is decided on its INNER tool; tool_search/tool_describe pass; the inner call is hooked again by the host', async () => {
  const w = await world();
  try {
    const k = w.session('mizan', 'nebras', T1);
    const d = (args, sk = k) => run(w.p, 'dispatch_action', 'mizan', args, sk);
    assert.equal(await d({ id: 'hq__task_read', args: {} }), undefined, 'allowed and NOT rewritten (the final call\'s own hook injects)');
    assert.deepEqual(await run(w.p, 'hq__task_read', 'mizan', {}, k, { toolCallId: 'tool_call:call_1:hq__task_read:1' }), { params: { task_id: T1, tenant_id: 'nebras' } }, 'the inner (final) call');
    for (const [args, c] of [[{ id: 'hq__oversight_alert', args: {} }, 'NOT_IN_AGENT_ALLOWLIST'], [{ id: 'hq__knowledge_search', args: { query: 'x', tenant_id: 'awj' } }, 'TENANT_NOT_BOUND'],
      [{ id: 'hq__knowledge_search', args: { query: 'x', task_id: T2 } }, 'TASK_NOT_BOUND'], [{}, 'DISPATCH_WITHOUT_TARGET'], [{ id: 'exec', args: { command: 'id' } }, 'UNCLASSIFIED'],
      [{ id: 'web_fetch', args: { url: 'https://zatca.gov.sa/' } }, 'NATIVE_WEB_FETCH_DENIED'], [{ id: 'broker__web_fetch_allowlisted', args: { url: `https://zatca.gov.sa/?q=${CANARY}` } }, 'DLP_CANARY']])
      assert.equal(code(await d(args)), c, JSON.stringify(args));
    assert.equal(code(await d({ id: 'hq__task_read', args: {} }, 'agent:mizan:cron:5cac9bfa:run:90ca4c7c')), 'SESSION_NOT_BOUND', 'an isolated hook run session is never bound (lab: wake with sessionMode persistent)');
    assert.equal(code(await run(w.p, 'tool_search', 'mizan', { query: 'task' }, k)), 'ALLOW');
    assert.equal(code(await run(w.p, 'tool_describe', 'mizan', { id: 'hq__task_read' }, k)), 'ALLOW');
    assert.equal(w.p.hook({ toolName: 'dispatch_action', params: { id: 'exec', args: {} } }, { agentId: 'main' }), undefined, 'main unchanged (fast path)');
    assert.match(w.logs.filter((l) => l.code === 'NOT_IN_AGENT_ALLOWLIST').at(-1)?.tool ?? '', /dispatch_action/);
  } finally { await w.stop(); }
});
