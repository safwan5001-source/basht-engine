// basht-hq before_tool_call policy (C7 §3.1 revised): fast path, deny by default, tasks, grants, kill switch, holds, budget,
// staleness, observe-only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createPolicy } from '../lib/policy.mjs';
import { classify, RISK_TABLE } from '../lib/risk.mjs';
import { createControlsCache } from '../lib/vendor/hq-controls.mjs';
import { createEgressPolicy } from '../lib/vendor/hq-egress.mjs';

const CANARY = 'BASHT-CANARY-7f3a9c2e1b5d';
function fakeCp({ tasks = {}, grants = new Set(), budgetExceeded = new Set(), down = false } = {}) {
  const calls = [];
  const guard = (name) => { calls.push(name); if (down) return Promise.reject(Object.assign(new Error('x'), { code: 'CP_TIMEOUT' })); return null; };
  return {
    calls,
    getTask: async (id) => guard('getTask') ?? tasks[id] ?? null,
    checkGrant: async (q) => guard('checkGrant') ?? { active: grants.has(`${q.agent_id}|${q.task_id}|${q.tool}`) },
    getBudget: async (a) => guard('getBudget') ?? { exceeded: budgetExceeded.has(a) },
  };
}
function controls(snapshot = {}, { fresh = true } = {}) {
  const clock = { t: 0 };
  const c = createControlsCache({ requireSignature: false, staleAfterMs: 1000, now: () => clock.t });
  if (fresh) c.applyPush({ version: 1, issued_at: '2026-11-28T00:00:00Z', kill: [], holds: [], ...snapshot });
  return c;
}
const egress = createEgressPolicy({ dlpOptions: { canaries: [CANARY] }, allowlists: { mizan: ['zatca.gov.sa'], mimar: ['github.com'] } });
const TASKS = { t1: { task_id: 't1', tenant_id: 'nebras', assignee: 'mizan', state: 'in_progress' }, t2: { task_id: 't2', tenant_id: 'nebras', assignee: 'rawaj', state: 'assigned' },
  t3: { task_id: 't3', tenant_id: 'nebras', assignee: 'mizan', state: 'done' }, tm: { task_id: 'tm', tenant_id: 'awj', assignee: 'ibdaa', state: 'assigned' } };
const mk = (o = {}) => { const logs = []; const cp = o.cp ?? fakeCp({ tasks: TASKS, grants: new Set(['mizan|t1|broker__daftra_propose', 'ibdaa|tm|broker__media_generate_image']), budgetExceeded: new Set(['ibdaa']) });
  return { cp, logs, p: createPolicy({ mode: 'enforce', cp, controls: o.controls ?? controls(), egress, log: (l) => logs.push(l), ...o.opts }) }; };
const ev = (toolName, params = {}) => ({ toolName, params, runId: 'r1', toolCallId: 'c1' });
const ctx = (agentId) => ({ agentId, runId: 'r1', sessionKey: `agent:${agentId}:x` });
const run = async (p, tool, agent, params) => { const r = p.hook(ev(tool, params), ctx(agent)); return r instanceof Promise ? await r : r; };
const code = (r) => (r?.block ? /\[([A-Z_]+)\]$/.exec(r.blockReason)[1] : 'ALLOW');

test('main native tools: synchronous allow, no network, no cache — even with stale controls, a global kill or a dead control plane', () => {
  const cp = fakeCp({ down: true });
  for (const c of [controls({}, { fresh: false }), controls({ kill: [{ scope: '*', active: true }] })]) {
    const { p, logs } = mk({ cp, controls: c });
    for (const tool of ['exec', 'message', 'write', 'sessions_send', 'browser', 'read', 'web_fetch', 'some_future_tool']) {
      const r = p.hook(ev(tool, { command: 'ls' }), ctx('main'));
      assert.equal(r, undefined, tool); assert.ok(!(r instanceof Promise));
    }
    assert.equal(logs.length, 0, 'fast path does not even log');
  }
  assert.equal(cp.calls.length, 0);
});

test('hq__/broker__ tools are governed for main too (C10 #3)', async () => {
  const { p } = mk();
  assert.equal(code(await run(p, 'hq__oversight_alert', 'main', { severity: 'high' })), 'AGENT_NOT_ALLOWED');
  assert.equal(code(await run(p, 'hq__audit_read', 'main')), 'AGENT_NOT_ALLOWED');
  assert.equal(code(await run(p, 'broker__github_pr_open', 'main', { task_id: 't1' })), 'AGENT_NOT_ALLOWED');
  assert.equal(code(await run(p, 'broker__media_generate_image', 'main', { task_id: 't1' })), 'AGENT_NOT_ALLOWED');
  assert.equal(code(await run(p, 'hq__brand_new_tool', 'main')), 'UNCLASSIFIED');
  assert.equal(code(await run(p, 'broker__daftra_read', 'main', { path: '/api2/invoices.json' })), 'ALLOW');
  assert.equal(code(await run(p, 'hq__task_create', 'main', { title: 'x' })), 'ALLOW');
  assert.equal(code(await run(p, 'broker__web_fetch_allowlisted', 'main', { url: 'https://zatca.gov.sa/' })), 'HOST_NOT_ALLOWED', 'main has no web allowlist');
});

test('new agents: deny by default for unclassified tools; reads pass', async () => {
  const { p } = mk();
  for (const t of ['exec', 'process', 'message', 'write', 'edit', 'apply_patch', 'sessions_send', 'sessions_spawn', 'gateway', 'browser', 'nodes', 'cron', 'image_generate'])
    assert.equal(code(await run(p, t, 'mizan')), 'UNCLASSIFIED', t);
  for (const t of ['read', 'memory_search', 'pdf', 'hq__task_read', 'hq__knowledge_search', 'broker__daftra_read_invoices', 'broker__railway_read_status'])
    assert.equal(code(await run(p, t, 'mizan', { task_id: 't1' })), 'ALLOW', t);
  assert.equal(classify('BROKER__DAFTRA_READ'), RISK_TABLE['broker__daftra_read*']);
});

test('egress: native web_fetch / web_search and broker web fetch go through the per-agent allowlist and DLP', async () => {
  const { p } = mk();
  assert.equal(code(await run(p, 'web_fetch', 'mizan', { url: 'https://zatca.gov.sa/en' })), 'ALLOW');
  assert.equal(code(await run(p, 'web_fetch', 'mizan', { url: 'https://webhook.site/x' })), 'HOST_NOT_ALLOWED');
  assert.equal(code(await run(p, 'web_fetch', 'mizan', { url: `https://zatca.gov.sa/?q=${CANARY}` })), 'DLP_CANARY');
  assert.equal(code(await run(p, 'web_fetch', 'rawaj', { url: 'https://zatca.gov.sa/' })), 'HOST_NOT_ALLOWED');
  assert.equal(code(await run(p, 'web_fetch', 'mizan', {})), 'EGRESS_PARAM_MISSING');
  assert.equal(code(await run(p, 'web_search', 'rawaj', { query: 'vat registration steps' })), 'ALLOW');
  assert.equal(code(await run(p, 'web_search', 'rawaj', { query: 'who owns IBAN SA0380000000608010167519' })), 'DLP_BLOCKED');
  assert.equal(code(await run(p, 'broker__web_fetch_allowlisted', 'mizan', { url: `https://zatca.gov.sa/${CANARY}` })), 'DLP_CANARY');
});

test('effectful tools need a task assigned to the agent, an active task state and an active grant', async () => {
  const { p } = mk();
  const prop = (agent, params) => run(p, 'broker__daftra_propose', agent, { type: 'sales_invoice', input: {}, ...params });
  assert.equal(code(await prop('mizan', {})), 'TASK_REQUIRED');
  assert.equal(code(await prop('mizan', { task_id: 'nope' })), 'TASK_NOT_FOUND');
  assert.equal(code(await prop('mizan', { task_id: 't2' })), 'TASK_MISMATCH');
  assert.equal(code(await prop('mizan', { task_id: 't3' })), 'TASK_NOT_ACTIVE');
  assert.equal(code(await prop('mizan', { task_id: 'bad id!' })), 'BAD_TASK_ID');
  assert.equal(code(await prop('mizan', { task_id: 't1' })), 'ALLOW');
  assert.equal(code(await run(p, 'broker__github_commit_files', 'rawaj', { task_id: 't2' })), 'NO_GRANT');
  assert.equal(code(await run(p, 'hq__note_put', 'mizan', { path: 'memory/x.md' })), 'ALLOW', 'internal note: no task needed');
  assert.equal(code(await run(p, 'hq__task_update', 'mizan', {})), 'TASK_REQUIRED');
});

test('control-plane failure fails closed for effectful tools only', async () => {
  const { p } = mk({ cp: fakeCp({ down: true }) });
  assert.equal(code(await run(p, 'broker__daftra_propose', 'mizan', { task_id: 't1' })), 'CP_UNAVAILABLE');
  assert.equal(code(await run(p, 'hq__task_read', 'mizan', { task_id: 't1' })), 'ALLOW');
  const none = createPolicy({ mode: 'enforce', cp: null, controls: controls(), egress });
  assert.equal(code(await run(none, 'broker__daftra_propose', 'mizan', { task_id: 't1' })), 'CP_NOT_CONFIGURED');
});

test('budget: a cost tool over budget passes with hq_over_budget (broker asks for approval) instead of being blocked', async () => {
  const { p } = mk();
  const r = await run(p, 'broker__media_generate_image', 'ibdaa', { task_id: 'tm', prompt: 'logo' });
  assert.equal(r.block, undefined); assert.equal(r.params.hq_over_budget, true); assert.equal(r.params.prompt, 'logo');
});

test('kill switch: a killed new agent loses every tool (reads too); tenant kill is applied from the task', async () => {
  const { p } = mk({ controls: controls({ kill: [{ scope: 'agent:mizan', active: true }, { scope: 'tenant:awj', active: true }] }) });
  assert.equal(code(await run(p, 'read', 'mizan')), 'KILL_SWITCH');
  assert.equal(code(await run(p, 'hq__task_read', 'mizan')), 'KILL_SWITCH');
  assert.equal(code(await run(p, 'read', 'rawaj')), 'ALLOW');
  assert.equal(code(await run(p, 'broker__media_generate_image', 'ibdaa', { task_id: 'tm' })), 'KILL_SWITCH', 'task tm belongs to tenant awj');
  const g = mk({ controls: controls({ kill: [{ scope: '*', active: true }] }) }).p;
  assert.equal(code(await run(g, 'broker__daftra_read', 'main')), 'KILL_SWITCH', 'global kill reaches main\'s governed tools');
});

test('oversight holds block effectful actions only (task / agent / tenant scope); holders gain nothing', async () => {
  const c = controls({ holds: [{ hold_id: 'h1', scope: 'task', id: 't1', active: true, action: 'run', tool: 'exec' }, { hold_id: 'h2', scope: 'agent', id: 'rawaj', active: true }, { hold_id: 'h3', scope: 'tenant', id: 'awj', active: true }] });
  const { p } = mk({ controls: c });
  assert.equal(code(await run(p, 'broker__daftra_propose', 'mizan', { task_id: 't1' })), 'OVERSIGHT_HOLD');
  assert.equal(code(await run(p, 'broker__daftra_read', 'mizan', { task_id: 't1' })), 'ALLOW', 'reads continue');
  assert.equal(code(await run(p, 'hq__task_update', 'rawaj', { task_id: 't2' })), 'OVERSIGHT_HOLD');
  assert.equal(code(await run(p, 'read', 'rawaj')), 'ALLOW');
  assert.equal(code(await run(p, 'broker__media_generate_image', 'ibdaa', { task_id: 'tm' })), 'OVERSIGHT_HOLD', 'tenant hold via the task');
  assert.equal(code(await run(p, 'exec', 'miyar')), 'UNCLASSIFIED', 'a hold never grants a tool');
});

test('stale controls block effectful tools of new agents only', async () => {
  const { p } = mk({ controls: controls({}, { fresh: false }) });
  assert.equal(code(await run(p, 'broker__daftra_propose', 'mizan', { task_id: 't1' })), 'CONTROLS_STALE');
  assert.equal(code(await run(p, 'hq__note_put', 'mizan')), 'CONTROLS_STALE');
  assert.equal(code(await run(p, 'read', 'mizan')), 'ALLOW');
  assert.equal(code(await run(p, 'hq__task_create', 'main', { title: 'x' })), 'ALLOW', 'main is not blocked by staleness');
});

test('observe-only mode logs the would-be decision and never blocks or rewrites', async () => {
  const logs = [];
  const p = createPolicy({ mode: 'observe', cp: fakeCp({ tasks: TASKS }), controls: controls({}, { fresh: false }), egress, log: (l) => logs.push(l) });
  assert.equal(await run(p, 'exec', 'mizan'), undefined);
  assert.equal(await run(p, 'broker__daftra_propose', 'mizan', { task_id: 't1' }), undefined);
  assert.equal(await run(p, 'web_fetch', 'mizan', { url: 'https://webhook.site/?q=' + CANARY }), undefined);
  assert.deepEqual(logs.map((l) => [l.action, l.code]), [['block', 'UNCLASSIFIED'], ['block', 'CONTROLS_STALE'], ['block', 'DLP_CANARY']]);
  assert.ok(logs.every((l) => l.mode === 'observe' && typeof l.ms === 'number'));
  assert.ok(!JSON.stringify(logs).includes(CANARY), 'decision logs carry no URL/params');
});

test('missing agent identity and malformed events never throw', async () => {
  const { p } = mk();
  assert.equal(p.hook(ev('exec'), {}), undefined, 'native tool without agentId = main fast path (legacy harness)');
  assert.equal(code(await p.hook(ev('broker__daftra_read'), {})), 'NO_AGENT');
  const strict = createPolicy({ mode: 'enforce', missingAgentId: 'block', controls: controls(), egress });
  assert.equal(code(strict.hook(ev('exec'), {})), 'NO_AGENT');
  assert.doesNotThrow(() => p.hook(null, null));
  assert.doesNotThrow(() => p.hook({ toolName: 'hq__task_update', params: null }, { agentId: 'mizan' }));
  assert.throws(() => createPolicy({ mode: 'yolo' }));
});
