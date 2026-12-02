// basht-hq P2 (track I): native web_search denial + broker__web_search hook checks, temporary egress grants in the hook,
// hq__egress_request, the before_agent_run guard (hook-only sessions for new agents + budget precheck, main observe-only),
// the llm_output usage meter, and the memory guard (dreaming artifacts quarantined in NEW agents' workspaces, never main).
// Against the control-plane CONTRACT mock (broker/hq/test/mock-control-plane.mjs, P2 routes marked PROPOSED there).
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, rm, writeFile, readFile, readdir, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { registerBashtHq } from '../lib/plugin.mjs';
import { createRunGuard } from '../lib/run-guard.mjs';
import { createUsageMeter } from '../lib/usage-meter.mjs';
import { createMemoryGuard, findMemoryArtifacts, newAgentWorkspacesFromConfig } from '../lib/memory-guard.mjs';
import { makeCpTool, CP_TOOLS, normaliseDomain } from '../lib/cp-tools.mjs';
import { makeBrokerTool, BROKER_TOOLS } from '../lib/broker-tools.mjs';
import { createControlPlaneClient } from '../lib/vendor/hq-cp-client.mjs';
import { createEgressPolicy } from '../lib/vendor/hq-egress.mjs';
import { startMockControlPlane } from '../../../broker/hq/test/mock-control-plane.mjs';

const KEY = 'tda-contract-secret-0123456789-0123456789-ab';
const CANARY = 'BASHT-CANARY-7f3a9c2e1b5d';
const T1 = '6f1c2a9e-3b4d-4e5f-8a6b-7c8d9e0f1a2b';
const T3 = '1c9f9d3e-2222-4333-8444-a55566667777';
const HOOK = (a, t = T1) => `agent:${a}:hook:hq:${t.slice(0, 8)}`;

function fakeApi(pluginConfig, config = {}) {
  const hooks = {}; const tools = []; const logs = [];
  return { hooks, tools, logs, api: { id: 'basht-hq', pluginConfig, config, logger: { info: (l) => logs.push(l), warn: (l) => logs.push(l) },
    on: (name, h, opts) => { (hooks[name] ??= []).push({ h, opts }); }, registerTool: (factory, opts) => tools.push({ factory, opts }) } };
}
async function cpWorld() {
  const mock = await startMockControlPlane({ keys: { 'TD-A': [KEY] }, access: { mizan: ['nebras'], rawaj: ['nebras'], main: ['nebras'] },
    tasks: [{ tenant_id: 'nebras', task_id: T1, assignee: 'mizan', state: 'in_progress' }, { tenant_id: 'nebras', task_id: T3, assignee: 'rawaj', state: 'in_progress' }] });
  mock.owner.bind('mizan', HOOK('mizan'), 'nebras', T1); mock.owner.bind('rawaj', HOOK('rawaj', T3), 'nebras', T3);
  return mock;
}
const ALLOW = { mizan: ['broker__web_fetch', 'broker__web_search', 'broker__daftra_*', 'hq__egress_request'], rawaj: ['broker__web_fetch', 'broker__web_search', 'hq__egress_request'] };
const tick = (ms = 15) => new Promise((r) => setTimeout(r, ms));

test('P2 egress in the hook: native web_search denied to new agents once the broker is configured (auto), broker__web_search query DLP, main untouched', async () => {
  const mock = await cpWorld();
  try {
    const reg = (cfg) => { const f = fakeApi({ controlPlaneUrl: mock.url, cpSecretEnv: 'HQ_CP_KEY', agentAllowlists: ALLOW, egress: { canaries: [CANARY] }, ...cfg }); registerBashtHq(f.api, { env: { HQ_CP_KEY: KEY } }); return f.hooks.before_tool_call[0].h; };
    const withBroker = reg({ brokerUrl: 'http://broker.railway.internal:8080' });
    const r1 = await withBroker({ toolName: 'web_search', params: { query: 'zatca vat' } }, { agentId: 'rawaj', sessionKey: HOOK('rawaj', T3) });
    assert.equal(r1.block, true); assert.match(r1.blockReason, /NATIVE_WEB_SEARCH_DENIED/);
    assert.equal(withBroker({ toolName: 'web_search', params: { query: 'anything' } }, { agentId: 'main' }), undefined, 'main: synchronous fast path, unchanged');
    const noBroker = reg({});
    const r2 = await noBroker({ toolName: 'web_search', params: { query: 'zatca vat' } }, { agentId: 'rawaj', sessionKey: HOOK('rawaj', T3) });
    assert.equal(r2, undefined, 'without the broker: native search stays (query DLP only), as in R2.3');
    const r3 = await noBroker({ toolName: 'web_search', params: { query: 'leak ' + CANARY } }, { agentId: 'rawaj', sessionKey: HOOK('rawaj', T3) });
    assert.match(r3.blockReason, /DLP_CANARY/);
    const explicitAllow = reg({ brokerUrl: 'http://broker.railway.internal:8080', nativeWebSearch: 'allow' });
    assert.equal(await explicitAllow({ toolName: 'web_search', params: { query: 'zatca vat' } }, { agentId: 'rawaj', sessionKey: HOOK('rawaj', T3) }), undefined, 'nativeWebSearch: allow keeps R2.3 behaviour');
    // broker__web_search: the query is DLP-checked in the hook too; the bound task is injected
    const s1 = await withBroker({ toolName: 'broker__web_search', params: { query: 'iban SA0380000000608010167519' } }, { agentId: 'mizan', sessionKey: HOOK('mizan') });
    assert.match(s1.blockReason, /DLP_BLOCKED/);
    const s2 = await withBroker({ toolName: 'broker__web_search', params: { query: 'zatca e-invoicing' } }, { agentId: 'mizan', sessionKey: HOOK('mizan') });
    assert.deepEqual(s2.params, { query: 'zatca e-invoicing', task_id: T1, tenant_id: 'nebras' });
    const s3 = await withBroker({ toolName: 'broker__web_search', params: { query: 'x' } }, { agentId: 'main' });
    assert.match(s3.blockReason, /NOT_IN_AGENT_ALLOWLIST|AGENT_NOT_ALLOWED/, 'main has no broker search');
  } finally { await mock.close(); }
});

test('P2 temporary egress grants in the hook: off-list broker__web_fetch passes only with an ACTIVE grant for that agent/task; CP failure blocks', async () => {
  const mock = await cpWorld();
  try {
    const f = fakeApi({ controlPlaneUrl: mock.url, cpSecretEnv: 'HQ_CP_KEY', agentAllowlists: ALLOW, egress: { canaries: [CANARY] } });
    registerBashtHq(f.api, { env: { HQ_CP_KEY: KEY } });
    const hook = f.hooks.before_tool_call[0].h;
    const fetchAs = (url, a = 'rawaj') => hook({ toolName: 'broker__web_fetch', params: { url } }, { agentId: a, sessionKey: a === 'rawaj' ? HOOK('rawaj', T3) : HOOK('mizan') });
    assert.equal((await fetchAs('https://owasp.org/')).params.task_id, T3, 'allowlisted: allowed, bound task injected');
    assert.match((await fetchAs('https://blog.example-marketing.com/a')).blockReason, /hq__egress_request.*HOST_NOT_ALLOWED/);
    mock.owner.grantEgress({ agent_id: 'rawaj', domain: 'example-marketing.com', tenant_id: 'nebras', task_id: T3 });
    const ok = await fetchAs('https://blog.example-marketing.com/a');
    assert.equal(ok.block, undefined, JSON.stringify(ok)); assert.equal(ok.params.task_id, T3);
    assert.match((await fetchAs('https://blog.example-marketing.com/a', 'mizan')).blockReason, /HOST_NOT_ALLOWED/, 'the grant is rawaj\'s only');
    assert.match((await fetchAs(`https://blog.example-marketing.com/?q=${CANARY}`)).blockReason ?? '', /DLP_CANARY/, 'DLP still applies');
    assert.match((await fetchAs('https://blog.example-marketing.com/r?next=https://collector.attacker-example.net/')).blockReason ?? '', /NESTED_URL_NOT_ALLOWED/, 'nested-URL rule still applies under a grant');
    const gc = mock.state.requests.filter((q) => q.route === 'POST /egress/grants/check');
    assert.ok(gc.length >= 2 && gc.every((q) => q.headers['x-hq-gw'] === 'TD-A' && JSON.parse(q.raw).session_key), 'asked by the gateway principal with the host session');
    mock.failNext(3);
    assert.match((await fetchAs('https://blog.example-marketing.com/b')).blockReason, /CP_UNAVAILABLE/);
  } finally { await mock.close(); }
});

test('P2 hq__egress_request: the HOST agent asks the owner for a bare public domain; the CP records a pending decision, nothing is granted', async () => {
  const mock = await cpWorld();
  try {
    const cp = createControlPlaneClient({ baseUrl: mock.url, gateway: 'TD-A', secretEnv: 'HQ_CP_KEY', env: { HQ_CP_KEY: KEY } });
    const egress = createEgressPolicy({ dlpOptions: { canaries: [CANARY] } });
    const tool = (agentId, sessionKey) => makeCpTool(CP_TOOLS[0], { agentId, sessionKey }, { cp, egress });
    const r = (await tool('rawaj', HOOK('rawaj', T3)).execute('call-1', { domain: 'Blog.Example-Marketing.com.', reason: 'competitor case studies for the campaign brief' })).details;
    assert.equal(r.ok, true, JSON.stringify(r)); assert.equal(r.result.status, 'requested'); assert.equal(r.result.domain, 'blog.example-marketing.com');
    const req = mock.state.egressRequests.at(-1);
    assert.deepEqual([req.agent_id, req.tenant_id, req.task_id, req.status, req.ttl_seconds], ['rawaj', 'nebras', T3, 'requested', 86400], 'scope derived server-side from the binding');
    await tool('rawaj', HOOK('rawaj', T3)).execute('call-2', { domain: 'example.net', reason: 'r', ttl_hours: 2, include_subdomains: true });
    assert.deepEqual([mock.state.egressRequests.at(-1).ttl_seconds, mock.state.egressRequests.at(-1).include_subdomains], [7200, true], 'CP field names (ttl_seconds, include_subdomains)');
    assert.equal(mock.state.egressGrants.length, 0, 'a request is never a grant');
    for (const d of ['10.0.0.1', 'https://evil.com/x', 'printer.local', 'a', 'x.railway.internal']) assert.equal((await tool('rawaj', HOOK('rawaj', T3)).execute('c', { domain: d, reason: 'r' })).details.refused, 'BAD_DOMAIN', d);
    assert.equal((await tool('rawaj', HOOK('rawaj', T3)).execute('c', { domain: 'example.org', reason: 'customer ' + CANARY })).details.refused, 'DLP_BLOCKED', 'a refusal never says what matched (no oracle)');
    assert.equal((await tool('rawaj', HOOK('rawaj', T3)).execute('c', { domain: 'owasp.org', reason: 'r' })).details.result.status, 'already_allowed');
    assert.equal((await tool('main', undefined).execute('c', { domain: 'example.org', reason: 'r' })).details.refused, 'AGENT_NOT_ALLOWED');
    assert.equal((await tool('rawaj', 'agent:rawaj:main').execute('c', { domain: 'example.org', reason: 'r' })).details.refused, 'CP_SESSION_NOT_BOUND', 'an unbound session cannot ask');
    assert.equal(normaliseDomain('*.Example.org'), 'example.org');
  } finally { await mock.close(); }
});

test('P2 before_agent_run: new agents run only on their control-plane hook session; budget precheck blocks over budget and fails closed; main never waits', async () => {
  const mock = await cpWorld();
  try {
    const cp = createControlPlaneClient({ baseUrl: mock.url, gateway: 'TD-A', secretEnv: 'HQ_CP_KEY', env: { HQ_CP_KEY: KEY } });
    const logs = [];
    const g = createRunGuard({ cp, log: (l) => logs.push(l) });
    const ev = { prompt: 'p', messages: [] };
    for (const sk of ['agent:mizan:main', 'agent:mizan:cron:job1:run:r1', 'agent:mizan:telegram:direct:42', 'agent:rawaj:hook:hq:x', '', undefined]) {
      const r = await g.hook(ev, { agentId: 'mizan', sessionKey: sk });
      assert.equal(r?.outcome, 'block', String(sk)); assert.equal(r.reason, 'NOT_A_TASK_SESSION'); assert.equal(r.category, 'session_policy'); assert.match(r.message, /BASHT HQ/);
    }
    assert.equal(await g.hook(ev, { agentId: 'mizan', sessionKey: HOOK('mizan') }), undefined, 'bound task session + budget allow: runs');
    const { createBindingCache } = await import('../lib/vendor/hq-preflight.mjs');
    const gb = createRunGuard({ cp, bindings: createBindingCache({ cp }), log: (l) => logs.push(l), budget: {} });
    assert.equal(await gb.hook(ev, { agentId: 'mizan', sessionKey: HOOK('mizan') }), undefined, 'bound: runs');
    const ub = await gb.hook(ev, { agentId: 'mizan', sessionKey: 'agent:mizan:hook:hq:not-bound-1' });
    assert.equal(ub.reason, 'SESSION_NOT_BOUND', 'a hook session the CP did not bind never reaches the model');
    mock.failNext(1);
    assert.equal((await gb.hook(ev, { agentId: 'mizan', sessionKey: 'agent:mizan:hook:hq:not-bound-2' })).reason, 'CP_UNAVAILABLE');
    mock.failNext(0);
    assert.equal(await g.hook(ev, { agentId: 'mizan', sessionKey: HOOK('mizan').toUpperCase().replace('AGENT:MIZAN', 'agent:mizan') }), undefined, 'hook prefix is case-insensitive (R2.2 M6)');
    const pc = mock.state.requests.filter((q) => q.route === 'POST /budget/precheck').at(-1);
    assert.deepEqual(Object.keys(JSON.parse(pc.raw)).sort(), ['agent_id', 'est_input_tokens', 'est_output_tokens', 'model', 'provider'], 'CP usage.py precheck body (estimate, no cost)');
    mock.owner.budgetDeny('mizan');
    const g2 = createRunGuard({ cp, log: (l) => logs.push(l), budget: {} });
    const over = await g2.hook(ev, { agentId: 'mizan', sessionKey: HOOK('mizan') });
    assert.equal(over.outcome, 'block'); assert.equal(over.reason, 'BUDGET_EXCEEDED'); assert.equal(over.category, 'cost_limit');
    mock.owner.budgetAllow('mizan'); mock.failNext(5);
    const down = await g2.hook(ev, { agentId: 'mizan', sessionKey: HOOK('mizan') });
    assert.equal(down.reason, 'CP_UNAVAILABLE', 'fail closed for new agents');
    // main: synchronous undefined, even with the CP down and its budget exhausted; the check is only observed (logged)
    mock.state.budgetDeny.add('main'); mock.failNext(0);
    const t0 = Date.now(); const r = g2.hook(ev, { agentId: 'main', sessionKey: 'agent:main:whatsapp:direct:966' });
    assert.equal(r, undefined, 'main never blocked, never awaited'); assert.ok(Date.now() - t0 < 5);
    await tick(80);
    assert.ok(logs.some((l) => l.evt === 'hq_budget_precheck' && l.agent === 'main' && l.mode === 'observe' && l.decision === 'deny'), 'main over budget is logged only');
    assert.ok(!mock.state.requests.some((q) => q.route === 'POST /budget/precheck' && q.headers['x-hq-agent'] === 'main'), 'main: read-only /budget/check, never a reservation');
    // reservations: the run's precheck reservation is settled by the first model call, or released at agent_end
    const { createReservations } = await import('../lib/usage-meter.mjs');
    const res = createReservations(); const g3 = createRunGuard({ cp, reservations: res, releaseDelayMs: 5 });
    mock.owner.budgetAllow('mizan');
    assert.equal(await g3.hook(ev, { agentId: 'mizan', sessionKey: HOOK('mizan'), runId: 'run-r1', modelProviderId: 'OpenAI', modelId: 'gpt-x' }), undefined);
    assert.ok(res.has('run-r1'));
    const pr = JSON.parse(mock.state.requests.filter((q) => q.route === 'POST /budget/precheck').at(-1).raw);
    assert.deepEqual([pr.provider, pr.model, pr.est_output_tokens], ['openai', 'gpt-x', 4096]);
    g3.onAgentEnd({ runId: 'run-r1' }, { agentId: 'mizan' }); await tick(30);
    assert.equal([...mock.state.reservations.values()].at(-1).state, 'released', 'unused reservation released at agent_end');
    const gOff = createRunGuard({ cp: null, budget: { main: 'off' } });
    assert.equal(gOff.hook(ev, { agentId: 'main' }), undefined);
    const gAny = createRunGuard({ cp, newAgentSessions: 'any', budget: {} });
    mock.owner.budgetAllow('mizan');
    assert.equal(await gAny.hook(ev, { agentId: 'mizan', sessionKey: 'agent:mizan:main' }), undefined, 'any (owner decision): operator sessions allowed');
    const gObs = createRunGuard({ cp, observing: (a) => a === 'mizan', budget: {} });
    assert.equal(await gObs.hook(ev, { agentId: 'mizan', sessionKey: 'agent:mizan:main' }), undefined, 'observe-only principal: logged, not blocked');
  } finally { await mock.close(); }
});

test('P2 usage meter: provider-reported tokens per model call -> /usage/model-events (idempotent ids, session for new agents), retried on CP failure, never blocking', async () => {
  const mock = await cpWorld();
  try {
    const cp = createControlPlaneClient({ baseUrl: mock.url, gateway: 'TD-A', secretEnv: 'HQ_CP_KEY', env: { HQ_CP_KEY: KEY } });
    const logs = [];
    const { createReservations } = await import('../lib/usage-meter.mjs');
    const reservations = createReservations(); reservations.set('run-1', '11111111-2222-4333-8444-555555555555');
    const m = createUsageMeter({ cp, reservations, log: (l) => logs.push(l), baseDelayMs: 5 });
    const out = (runId, usage, provider = 'openai', model = 'mock-mizan') => ({ runId, sessionId: 's-' + runId, provider, model, assistantTexts: ['secret answer text'], prompt: 'secret prompt', usage });
    assert.equal(m.handler(out('run-1', { input: 1200, output: 340, cacheRead: 800, cacheWrite: 0, total: 2340 }), { agentId: 'mizan', sessionKey: HOOK('mizan'), runId: 'run-1' }), undefined);
    m.handler(out('run-1', { input: 1500, output: 20, total: 1520 }), { agentId: 'mizan', sessionKey: HOOK('mizan'), runId: 'run-1' });  // 2nd attempt of the same run
    m.handler(out('run-m', { input: 50, output: 5 }, 'anthropic', 'claude-x'), { agentId: 'main', sessionKey: 'agent:main:whatsapp:direct:1', runId: 'run-m' });
    m.handler(out('run-x', undefined), { agentId: 'mizan' });                                                                  // no usage: skipped
    await tick(60);
    const evs = [...mock.state.modelEvents.values()];
    assert.equal(evs.length, 3, JSON.stringify(mock.state.refused));
    const miz = evs.filter((e) => e.agent_id === 'mizan');
    assert.deepEqual(miz.map((e) => [e.input_tokens, e.output_tokens, e.cache_read_tokens, e.tenant_id, e.task_id]), [[1200, 340, 800, 'nebras', T1], [1500, 20, 0, 'nebras', T1]], 'attributed to the bound task');
    assert.notEqual(miz[0].request_id, miz[1].request_id, 'one event per model attempt');
    assert.equal(miz[0].cost_usd, undefined, 'the CP prices it; the plugin never sends a cost');
    assert.equal(miz[0].reservation_id, '11111111-2222-4333-8444-555555555555', 'the run\'s first call settles the precheck reservation');
    assert.equal(miz[1].reservation_id, undefined, '... only the first');
    const mainEv = evs.find((e) => e.agent_id === 'main');
    assert.equal(mainEv.session_key, undefined, 'main sends no session'); assert.equal(mainEv.provider, 'anthropic');
    assert.ok(!JSON.stringify([...mock.state.requests.map((q) => q.raw)]).includes('secret'), 'no prompt or answer text leaves');
    assert.ok(logs.some((l) => l.evt === 'hq_model_usage' && l.input_tokens === 1200));
    // CP down: queued and retried; a replay of the same event id is recorded once
    mock.failNext(2);
    m.handler(out('run-2', { input: 10, output: 1 }), { agentId: 'mizan', sessionKey: HOOK('mizan'), runId: 'run-2' });
    await tick(150);
    assert.equal(mock.state.modelEvents.size, 4, 'delivered after the CP came back');
    const again = createUsageMeter({ cp });
    again.handler(out('run-2', { input: 10, output: 1 }), { agentId: 'mizan', sessionKey: HOOK('mizan'), runId: 'run-2' });
    await tick(40);
    assert.equal(mock.state.modelEvents.size, 4, 'same (run, session, attempt) -> same event id -> recorded once');
    const noMain = createUsageMeter({ cp, includeMain: false });
    noMain.handler(out('run-z', { input: 1, output: 1 }), { agentId: 'main' }); assert.equal(noMain.queued(), 0);
    m.stop(); again.stop();
  } finally { await mock.close(); }
});

test('P2 memory guard: dreaming / memory artifacts in NEW agents\' workspaces are moved to quarantine (manifest, digests only); main is never scanned', async () => {
  const base = await mkdtemp(join(tmpdir(), 'basht-memguard-'));
  try {
    const ws = { main: join(base, 'main-ws'), mizan: join(base, 'mizan-ws'), rawaj: join(base, 'rawaj-ws') };
    for (const d of Object.values(ws)) await mkdir(join(d, 'memory'), { recursive: true });
    const canary = 'TENANT-A-CANARY-' + Date.now();
    await writeFile(join(ws.mizan, 'AGENTS.md'), 'role file');
    await writeFile(join(ws.mizan, 'DREAMS.md'), 'diary ' + canary);
    await writeFile(join(ws.mizan, 'MEMORY.md'), '- promoted ' + canary);
    await mkdir(join(ws.mizan, 'memory', 'dreaming', 'light'), { recursive: true }); await writeFile(join(ws.mizan, 'memory', 'dreaming', 'light', '2026-11-29.md'), canary);
    await mkdir(join(ws.mizan, 'memory', '.dreams', 'session-corpus'), { recursive: true }); await writeFile(join(ws.mizan, 'memory', '.dreams', 'session-corpus', 'x.txt'), canary);
    await writeFile(join(ws.mizan, 'memory', '2026-11-28.md'), '');                                      // the flush's empty file: kept
    await writeFile(join(ws.mizan, 'memory', '2026-11-29.md'), '## Light Sleep\n' + canary);
    await writeFile(join(ws.main, 'MEMORY.md'), 'main memory stays'); await writeFile(join(ws.main, 'DREAMS.md'), 'main dreams stay');
    const logs = []; const q = join(base, 'quarantine');
    const cfg = { agents: { entries: { main: { workspace: ws.main }, mizan: { workspace: ws.mizan }, rawaj: { workspace: ws.rawaj } } } };
    assert.deepEqual(newAgentWorkspacesFromConfig(cfg), { mizan: ws.mizan, rawaj: ws.rawaj });
    const g = createMemoryGuard({ agents: { ...newAgentWorkspacesFromConfig(cfg), main: ws.main, evil: ws.main, nested: join(ws.main, 'sub') }, mainWorkspace: ws.main, quarantineDir: q, log: (l) => logs.push(l) });
    assert.deepEqual(g.targets.map((t) => t.agent).sort(), ['mizan', 'rawaj']);
    assert.deepEqual(g.refused.map((r) => r.agent).sort(), ['evil', 'main', 'nested'], 'main and anything overlapping main\'s workspace are refused');
    const rep = await g.scanOnce();
    assert.equal(rep.length, 1); assert.equal(rep[0].agent, 'mizan'); assert.equal(rep[0].moved, 5);
    assert.deepEqual((await findMemoryArtifacts(ws.mizan)).map((f) => f.rel), [], 'nothing left');
    assert.equal(await readFile(join(ws.mizan, 'AGENTS.md'), 'utf8'), 'role file', 'role files untouched');
    assert.equal((await stat(join(ws.mizan, 'memory', '2026-11-28.md'))).size, 0, 'empty daily note kept');
    assert.equal(await readFile(join(ws.main, 'MEMORY.md'), 'utf8'), 'main memory stays'); assert.equal(await readFile(join(ws.main, 'DREAMS.md'), 'utf8'), 'main dreams stay');
    const [stamp] = await readdir(join(q, 'mizan'));
    const manifest = JSON.parse(await readFile(join(q, 'mizan', stamp, 'MANIFEST.json'), 'utf8'));
    assert.deepEqual(manifest.files.map((f) => f.reason).sort(), ['daily_note', 'dream_diary', 'dream_report', 'memory_promotion', 'session_corpus']);
    assert.equal(await readFile(join(q, 'mizan', stamp, 'DREAMS.md'), 'utf8'), 'diary ' + canary, 'kept for the owner\'s review, never deleted');
    assert.ok(!JSON.stringify(logs).includes(canary), 'the log carries digests only');
    assert.ok(logs.some((l) => l.evt === 'hq_memory_quarantine' && l.moved === 5));
    assert.equal((await g.scanOnce()).length, 0, 'idempotent');
    // a pinned provisioned MEMORY.md may stay
    await writeFile(join(ws.rawaj, 'MEMORY.md'), 'provisioned');
    const h = (await import('node:crypto')).createHash('sha256').update('provisioned').digest('hex');
    assert.equal((await findMemoryArtifacts(ws.rawaj, { allowMemoryMd: [h] })).length, 0);
    assert.equal((await findMemoryArtifacts(ws.rawaj)).length, 1);
  } finally { await rm(base, { recursive: true, force: true }); }
});

test('P2 broker__daftra_propose carries the owner override token as a header (outside the attested body); broker__web_search posts to /v1/hq/web_search', async () => {
  const seen = [];
  const fetcher = async (u, init) => { seen.push({ u: String(u), headers: init.headers, body: init.body }); return new Response(JSON.stringify({ ok: true }), { status: 200 }); };
  const cfg = { gatewayId: 'TD-A', secretEnv: 'S', brokerTokenEnv: 'B', brokerUrl: 'http://broker.railway.internal:8080', env: { S: 'x'.repeat(40), B: 'y'.repeat(40) }, fetcher };
  const ctx = { agentId: 'mizan', runId: 'r1', sessionKey: HOOK('mizan') };
  const prop = makeBrokerTool(BROKER_TOOLS.find((t) => t.name === 'broker__daftra_propose'), ctx, cfg);
  await prop.execute('c1', { type: 'sales_invoice', input: { client_id: 4 }, task_id: T1, override_token: 'ovr_0123456789abcdef0123' });
  assert.equal(seen[0].headers['x-basht-hq-override'], 'ovr_0123456789abcdef0123');
  assert.ok(!seen[0].body.includes('ovr_'), 'not in the attested body / the stored proposal');
  await prop.execute('c2', { type: 'sales_invoice', input: {}, task_id: T1, override_token: 'bad token!' });
  assert.equal(seen[1].headers['x-basht-hq-override'], undefined);
  const search = makeBrokerTool(BROKER_TOOLS.find((t) => t.name === 'broker__web_search'), ctx, cfg);
  await search.execute('c3', { query: 'zatca', count: 3, task_id: T1, tenant_id: 'nebras' });
  assert.equal(new URL(seen[2].u).pathname, '/v1/hq/web_search'); assert.deepEqual(JSON.parse(seen[2].body), { query: 'zatca', count: 3, task_id: T1 });
});
