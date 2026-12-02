// basht-hq plugin: registration contract, inertness, vendored-copy drift, audit export, and END-TO-END against the real broker
// service and the control-plane CONTRACT mock, with a simulated OpenClaw host (hook -> Gateway audit row -> plugin tool -> attested
// broker call), including the operator direct-invoke path (E-07) and the session<->task binding (E-16).
import test from 'node:test';
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import { readFileSync, readdirSync, existsSync, cpSync, writeFileSync } from 'node:fs';
import { mkdtemp, mkdir, rm } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { registerBashtHq, resolveConfig, PLUGIN_TOOL_NAMES } from '../lib/plugin.mjs';
import { BROKER_TOOLS } from '../lib/broker-tools.mjs';
import { CP_TOOL_NAMES } from '../lib/cp-tools.mjs';
import { createAuditExporter } from '../lib/audit-export.mjs';
import { buildClaims, signAttestation, createMockAuditLedger, ATTEST_HEADER } from '../lib/vendor/hq-attestation.mjs';
import { createControlPlaneClient } from '../lib/vendor/hq-cp-client.mjs';
import { startMockControlPlane } from '../../../broker/hq/test/mock-control-plane.mjs';
import * as hqModule from '../../../broker/hq/lib/hq-broker-router.mjs';
import { createBrokerService } from '../../../skills/basht-daftra/scripts/daftra-broker-service.mjs';
import { FakeDaftra } from '../../../skills/basht-daftra/scripts/daftra-fake.test-helper.mjs';
import { WRITE_KEY, OP_SECRET, AGENT_TOKEN, OPERATOR_PASSWORD, TOTP_SEED, invoiceInput } from '../../../skills/basht-daftra/scripts/daftra-broker-service.test-helper.mjs';
import { loadProposal } from '../../../skills/basht-daftra/scripts/daftra-ledger.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const pluginDir = resolve(here, '..'); const repo = resolve(pluginDir, '../..');
const GW_SECRET = 'gw-secret-td-a-0123456789-0123456789-abcdef';     // broker attestation key (TD-A host + broker)
const CP_TDA = 'tda-contract-secret-0123456789-0123456789-ab';        // control plane HQ_GATEWAY_TDA_SECRET (TD-A host ONLY)
const CP_BROKER = 'broker-contract-secret-0123456789-0123456789-ef';  // control plane HQ_BROKER_SECRET (broker ONLY, R4 M8)
const CANARY = 'BASHT-CANARY-7f3a9c2e1b5d';
const T1 = '6f1c2a9e-3b4d-4e5f-8a6b-7c8d9e0f1a2b';
const T2 = '0b8e8c2d-1111-4222-8333-944455556666';

function fakeApi(pluginConfig) {
  const hooks = {}; const tools = []; const logs = [];
  return { hooks, tools, logs, api: { id: 'basht-hq', pluginConfig, logger: { info: (l) => logs.push(l), warn: (l) => logs.push(l) },
    on: (name, h, opts) => { (hooks[name] ??= []).push({ h, opts }); }, registerTool: (factory, opts) => tools.push({ factory, opts }) } };
}

test('manifest, package.json and entry agree with what register() actually registers', () => {
  const manifest = JSON.parse(readFileSync(join(pluginDir, 'openclaw.plugin.json'), 'utf8'));
  const pkg = JSON.parse(readFileSync(join(pluginDir, 'package.json'), 'utf8'));
  assert.equal(manifest.id, 'basht-hq');
  const idx = readFileSync(join(pluginDir, 'index.js'), 'utf8');          // needs the SDK, so it is loaded only by the real-OpenClaw test below
  assert.match(idx, /from 'openclaw\/plugin-sdk\/plugin-entry'/);
  assert.match(idx, /configSchema: buildJsonPluginConfigSchema\(manifest\.configSchema\)/, 'runtime schema = manifest schema (the SDK default rejects any config)');
  assert.deepEqual(pkg.openclaw.extensions, ['./index.js']); assert.ok(existsSync(join(pluginDir, 'index.js')));
  assert.equal(manifest.configSchema.additionalProperties, false);
  const { api, hooks, tools } = fakeApi({});
  registerBashtHq(api, { env: {} });
  assert.deepEqual(Object.keys(hooks).sort(), ['after_tool_call', 'agent_end', 'before_agent_run', 'before_tool_call', 'gateway_start', 'gateway_stop', 'llm_output']);   // P2: + run guard, usage meter
  assert.equal(hooks.before_tool_call[0].opts.matcher, undefined, 'no matcher: wildcards are not supported and every governed tool must be seen');
  assert.deepEqual(tools.map((t) => t.opts.name).sort(), [...manifest.contracts.tools].sort());
  assert.ok(tools.every((t) => t.opts.optional === true && manifest.toolMetadata[t.opts.name].optional === true), 'broker tools are opt-in');
  assert.deepEqual([...BROKER_TOOLS.map((t) => t.name), ...CP_TOOL_NAMES].sort(), [...manifest.contracts.tools].sort());   // P3: + org tools
  for (const k of Object.keys(resolveConfig({})).filter((x) => x !== 'warnings')) assert.ok(Object.hasOwn(manifest.configSchema.properties, k), 'config key in schema: ' + k);
  assert.equal(manifest.configSchema.properties.mode.default, 'enforce');
  assert.deepEqual([...PLUGIN_TOOL_NAMES].sort(), [...manifest.contracts.tools].sort());
  assert.equal(resolveConfig({}).requireSessionBinding, true); assert.equal(resolveConfig({ gateway: 'x' }).gateway, 'TD-A');
});

test('inert by default: the plugin ships in the image but ONLY the BASHT_HQ_PLUGIN switch (src/hq-plugin.js) can enable it; no other boot path or CI step does', async () => {
  // files that must never mention the plugin
  for (const f of ['entrypoint.sh', 'Dockerfile.broker', 'railway.toml', 'skill-sync.sh'])
    assert.ok(!/basht-hq|plugins\/basht/.test(readFileSync(join(repo, f), 'utf8')), f + ' must not reference the plugin');
  // the image ships it by its exact directory, nothing broader (the exec-env plugin line is the other allowed COPY of plugins/)
  const docker = readFileSync(join(repo, 'Dockerfile'), 'utf8');
  const copies = docker.split('\n').filter((l) => /^COPY\s+(\.|plugins)\b/.test(l));
  assert.deepEqual(copies, ['COPY plugins/basht-main-exec-env ./plugins/basht-main-exec-env', 'COPY plugins/basht-hq ./plugins/basht-hq']);
  assert.ok(/^COPY hq-agents \.\/hq-agents$/m.test(docker), 'hq-agents ships by its exact directory');
  // the server wires exactly the switch module, and the switch does nothing when the variable is unset
  const server = readFileSync(join(repo, 'src/server.js'), 'utf8');
  assert.equal((server.match(/basht-hq/g) ?? []).length, 0, 'server.js must not name the plugin directly');
  assert.equal((server.match(/applyHqPlugin/g) ?? []).length, 2, 'import + one call');
  assert.equal((server.match(/applyHqAgents/g) ?? []).length, 2, 'agents switch: import + one call');
  const { hqPluginMode } = await import(pathToFileURL(join(repo, 'src/hq-plugin.js')).href);
  assert.equal(hqPluginMode({}), null);
});

test('vendored modules are byte-identical to the broker copies (broker/hq/lib)', () => {
  const vendored = readdirSync(join(pluginDir, 'lib/vendor')).sort();
  assert.deepEqual(vendored, ['hq-attestation.mjs', 'hq-cp-client.mjs', 'hq-dlp.mjs', 'hq-effects.mjs', 'hq-egress.mjs', 'hq-preflight.mjs']);
  for (const f of vendored) assert.equal(readFileSync(join(pluginDir, 'lib/vendor', f), 'utf8'), readFileSync(join(repo, 'broker/hq/lib', f), 'utf8'), f + ' drifted');
});

test('R4 M9: a missing or invalid mode ENFORCES (fail closed, with a warning); observe-only is explicit — globally (with an end date) or per principal', async () => {
  assert.equal(resolveConfig({}).mode, 'enforce', 'enforce by default');
  for (const bad of ['ENFORCE', 'bogus', '', null, 1]) { const c = resolveConfig({ mode: bad }); assert.equal(c.mode, 'enforce', String(bad)); assert.ok(c.warnings.length, 'warned: ' + bad); }
  assert.equal(resolveConfig({ mode: 'observe' }).mode, 'observe');
  assert.deepEqual(resolveConfig({ observeAgents: 'main' }).observeAgents, []);
  const { api, hooks, logs } = fakeApi({ mode: 'ENFORCE', agentAllowlists: { mizan: [] } });
  registerBashtHq(api, { env: {} });
  assert.ok(logs.some((l) => l.includes('mode is not observe|enforce: ENFORCING')));
  const before = hooks.before_tool_call[0].h;
  assert.match(before({ toolName: 'hq__oversight_alert', params: {} }, { agentId: 'mizan', sessionKey: 'agent:mizan:hook:hq:1' }).blockReason, /NOT_IN_AGENT_ALLOWLIST/, 'a typo no longer downgrades to observe');
  // per-principal observe: main's governed tools observed during a canary, every new agent still enforced
  const per = fakeApi({ observeAgents: ['main'], agentAllowlists: { mizan: [] } }); registerBashtHq(per.api, { env: {} });
  const h = per.hooks.before_tool_call[0].h;
  assert.equal(h({ toolName: 'hq__oversight_alert', params: {} }, { agentId: 'main' }), undefined, 'main observed');
  assert.match(h({ toolName: 'hq__oversight_alert', params: {} }, { agentId: 'mizan', sessionKey: 'agent:mizan:hook:hq:1' }).blockReason, /NOT_IN_AGENT_ALLOWLIST/, 'mizan enforced');
  assert.ok(per.logs.some((l) => l.includes('hq_observe_only')));
  // a global observe window ends: enforce afterwards
  const clock = { t: Date.UTC(2026, 11, 1) };
  const win = fakeApi({ mode: 'observe', observeUntil: '2026-12-02T00:00:00Z', agentAllowlists: { mizan: [] } }); registerBashtHq(win.api, { env: {}, now: () => clock.t });
  const wh = win.hooks.before_tool_call[0].h; const call = () => wh({ toolName: 'hq__oversight_alert', params: {} }, { agentId: 'mizan', sessionKey: 'agent:mizan:hook:hq:1' });
  assert.equal(call(), undefined, 'inside the observe window');
  clock.t = Date.UTC(2026, 11, 3);
  assert.match(call().blockReason, /NOT_IN_AGENT_ALLOWLIST/, 'after observeUntil the plugin enforces');
});

test('R2.3: plugin egress is allowlist by default for every new agent; open-with-dlp needs `until` (owner decision, logged) and expires', () => {
  const allow = Object.fromEntries(['mizan', 'miyar', 'rawaj', 'mimar', 'ibdaa', 'haseen'].map((a) => [a, ['broker__web_fetch']]));
  const hookOf = (egress, now) => { const f = fakeApi({ agentAllowlists: allow, ...(egress ? { egress } : {}) }); const r = registerBashtHq(f.api, { env: {}, now }); return { h: f.hooks.before_tool_call[0].h, logs: f.logs, r }; };
  const fetchAs = (h, agent, url) => h({ toolName: 'broker__web_fetch', params: { url } }, { agentId: agent, sessionKey: `agent:${agent}:hook:hq:1` });
  const def = hookOf(null);
  for (const a of Object.keys(allow)) {
    assert.match(fetchAs(def.h, a, 'https://attacker-collect.com/x').blockReason, /HOST_NOT_ALLOWED/, a);
    assert.equal(def.r.egress.modeOf(a), 'allowlist', a);
  }
  const noUntil = hookOf({ agents: { rawaj: { mode: 'open-with-dlp' } } });
  assert.match(fetchAs(noUntil.h, 'rawaj', 'https://attacker-collect.com/x').blockReason, /HOST_NOT_ALLOWED/, 'refused without until');
  assert.ok(noUntil.logs.some((l) => l.includes('hq_egress_config') && l.includes('requires `until`')));
  const clock = { t: Date.UTC(2026, 10, 28) };
  const open = hookOf({ agents: { rawaj: { mode: 'open-with-dlp', until: '2026-11-30' } } }, () => clock.t);
  assert.ok(open.logs.some((l) => l.includes('egress_owner_decision') && l.includes('rawaj')), 'logged as an owner decision');
  assert.ok(open.logs.some((l) => l.includes('hq_egress_config') && l.includes('OWNER DECISION')));
  assert.equal(open.r.egress.checkUrl('rawaj', 'https://attacker-collect.com/x').ok, true, 'open until the end of 2026-11-30');
  assert.doesNotMatch(String(fetchAs(open.h, 'rawaj', 'https://attacker-collect.com/x')?.blockReason ?? ''), /HOST_NOT_ALLOWED/);
  clock.t = Date.UTC(2026, 11, 1);
  assert.match(fetchAs(open.h, 'rawaj', 'https://attacker-collect.com/x').blockReason, /HOST_NOT_ALLOWED/, 'expired: back to the research allowlist');
});

test('M7: every registered plugin tool name is exported for gateway.tools.deny (exact names; globs are ignored there)', () => {
  const { api, tools } = fakeApi({}); registerBashtHq(api, { env: {} });
  assert.deepEqual(tools.map((t) => t.opts.name).sort(), [...PLUGIN_TOOL_NAMES].sort());
  for (const n of ['broker__daftra_read', 'broker__daftra_status', 'broker__daftra_propose', 'broker__web_fetch', 'broker__web_fetch_allowlisted']) assert.ok(PLUGIN_TOOL_NAMES.includes(n), n);
  assert.ok(PLUGIN_TOOL_NAMES.every((n) => /^[a-z0-9_]+$/.test(n)), 'exact names only');
});

test('after_tool_call export: metadata + params digest only; the Gateway log line is always written', () => {
  const { api, hooks, logs } = fakeApi({});
  const h = registerBashtHq(api, { env: {} });
  const after = hooks.after_tool_call[0].h;
  after({ toolName: 'exec', params: { command: 'cat secret' }, runId: 'r', toolCallId: 'c', result: 'x' }, { agentId: 'main' });
  after({ toolName: 'hq__task_update', params: { task_id: T1, note: 'IBAN SA0380000000608010167519' }, runId: 'r', toolCallId: 'c2' }, { agentId: 'mizan', sessionKey: 'agent:mizan:x' });
  after({ toolName: 'read', params: { path: 'x' }, runId: 'r', toolCallId: 'c3', error: 'ENOENT' }, { agentId: 'mizan' });
  const recs = logs.map((l) => JSON.parse(l)).filter((l) => l.evt === 'hq_tool_audit');
  assert.equal(recs.length, 2);
  assert.equal(recs[0].outcome, 'unknown'); assert.equal(recs[0].task_id, T1); assert.match(recs[0].params_digest, /^[0-9a-f]{64}$/); assert.equal(recs[1].outcome, 'error');
  assert.ok(!logs.join('').includes('SA0380000000608010167519') && !logs.join('').includes('agent:mizan:x'));
  assert.equal(h.exporter.stats.sent, 2);
});

// ------------------------------------------------------------------------------------------------------------------------
async function world({ mode = 'enforce' } = {}) {
  const clock = { t: Date.now() }; const now = () => clock.t;
  const cp = await startMockControlPlane({ keys: { 'TD-A': [CP_TDA], BROKER: [CP_BROKER] }, access: { mizan: ['nebras'], main: ['nebras'], rawaj: ['nebras'] },
    tasks: [{ tenant_id: 'nebras', task_id: T1, assignee: 'mizan', state: 'in_progress' }, { tenant_id: 'nebras', task_id: T2, assignee: 'mizan', state: 'assigned' }],
    grants: [{ tenant_id: 'nebras', grantee: 'mizan', operations: ['broker__daftra_*'], task_ids: [] }] });
  const ledger = createMockAuditLedger({ now });
  const base = await mkdtemp(join(tmpdir(), 'basht-hq-e2e-')); const stateDir = join(base, 'broker-data'); await mkdir(stateDir, { mode: 0o700 });
  const fake = new FakeDaftra(); const outbound = [];
  const brokerFetch = async (url, init) => { const u = new URL(url); outbound.push(u.href); if (u.hostname.endsWith('daftra.com')) return fake.fetch(u, init); return new Response('<p>ZATCA</p>', { status: 200, headers: { 'content-type': 'text/html' } }); };
  const broker = createBrokerService({ env: { DAFTRA_BASE_URL: 'https://nepras.daftra.com', DAFTRA_WRITE_API_KEY: WRITE_KEY, DAFTRA_APPROVAL_SECRET: OP_SECRET, BROKER_AGENT_TOKEN: AGENT_TOKEN,
    OPERATOR_PASSWORD, OPERATOR_TOTP_SEED: TOTP_SEED, BROKER_STATE_DIR: stateDir, BROKER_ALLOW_LOOPBACK_HOST: '1', BROKER_PREAUTH_RPS: '2000',
    BROKER_HQ_ENABLED: '1', BROKER_HQ_GATEWAYS: 'TD-A', BROKER_HQ_GATEWAY_SECRET_TD_A: GW_SECRET, BROKER_HQ_DLP_CANARIES: CANARY, BROKER_HQ_TENANT_ID: 'nebras' },
  fetcher: brokerFetch, now, log: () => {}, publicHost: '127.0.0.1', privateHost: '127.0.0.1', publicPort: 0, privatePort: 0, hqModule, hqAuditLedger: ledger,
  hqControlPlane: createControlPlaneClient({ baseUrl: cp.url, gateway: 'BROKER', secretEnv: 'BROKER_CP_KEY', env: { BROKER_CP_KEY: CP_BROKER } }), hqSleep: async () => {} });
  const addr = await broker.listen();
  const gatewayEnv = { BASHT_HQ_GATEWAY_SECRET: GW_SECRET, BASHT_HQ_CP_SECRET: CP_TDA, DAFTRA_BROKER_TOKEN: AGENT_TOKEN };   // the TD-A host environment
  const { api, hooks, tools, logs } = fakeApi({ mode, gateway: 'TD-A', controlPlaneUrl: cp.url, brokerUrl: `http://127.0.0.1:${addr.private.port}`, allowLoopback: true, egress: { canaries: [CANARY] },
    agentAllowlists: { mizan: ['broker__web_fetch', 'broker__web_fetch_allowlisted', 'broker__daftra_read', 'broker__daftra_status', 'broker__daftra_propose'], rawaj: ['broker__daftra_read', 'broker__web_fetch'] } });
  registerBashtHq(api, { env: gatewayEnv, now });
  let seq = 0;
  // what the control plane does when it wakes an agent for a task: a hook session bound to (tenant, task)
  const wake = (agentId, taskId, tenant = 'nebras') => { const k = `agent:${agentId}:hook:hq:${++seq}`; cp.owner.bind(agentId, k, tenant, taskId); return k; };
  // what the OpenClaw host does for one tool call: before_tool_call gate -> audit row -> execute -> after_tool_call.
  // `operator: true` mimics WS tools.invoke / POST /tools/invoke (verified in the lab: the hook runs, ctx has no runId).
  async function hostToolCall(agentId, toolName, params, { sessionKey = `agent:${agentId}:main`, operator = false } = {}) {
    const runId = operator ? undefined : 'run-' + agentId; const toolCallId = operator ? 'rpc-delegated-' + (++seq) : 'call-' + (++seq);
    const ctx = { agentId, runId, sessionKey, toolCallId };
    let gate = hooks.before_tool_call[0].h({ toolName, params, runId, toolCallId }, ctx); if (gate instanceof Promise) gate = await gate;
    if (gate?.block) return { blocked: gate.blockReason };
    if (runId) ledger.recordToolStarted({ agentId, runId, toolCallId, toolName, sessionKey });        // Gateway: tool.execution.started
    const t = tools.find((x) => x.opts.name === toolName);
    const out = await t.factory({ agentId, runId, sessionKey }).execute(toolCallId, gate?.params ?? params);
    if (runId) ledger.recordToolFinished({ agentId, runId, toolCallId, toolName });
    hooks.after_tool_call[0].h({ toolName, params: gate?.params ?? params, runId, toolCallId, result: out.details }, ctx);
    return out.details;
  }
  // a process OUTSIDE a tool call (main's exec: curl + the secrets it read from the host)
  function forgeDirect(path, bodyObj, claimsOver) {
    const body = JSON.stringify(bodyObj);
    const claims = buildClaims({ gatewayId: 'TD-A', runId: 'run-mizan', toolCallId: 'call-forged', sessionKey: '', taskId: '', method: 'POST', path, body, now: clock.t, ...claimsOver });
    return fetch(`http://127.0.0.1:${addr.private.port}${path}`, { method: 'POST', headers: { Authorization: 'Bearer ' + gatewayEnv.DAFTRA_BROKER_TOKEN, 'Content-Type': 'application/json', [ATTEST_HEADER]: signAttestation(gatewayEnv.BASHT_HQ_GATEWAY_SECRET, claims) }, body }).then((r) => r.json());
  }
  return { cp, ledger, broker, outbound, fake, logs, wake, hostToolCall, forgeDirect, hooks,
    async stop() { await broker.close(); await cp.close(); await rm(base, { recursive: true, force: true }); } };
}

test('E2E: mizan\'s real tool call reaches the broker with an attested identity; main\'s exec cannot forge one', async () => {
  const w = await world();
  try {
    const k = w.wake('mizan', T1);
    const ok = await w.hostToolCall('mizan', 'broker__web_fetch_allowlisted', { url: 'https://zatca.gov.sa/en/vat' }, { sessionKey: k });
    assert.equal(ok.ok, true, JSON.stringify(ok)); assert.equal(ok.result.text, '<p>ZATCA</p>');
    assert.equal((await w.forgeDirect('/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/' }, { agentId: 'mizan', toolName: 'broker__web_fetch_allowlisted', sessionKey: k })).refused, 'AUDIT_NO_TOOL_CALL');
    assert.equal((await w.forgeDirect('/v1/propose', { type: 'sales_invoice', input: invoiceInput }, { agentId: 'main', runId: 'run-main', toolName: 'broker__daftra_propose' })).refused, 'AUDIT_NO_TOOL_CALL');
    const replay = await w.forgeDirect('/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/' }, { agentId: 'mizan', runId: 'run-mizan', toolCallId: 'call-2', sessionKey: k, toolName: 'broker__web_fetch_allowlisted' });
    assert.ok(['AUDIT_CALL_FINISHED', 'AUDIT_CALL_REUSED'].includes(replay.refused), replay.refused);
    assert.equal(w.outbound.filter((u) => u.includes('zatca')).length, 1, 'only the real call went out');
  } finally { await w.stop(); }
});

test('E2E: governed proposal — bound task, grant via preflight, actor derived by the broker; another task (E-16) is refused', async () => {
  const w = await world();
  try {
    const k = w.wake('mizan', T1);
    const p = await w.hostToolCall('mizan', 'broker__daftra_propose', { type: 'sales_invoice', input: invoiceInput }, { sessionKey: k });
    assert.equal(p.ok, true, JSON.stringify(p));
    assert.equal((await loadProposal(p.result.proposal_id, w.broker._brokerEnv)).actor, 'agent:mizan@TD-A');
    assert.match((await w.hostToolCall('mizan', 'broker__daftra_propose', { type: 'sales_invoice', input: invoiceInput, task_id: T2 }, { sessionKey: k })).blocked, /TASK_NOT_BOUND/);
    assert.match((await w.hostToolCall('mizan', 'broker__daftra_read', { path: '/api2/invoices/3.json', task_id: T2 }, { sessionKey: k })).blocked, /TASK_NOT_BOUND/, 'reads included');
    assert.match((await w.hostToolCall('mizan', 'broker__web_fetch_allowlisted', { url: `https://zatca.gov.sa/?x=${CANARY}` }, { sessionKey: k })).blocked, /DLP_CANARY/);
    assert.equal(w.fake.posts.length, 0, 'a proposal never writes to Daftra');
  } finally { await w.stop(); }
});

test('E2E E-07: operator direct invoke of a tool outside the agent\'s list is refused by the hook; the plugin tool cannot attest without a run', async () => {
  const w = await world();
  try {
    assert.match((await w.hostToolCall('rawaj', 'broker__daftra_propose', { type: 'sales_invoice', input: invoiceInput }, { operator: true })).blocked, /NOT_IN_AGENT_ALLOWLIST/);
    assert.match((await w.hostToolCall('ibdaa', 'broker__daftra_read', { path: '/api2/invoices/3.json' }, { operator: true })).blocked, /NOT_IN_AGENT_ALLOWLIST/);
    const k = w.wake('mizan', T1);
    const r = await w.hostToolCall('mizan', 'broker__daftra_read', { path: '/api2/invoices/3.json' }, { operator: true, sessionKey: k });
    assert.equal(r.refused, 'NO_HOST_IDENTITY', 'an allowed tool on the operator path still never reaches the broker (no runId => no attestation)');
    assert.equal(w.ledger.events.length, 0);
  } finally { await w.stop(); }
  const o = await world({ mode: 'observe' });
  try {
    const r = await o.hostToolCall('rawaj', 'broker__daftra_propose', { type: 'sales_invoice', input: invoiceInput }, { operator: true });
    assert.equal(r.refused, 'NO_HOST_IDENTITY', 'even an observe-only hook leaves the broker unreachable from the operator path');
    assert.ok(o.logs.some((l) => l.includes('NOT_IN_AGENT_ALLOWLIST')), 'and the would-be block is logged');
  } finally { await o.stop(); }
});

test('E2E: an oversight hold is enforced by the hook AND by the broker (defence in depth when the hook only observes)', async () => {
  const enforce = await world();
  try {
    enforce.cp.owner.hold({ scope_kind: 'task', tenant_id: 'nebras', task_id: T1 });
    const k = enforce.wake('mizan', T1);
    assert.match((await enforce.hostToolCall('mizan', 'broker__daftra_propose', { type: 'sales_invoice', input: invoiceInput }, { sessionKey: k })).blocked, /OVERSIGHT_HOLD/);
    assert.equal((await enforce.hostToolCall('mizan', 'broker__daftra_read', { path: '/api2/invoices/3.json' }, { sessionKey: k })).ok, true, 'reads continue');
  } finally { await enforce.stop(); }
  const observe = await world({ mode: 'observe' });
  try {
    observe.cp.owner.hold({ scope_kind: 'task', tenant_id: 'nebras', task_id: T1 });
    const r = await observe.hostToolCall('mizan', 'broker__daftra_propose', { type: 'sales_invoice', input: invoiceInput, task_id: T1 }, { sessionKey: observe.wake('mizan', T1) });
    assert.equal(r.blocked, undefined, 'observe-only hook lets it through');
    assert.equal(r.refused, 'OVERSIGHT_HOLD', 'the broker still refuses the effect');
  } finally { await observe.stop(); }
});

// Real OpenClaw (pinned version) in a throw-away state dir: install --link, inspect the runtime, validate config.
// Runs when OPENCLAW_PACKAGE_ROOT points at an installed openclaw package (scripts/ci-local.sh --with-openclaw provides one).
test('E2E: broker CP calls are made as the BROKER principal; the plugin\'s as TD-A; tool events reach the CP chain attributed to the bound task', async () => {
  const w = await world();
  try {
    const k = w.wake('mizan', T1);
    assert.equal((await w.hostToolCall('mizan', 'broker__web_fetch', { url: 'https://zatca.gov.sa/en/vat' }, { sessionKey: k })).ok, true);
    assert.equal((await w.hostToolCall('mizan', 'broker__daftra_read', { path: '/api2/invoices/3.json' }, { sessionKey: k })).ok, true);
    await new Promise((r) => setTimeout(r, 30));
    const byGw = (gw) => w.cp.state.requests.filter((q) => q.headers['x-hq-gw'] === gw).map((q) => q.route);
    assert.ok(byGw('BROKER').length > 0 && byGw('BROKER').every((r) => ['POST /sessions/binding', 'POST /preflight'].includes(r)), JSON.stringify(byGw('BROKER')));
    assert.ok(byGw('TD-A').includes('POST /gateway/tool-events'));
    assert.equal(w.cp.state.toolEvents.length, 2); assert.ok(w.cp.state.toolEvents.every((e) => e.task_id === T1 && e.agent_id === 'mizan' && e.gateway === 'TD-A'));
    assert.ok(!JSON.stringify(w.cp.state.toolEvents).includes('zatca.gov.sa/en'), 'metadata only (params digest, never params)');
    assert.match((await w.hostToolCall('mizan', 'web_fetch', { url: 'https://zatca.gov.sa/en' })).blocked, /NATIVE_WEB_FETCH_DENIED/, 'M2: native web_fetch denied to new agents');
    assert.match((await w.hostToolCall('mizan', 'broker__web_fetch', { url: 'https://zatca.gov.sa/redirect?u=https://evil.example.com/' }, { sessionKey: k })).blocked, /NESTED_URL_NOT_ALLOWED/, 'open redirects are refused in the hook too');
  } finally { await w.stop(); }
});

test('tool-events exporter: bounded queue, retry with backoff on CP failure, drop-oldest counter, never blocks; 4xx dropped and counted', async () => {
  const sent = []; let fail = 0; let reject = false; const logs = []; const timers = [];
  const cp = { appendToolEvent: async (agent, ev) => { if (fail > 0) { fail--; throw Object.assign(new Error('down'), { status: 503 }); } if (reject) throw Object.assign(new Error('no'), { status: 403, code: 'session_binding_required' }); sent.push([agent, ev]); return { seq: sent.length }; } };
  const ex = createAuditExporter({ cp, gateway: 'TD-A', log: (l) => logs.push(l), maxQueue: 5, baseDelayMs: 1, maxDelayMs: 4, setTimer: (fn, ms) => { const t = setTimeout(fn, ms); timers.push(ms); return t; } });
  const ev = (i, o = {}) => ex.handler({ toolName: 'hq__task_read', params: { i }, runId: 'run-1', toolCallId: 'c' + i, result: {} , ...o }, { agentId: 'mizan', sessionKey: 'agent:mizan:hook:hq:1' });
  fail = 3;
  const t0 = Date.now(); for (let i = 0; i < 3; i++) assert.equal(ev(i), undefined); assert.ok(Date.now() - t0 < 50, 'the handler returns at once');
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(sent.length, 3, 'delivered after retries'); assert.ok(ex.stats.cp_retries >= 3); assert.deepEqual(timers.slice(0, 3), [1, 2, 4], 'exponential backoff (capped)');
  assert.deepEqual(Object.keys(sent[0][1]).sort(), ['agent_id', 'at', 'duration_ms', 'gateway', 'outcome', 'params_digest', 'risk', 'run_id', 'session_key', 'tool', 'tool_call_id'].filter((k) => k !== 'duration_ms' || sent[0][1].duration_ms !== undefined).sort());
  // CP down for long: the queue stays bounded, the oldest are dropped and counted, the log line is still written for every call
  fail = 1e9; for (let i = 10; i < 30; i++) ev(i);
  await new Promise((r) => setTimeout(r, 30));
  assert.ok(ex.queued() <= 5); assert.equal(ex.stats.cp_dropped, 15); assert.equal(ex.stats.sent, 23, 'every call still logged');
  assert.ok(logs.some((l) => l.evt === 'hq_tool_audit_dropped' && l.dropped > 0));
  fail = 0; await ex.flush(); assert.equal(ex.queued(), 0); assert.deepEqual(sent.slice(3).map(([, e]) => e.tool_call_id), ['c25', 'c26', 'c27', 'c28', 'c29'], 'the newest survived');
  reject = true; ev(40); await new Promise((r) => setTimeout(r, 10)); assert.equal(ex.stats.cp_rejected, 1); assert.equal(ex.queued(), 0, 'a definite 4xx is dropped, never retried forever');
  // never sent to the CP: main's native tools, events without a host agent, invalid ids are left out (not the whole event)
  reject = false; const n = sent.length;
  ex.handler({ toolName: 'exec', params: {}, result: 1 }, { agentId: 'main' });
  ex.handler({ toolName: 'hq__task_read', params: {}, result: 1 }, {});
  ex.handler({ toolName: 'hq__task_read', params: { task_id: 'not-a-uuid' }, runId: 'bad run id with spaces', result: 1 }, { agentId: 'main' });
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(sent.length, n + 1); assert.equal(sent.at(-1)[1].run_id, undefined); assert.equal(sent.at(-1)[1].task_id, undefined); assert.equal(sent.at(-1)[1].session_key, undefined, 'main sends no session');
  ex.stop(); ev(99); assert.equal(ex.queued(), 0, 'stopped: nothing queued');
});

test('real OpenClaw loads the plugin: 7 typed hooks, every optional tool (PLUGIN_TOOL_NAMES), no diagnostics; config schema enforced', { timeout: 600_000 }, async (t) => {
  const root = process.env.OPENCLAW_PACKAGE_ROOT;
  if (!root || !existsSync(join(root, 'openclaw.mjs'))) return t.skip('OPENCLAW_PACKAGE_ROOT not set');
  const tmp = await mkdtemp(join(tmpdir(), 'basht-hq-oc-'));
  try {
    cpSync(pluginDir, join(tmp, 'basht-hq'), { recursive: true });
    const env = { ...process.env, HOME: join(tmp, 'home'), OPENCLAW_STATE_DIR: join(tmp, 'state'), OPENCLAW_CONFIG_PATH: join(tmp, 'state', 'openclaw.json') };
    await mkdir(env.HOME, { recursive: true });
    const oc = (...args) => spawnSync(process.execPath, [join(root, 'openclaw.mjs'), ...args], { cwd: tmp, env, encoding: 'utf8', timeout: 240_000 });
    const lint = oc('plugins', 'lint', '--root', join(tmp, 'basht-hq'), '--json');
    assert.equal(lint.status, 0, lint.stderr); assert.deepEqual(JSON.parse(lint.stdout).warnings, []);
    const inst = oc('plugins', 'install', '--link', join(tmp, 'basht-hq'), '--force', '--accept-capabilities');
    assert.equal(inst.status, 0, inst.stdout + inst.stderr);
    // P2: before_agent_run and llm_output are conversation hooks: without the operator's explicit consent OpenClaw blocks them for a
    // non-bundled plugin (diagnostic below). The basht-hq config therefore needs plugins.entries.basht-hq.hooks.allowConversationAccess.
    const insp0 = JSON.parse(oc('plugins', 'inspect', 'basht-hq', '--runtime', '--json').stdout);
    assert.deepEqual([...new Set(insp0.diagnostics.map((d) => d.message.match(/typed hook "([a-z_]+)" blocked/)?.[1]))].sort(), ['agent_end', 'before_agent_run', 'llm_output']);   // one diagnostic per handler
    { const c0 = JSON.parse(readFileSync(env.OPENCLAW_CONFIG_PATH, 'utf8')); c0.plugins.entries['basht-hq'].hooks = { allowConversationAccess: true }; writeFileSync(env.OPENCLAW_CONFIG_PATH, JSON.stringify(c0)); }
    const insp = oc('plugins', 'inspect', 'basht-hq', '--runtime', '--json');
    assert.equal(insp.status, 0, insp.stderr);
    const r = JSON.parse(insp.stdout);
    assert.equal(r.plugin.status, 'loaded');
    // P3: several handlers per hook (run ceiling, quota guard) are listed once per registration
    assert.deepEqual([...new Set(r.typedHooks.map((h) => h.name))].sort(), ['after_tool_call', 'agent_end', 'before_agent_run', 'before_tool_call', 'gateway_start', 'gateway_stop', 'llm_output']);
    assert.deepEqual(r.tools.map((x) => [x.names[0], x.optional]).sort(), [...PLUGIN_TOOL_NAMES].map((x) => [x, true]).sort());
    assert.deepEqual(r.diagnostics, []);
    const cfgPath = env.OPENCLAW_CONFIG_PATH; const base = JSON.parse(readFileSync(cfgPath, 'utf8'));
    for (const [cfg, ok] of [[{ mode: 'enforce', gateway: 'TD-A', agentAllowlists: { mizan: ['hq__task_read', 'broker__daftra_*'] } }, true], [{ mode: 'yolo' }, false], [{ bogus: 1 }, false], [{ agentAllowlists: { mizan: ['bad tool!'] } }, false],
      [{ observeAgents: ['main'], bindingCacheTtlMs: 5000, auditToControlPlane: true }, true], [{ bindingCacheTtlMs: 60000 }, false], [{ observeAgents: ['Main!'] }, false],
      [{ egress: { agents: { rawaj: { mode: 'open-with-dlp', until: '2026-12-31', reason: 'sprint' }, mimar: { mode: 'allowlist', list: 'research', domains: ['example.org'] } } } }, true],
      [{ nativeWebSearch: 'deny', runGuard: { newAgentSessions: 'hook-only', budget: { mode: 'enforce', main: 'observe', estOutputTokens: 4096 } }, usageMeter: { enabled: true, includeMain: false }, memoryGuard: { enabled: true, intervalMs: 60000, quarantineDir: '/tmp/q' } }, true],
      [{ runCeiling: { mode: 'enforce', main: 'off', maxModelCalls: 30 }, quotaGuard: { enabled: true, newAgents: 'enforce', mainBackground: 'observe' } }, true],
      [{ runCeiling: { main: 'always' } }, false], [{ quotaGuard: { mainBackground: 'yes' } }, false],
      [{ nativeWebSearch: 'sometimes' }, false], [{ runGuard: { newAgentSessions: 'all' } }, false], [{ memoryGuard: { bogus: 1 } }, false],
      [{ egress: { agents: { rawaj: { mode: 'wide-open' } } } }, false], [{ egress: { agents: { rawaj: { list: 'everything' } } } }, false], [{ egress: { agents: { rawaj: { mode: 'allowlist', bogus: 1 } } } }, false]]) {
      base.plugins.entries['basht-hq'].config = cfg; writeFileSync(cfgPath, JSON.stringify(base));
      assert.equal(oc('config', 'validate').status === 0, ok, JSON.stringify(cfg));
    }
  } finally { await rm(tmp, { recursive: true, force: true }); }
});
