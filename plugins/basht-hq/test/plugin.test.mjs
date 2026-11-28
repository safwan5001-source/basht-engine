// basht-hq plugin: registration contract, inertness, vendored-copy drift, audit export, and END-TO-END against the real broker
// service and the control-plane CONTRACT mock, with a simulated OpenClaw host (hook -> Gateway audit row -> plugin tool -> attested
// broker call), including the operator direct-invoke path (E-07) and the session<->task binding (E-16).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, existsSync, cpSync, writeFileSync } from 'node:fs';
import { mkdtemp, mkdir, rm } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { registerBashtHq, resolveConfig } from '../lib/plugin.mjs';
import { BROKER_TOOLS } from '../lib/broker-tools.mjs';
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
const CP_TDA = 'tda-contract-secret-0123456789-0123456789-ab';        // control plane HQ_GATEWAY_TDA_SECRET (TD-A host + broker)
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
  assert.deepEqual(Object.keys(hooks).sort(), ['after_tool_call', 'before_tool_call', 'gateway_start', 'gateway_stop']);
  assert.equal(hooks.before_tool_call[0].opts.matcher, undefined, 'no matcher: wildcards are not supported and every governed tool must be seen');
  assert.deepEqual(tools.map((t) => t.opts.name).sort(), [...manifest.contracts.tools].sort());
  assert.ok(tools.every((t) => t.opts.optional === true && manifest.toolMetadata[t.opts.name].optional === true), 'broker tools are opt-in');
  assert.deepEqual(BROKER_TOOLS.map((t) => t.name).sort(), [...manifest.contracts.tools].sort());
  for (const k of Object.keys(resolveConfig({}))) assert.ok(Object.hasOwn(manifest.configSchema.properties, k), 'config key in schema: ' + k);
  assert.equal(resolveConfig({}).mode, 'observe', 'observe-only by default'); assert.equal(resolveConfig({ mode: 'bogus' }).mode, 'observe');
  assert.equal(resolveConfig({}).requireSessionBinding, true); assert.equal(resolveConfig({ gateway: 'x' }).gateway, 'TD-A');
});

test('inert: no boot path, image or CI deploy step installs or enables the plugin', () => {
  for (const f of ['entrypoint.sh', 'Dockerfile', 'Dockerfile.broker', 'src/server.js', 'railway.toml', 'skill-sync.sh'])
    assert.ok(!/basht-hq|plugins\/basht/.test(readFileSync(join(repo, f), 'utf8')), f + ' must not reference the plugin');
  assert.ok(!/^COPY\s+(\.|plugins)\b/m.test(readFileSync(join(repo, 'Dockerfile'), 'utf8')), 'the OpenClaw image does not copy plugins/');
});

test('vendored modules are byte-identical to the broker copies (broker/hq/lib)', () => {
  const vendored = readdirSync(join(pluginDir, 'lib/vendor')).sort();
  assert.deepEqual(vendored, ['hq-attestation.mjs', 'hq-cp-client.mjs', 'hq-dlp.mjs', 'hq-effects.mjs', 'hq-egress.mjs', 'hq-preflight.mjs']);
  for (const f of vendored) assert.equal(readFileSync(join(pluginDir, 'lib/vendor', f), 'utf8'), readFileSync(join(repo, 'broker/hq/lib', f), 'utf8'), f + ' drifted');
});

test('after_tool_call export: metadata + params digest only (to the Gateway log: R1 has no gateway audit-append route)', () => {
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
  const cp = await startMockControlPlane({ keys: { 'TD-A': [CP_TDA] }, access: { mizan: ['nebras'], main: ['nebras'], rawaj: ['nebras'] },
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
  hqControlPlane: { 'TD-A': createControlPlaneClient({ baseUrl: cp.url, gateway: 'TD-A', secretEnv: 'BROKER_CP_KEY', env: { BROKER_CP_KEY: CP_TDA } }) }, hqSleep: async () => {} });
  const addr = await broker.listen();
  const gatewayEnv = { BASHT_HQ_GATEWAY_SECRET: GW_SECRET, BASHT_HQ_CP_SECRET: CP_TDA, DAFTRA_BROKER_TOKEN: AGENT_TOKEN };   // the TD-A host environment
  const { api, hooks, tools, logs } = fakeApi({ mode, gateway: 'TD-A', controlPlaneUrl: cp.url, brokerUrl: `http://127.0.0.1:${addr.private.port}`, allowLoopback: true, egress: { canaries: [CANARY] },
    agentAllowlists: { mizan: ['broker__web_fetch_allowlisted', 'broker__daftra_read', 'broker__daftra_status', 'broker__daftra_propose'], rawaj: ['broker__daftra_read'] } });
  registerBashtHq(api, { env: gatewayEnv, now });
  let seq = 0;
  // what the control plane does when it wakes an agent for a task: a hook session bound to (tenant, task)
  const wake = (agentId, taskId, tenant = 'nebras') => { const k = `agent:${agentId}:hook:${++seq}`; cp.owner.bind(agentId, k, tenant, taskId); return k; };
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
    return out.details;
  }
  // a process OUTSIDE a tool call (main's exec: curl + the secrets it read from the host)
  function forgeDirect(path, bodyObj, claimsOver) {
    const body = JSON.stringify(bodyObj);
    const claims = buildClaims({ gatewayId: 'TD-A', runId: 'run-mizan', toolCallId: 'call-forged', sessionKey: '', taskId: '', method: 'POST', path, body, now: clock.t, ...claimsOver });
    return fetch(`http://127.0.0.1:${addr.private.port}${path}`, { method: 'POST', headers: { Authorization: 'Bearer ' + gatewayEnv.DAFTRA_BROKER_TOKEN, 'Content-Type': 'application/json', [ATTEST_HEADER]: signAttestation(gatewayEnv.BASHT_HQ_GATEWAY_SECRET, claims) }, body }).then((r) => r.json());
  }
  return { cp, ledger, broker, outbound, fake, logs, wake, hostToolCall, forgeDirect,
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
test('real OpenClaw loads the plugin: 4 typed hooks, 4 optional tools, no diagnostics; config schema enforced', { timeout: 600_000 }, async (t) => {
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
    const insp = oc('plugins', 'inspect', 'basht-hq', '--runtime', '--json');
    assert.equal(insp.status, 0, insp.stderr);
    const r = JSON.parse(insp.stdout);
    assert.equal(r.plugin.status, 'loaded');
    assert.deepEqual(r.typedHooks.map((h) => h.name).sort(), ['after_tool_call', 'before_tool_call', 'gateway_start', 'gateway_stop']);
    assert.deepEqual(r.tools.map((x) => [x.names[0], x.optional]).sort(), BROKER_TOOLS.map((x) => [x.name, true]).sort());
    assert.deepEqual(r.diagnostics, []);
    const cfgPath = env.OPENCLAW_CONFIG_PATH; const base = JSON.parse(readFileSync(cfgPath, 'utf8'));
    for (const [cfg, ok] of [[{ mode: 'enforce', gateway: 'TD-A', agentAllowlists: { mizan: ['hq__task_read', 'broker__daftra_*'] } }, true], [{ mode: 'yolo' }, false], [{ bogus: 1 }, false], [{ agentAllowlists: { mizan: ['bad tool!'] } }, false]]) {
      base.plugins.entries['basht-hq'].config = cfg; writeFileSync(cfgPath, JSON.stringify(base));
      assert.equal(oc('config', 'validate').status === 0, ok, JSON.stringify(cfg));
    }
  } finally { await rm(tmp, { recursive: true, force: true }); }
});
