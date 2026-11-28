// basht-hq plugin: registration contract, inertness, vendored-copy drift, audit export, and END-TO-END against the real broker
// service with a simulated OpenClaw host (hook -> Gateway audit row -> plugin tool -> attested broker call).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, existsSync, cpSync } from 'node:fs';
import { mkdtemp, mkdir, rm } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { registerBashtHq, resolveConfig } from '../lib/plugin.mjs';
import { BROKER_TOOLS } from '../lib/broker-tools.mjs';
import { startMockControlPlane } from './mock-control-plane.mjs';
import { signSnapshot, createControlsCache } from '../lib/vendor/hq-controls.mjs';
import { buildClaims, signAttestation, createMockAuditLedger, ATTEST_HEADER } from '../lib/vendor/hq-attestation.mjs';
import { createBrokerService } from '../../../skills/basht-daftra/scripts/daftra-broker-service.mjs';
import { FakeDaftra } from '../../../skills/basht-daftra/scripts/daftra-fake.test-helper.mjs';
import { WRITE_KEY, OP_SECRET, AGENT_TOKEN, OPERATOR_PASSWORD, TOTP_SEED, invoiceInput } from '../../../skills/basht-daftra/scripts/daftra-broker-service.test-helper.mjs';
import { loadProposal } from '../../../skills/basht-daftra/scripts/daftra-ledger.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const pluginDir = resolve(here, '..'); const repo = resolve(pluginDir, '../..');
const GW_SECRET = 'gw-secret-td-a-0123456789-0123456789-abcdef';
const CTRL = 'controls-secret-0123456789-0123456789-abcdef';
const CANARY = 'BASHT-CANARY-7f3a9c2e1b5d';
const CP_KEYS = generateKeyPairSync('ed25519');                   // control plane signs controls snapshots; verifiers get the public key
const CP_PUB = CP_KEYS.publicKey.export({ type: 'spki', format: 'pem' });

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
  assert.match(idx, /register\(api\) \{ registerBashtHq\(api\); \}/);
  assert.deepEqual(pkg.openclaw.extensions, ['./index.js']); assert.ok(existsSync(join(pluginDir, 'index.js')));
  assert.equal(manifest.configSchema.type, 'object'); assert.equal(manifest.configSchema.additionalProperties, false);
  const { api, hooks, tools } = fakeApi({});
  registerBashtHq(api, { env: {} });
  assert.deepEqual(Object.keys(hooks).sort(), ['after_tool_call', 'before_tool_call', 'gateway_start', 'gateway_stop']);
  assert.equal(hooks.before_tool_call[0].opts.matcher, undefined, 'no matcher: wildcards are not supported and every governed tool must be seen');
  assert.deepEqual(tools.map((t) => t.opts.name).sort(), [...manifest.contracts.tools].sort());
  assert.ok(tools.every((t) => t.opts.optional === true && manifest.toolMetadata[t.opts.name].optional === true), 'broker tools are opt-in');
  assert.deepEqual(BROKER_TOOLS.map((t) => t.name).sort(), [...manifest.contracts.tools].sort());
  for (const k of Object.keys(resolveConfig({}))) assert.ok(Object.hasOwn(manifest.configSchema.properties, k), 'config key in schema: ' + k);
  assert.equal(resolveConfig({}).mode, 'observe', 'observe-only by default'); assert.equal(resolveConfig({ mode: 'bogus' }).mode, 'observe');
});

test('inert: no boot path, image or CI deploy step installs or enables the plugin', () => {
  for (const f of ['entrypoint.sh', 'Dockerfile', 'Dockerfile.broker', 'src/server.js', 'railway.toml', 'skill-sync.sh'])
    assert.ok(!/basht-hq|plugins\/basht/.test(readFileSync(join(repo, f), 'utf8')), f + ' must not reference the plugin');
  const docker = readFileSync(join(repo, 'Dockerfile'), 'utf8');
  assert.ok(!/^COPY\s+(\.|plugins)\b/m.test(docker), 'the OpenClaw image does not copy plugins/');
});

test('vendored modules are byte-identical to the broker copies', () => {
  for (const f of readdirSync(join(pluginDir, 'lib/vendor')))
    assert.equal(readFileSync(join(pluginDir, 'lib/vendor', f), 'utf8'), readFileSync(join(repo, 'skills/basht-daftra/scripts', f), 'utf8'), f + ' drifted');
});

test('after_tool_call export: metadata + params digest only, main natives skipped, unknown outcome when the host gives none', async () => {
  const cp = await startMockControlPlane({ secrets: { 'td-a': GW_SECRET }, controlsSecret: CTRL });
  try {
    const { api, hooks } = fakeApi({ gatewayId: 'td-a', controlPlaneUrl: cp.url });
    const h = registerBashtHq(api, { env: { BASHT_HQ_GATEWAY_SECRET: GW_SECRET } });
    const after = hooks.after_tool_call[0].h;
    after({ toolName: 'exec', params: { command: 'cat secret' }, runId: 'r', toolCallId: 'c', result: 'x' }, { agentId: 'main' });
    after({ toolName: 'hq__task_update', params: { task_id: 't1', note: 'IBAN SA0380000000608010167519' }, runId: 'r', toolCallId: 'c2' }, { agentId: 'mizan', sessionKey: 'agent:mizan:x' });
    after({ toolName: 'read', params: { path: 'x' }, runId: 'r', toolCallId: 'c3', error: 'ENOENT' }, { agentId: 'mizan' });
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(cp.state.audit.length, 2);
    const [a, b] = cp.state.audit;
    assert.equal(a.outcome, 'unknown'); assert.equal(a.task_id, 't1'); assert.match(a.params_digest, /^[0-9a-f]{64}$/); assert.equal(b.outcome, 'error');
    assert.ok(!JSON.stringify(cp.state.audit).includes('SA0380000000608010167519') && !JSON.stringify(cp.state.audit).includes('agent:mizan:x'));
    assert.equal(h.exporter.stats.sent, 2);
  } finally { await cp.close(); }
});

// ------------------------------------------------------------------------------------------------------------------------
// End-to-end: simulated OpenClaw host + plugin + REAL broker service + mock control plane + mock Gateway audit ledger.
// ------------------------------------------------------------------------------------------------------------------------
async function world({ mode = 'enforce', holds = [] } = {}) {
  const clock = { t: Date.now() }; const now = () => clock.t;
  const snapshot = { version: 1, issued_at: new Date(clock.t).toISOString(), kill: [], holds };
  const cp = await startMockControlPlane({ secrets: { 'td-a': GW_SECRET }, controlsSecret: CP_KEYS.privateKey, snapshot,
    tasks: { t1: { task_id: 't1', tenant_id: 'nebras', assignee: 'mizan', state: 'in_progress' } }, grants: ['mizan|t1|broker__daftra_propose'] });
  const ledger = createMockAuditLedger({ now });
  const base = await mkdtemp(join(tmpdir(), 'basht-hq-e2e-')); const stateDir = join(base, 'broker-data'); await mkdir(stateDir, { mode: 0o700 });
  const fake = new FakeDaftra(); const outbound = [];
  const brokerFetch = async (url, init) => { const u = new URL(url); outbound.push(u.href); if (u.hostname.endsWith('daftra.com')) return fake.fetch(u, init); return new Response('<p>ZATCA</p>', { status: 200, headers: { 'content-type': 'text/html' } }); };
  const brokerControls = createControlsCache({ secret: CP_PUB, now }); brokerControls.applyPush(snapshot, signSnapshot(CP_KEYS.privateKey, snapshot));
  const broker = createBrokerService({ env: { DAFTRA_BASE_URL: 'https://nepras.daftra.com', DAFTRA_WRITE_API_KEY: WRITE_KEY, DAFTRA_APPROVAL_SECRET: OP_SECRET, BROKER_AGENT_TOKEN: AGENT_TOKEN,
    OPERATOR_PASSWORD, OPERATOR_TOTP_SEED: TOTP_SEED, BROKER_STATE_DIR: stateDir, BROKER_ALLOW_LOOPBACK_HOST: '1', BROKER_PREAUTH_RPS: '2000',
    BROKER_HQ_ENABLED: '1', BROKER_HQ_GATEWAYS: 'td-a', BROKER_HQ_GATEWAY_SECRET_TD_A: GW_SECRET, BROKER_HQ_CONTROLS_PUBLIC_KEY: CP_PUB, BROKER_HQ_DLP_CANARIES: CANARY },
  fetcher: brokerFetch, now, log: () => {}, publicHost: '127.0.0.1', privateHost: '127.0.0.1', publicPort: 0, privatePort: 0, hqAuditLedger: ledger, hqControls: brokerControls, hqSleep: async () => {} });
  const addr = await broker.listen();
  const gatewayEnv = { BASHT_HQ_GATEWAY_SECRET: GW_SECRET, BASHT_HQ_CONTROLS_PUBLIC_KEY: CP_PUB, DAFTRA_BROKER_TOKEN: AGENT_TOKEN };   // the TD-A host environment
  const { api, hooks, tools } = fakeApi({ mode, gatewayId: 'td-a', controlPlaneUrl: cp.url, brokerUrl: `http://127.0.0.1:${addr.private.port}`, allowLoopback: true, egress: { canaries: [CANARY] } });
  const plugin = registerBashtHq(api, { env: gatewayEnv, now });
  await plugin.controls.refresh();
  let seq = 0;
  // what the OpenClaw host does for one tool call: before_tool_call gate -> audit row -> execute -> after_tool_call
  async function hostToolCall(agentId, toolName, params) {
    const runId = 'run-' + agentId; const toolCallId = 'call-' + (++seq); const sessionKey = `agent:${agentId}:hq:main`;
    const ctx = { agentId, runId, sessionKey, toolCallId };
    let gate = hooks.before_tool_call[0].h({ toolName, params, runId, toolCallId }, ctx); if (gate instanceof Promise) gate = await gate;
    if (gate?.block) return { blocked: gate.blockReason };
    ledger.recordToolStarted({ agentId, runId, toolCallId, toolName, sessionKey });        // Gateway: tool.execution.started
    const t = tools.find((x) => x.opts.name === toolName);
    const out = await t.factory({ agentId, runId, sessionKey }).execute(toolCallId, gate?.params ?? params);
    ledger.recordToolFinished({ agentId, runId, toolCallId, toolName });
    return out.details;
  }
  // what a process OUTSIDE a tool call (main's exec: curl + the secret it read from the host) can do
  function forgeDirect(path, bodyObj, claimsOver) {
    const body = JSON.stringify(bodyObj);
    const claims = buildClaims({ gatewayId: 'td-a', runId: 'run-mizan', toolCallId: 'call-forged', sessionKey: '', taskId: '', method: 'POST', path, body, now: clock.t, ...claimsOver });
    return fetch(`http://127.0.0.1:${addr.private.port}${path}`, { method: 'POST', headers: { Authorization: 'Bearer ' + gatewayEnv.DAFTRA_BROKER_TOKEN, 'Content-Type': 'application/json', [ATTEST_HEADER]: signAttestation(gatewayEnv.BASHT_HQ_GATEWAY_SECRET, claims) }, body }).then((r) => r.json());
  }
  const pushDirect = (snap, signature) => fetch(`http://127.0.0.1:${addr.private.port}/v1/hq/controls/push`, { method: 'POST', headers: { Authorization: 'Bearer ' + gatewayEnv.DAFTRA_BROKER_TOKEN, 'Content-Type': 'application/json' }, body: JSON.stringify({ snapshot: snap, signature }) }).then((r) => r.json());
  return { cp, ledger, broker, plugin, outbound, fake, hostToolCall, forgeDirect, pushDirect, gatewayEnv, ledgerRows: ledger.events,
    async stop() { plugin.controls.stop(); await broker.close(); await cp.close(); await rm(base, { recursive: true, force: true }); } };
}

test('E2E: mizan\'s real tool call reaches the broker with an attested identity; main\'s exec cannot forge one', async () => {
  const w = await world();
  try {
    const ok = await w.hostToolCall('mizan', 'broker__web_fetch_allowlisted', { url: 'https://zatca.gov.sa/en/vat' });
    assert.equal(ok.ok, true, JSON.stringify(ok)); assert.equal(ok.result.text, '<p>ZATCA</p>');
    // main runs exec (fast path, allowed and untouched) and from inside it forges a broker call as mizan with the host secret:
    const forged = await w.forgeDirect('/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/' }, { agentId: 'mizan', toolName: 'broker__web_fetch_allowlisted' });
    assert.equal(forged.refused, 'AUDIT_NO_TOOL_CALL');
    const asMain = await w.forgeDirect('/v1/propose', { type: 'sales_invoice', input: invoiceInput }, { agentId: 'main', runId: 'run-main', toolName: 'broker__daftra_propose' });
    assert.equal(asMain.refused, 'AUDIT_NO_TOOL_CALL', 'even main\'s own identity needs a real tool call');
    // replay of mizan's (finished) real call id
    const replay = await w.forgeDirect('/v1/hq/web_fetch', { url: 'https://zatca.gov.sa/' }, { agentId: 'mizan', runId: 'run-mizan', toolCallId: 'call-1', sessionKey: 'agent:mizan:hq:main', toolName: 'broker__web_fetch_allowlisted' });
    assert.ok(['AUDIT_CALL_FINISHED', 'AUDIT_CALL_REUSED'].includes(replay.refused), replay.refused);
    assert.equal(w.outbound.filter((u) => u.includes('zatca')).length, 1, 'only the real call went out');
  } finally { await w.stop(); }
});

test('E2E: governed proposal — task + grant checked by the hook, actor derived by the broker from the verified identity', async () => {
  const w = await world();
  try {
    const p = await w.hostToolCall('mizan', 'broker__daftra_propose', { type: 'sales_invoice', input: invoiceInput, task_id: 't1' });
    assert.equal(p.ok, true, JSON.stringify(p));
    assert.equal((await loadProposal(p.result.proposal_id, w.broker._brokerEnv)).actor, 'agent:mizan@td-a');
    assert.match((await w.hostToolCall('mizan', 'broker__daftra_propose', { type: 'sales_invoice', input: invoiceInput })).blocked, /TASK_REQUIRED/);
    assert.match((await w.hostToolCall('miyar', 'broker__daftra_propose', { type: 'sales_invoice', input: invoiceInput, task_id: 't1' })).blocked, /TASK_MISMATCH/);
    assert.match((await w.hostToolCall('mizan', 'broker__web_fetch_allowlisted', { url: `https://zatca.gov.sa/?x=${CANARY}` })).blocked, /DLP_CANARY/);
    assert.equal(w.fake.posts.length, 0, 'a proposal never writes to Daftra');
  } finally { await w.stop(); }
});

test('E2E: an oversight hold is enforced by the hook AND by the broker (defence in depth when the hook only observes)', async () => {
  const holds = [{ hold_id: 'h1', scope: 'task', id: 't1', active: true }];
  const enforce = await world({ holds });
  try {
    assert.match((await enforce.hostToolCall('mizan', 'broker__daftra_propose', { type: 'sales_invoice', input: invoiceInput, task_id: 't1' })).blocked, /OVERSIGHT_HOLD/);
    assert.equal((await enforce.hostToolCall('mizan', 'broker__daftra_read', { path: '/api2/invoices/3.json', task_id: 't1' })).ok, true, 'reads continue');
  } finally { await enforce.stop(); }
  // main's exec holds everything on the TD-A host (gateway secret, broker token, controls PUBLIC key) and tries to lift the hold
  const atk = await world({ holds });
  try {
    const lifted = { version: 99, issued_at: new Date().toISOString(), kill: [], holds: [] };
    for (const sig of [signSnapshot(atk.gatewayEnv.BASHT_HQ_GATEWAY_SECRET, lifted), signSnapshot(atk.gatewayEnv.BASHT_HQ_CONTROLS_PUBLIC_KEY, lifted), signSnapshot(atk.gatewayEnv.DAFTRA_BROKER_TOKEN, lifted)])
      assert.equal((await atk.pushDirect(lifted, sig)).refused, 'BAD_SNAPSHOT');
    assert.equal(atk.plugin.controls.applyPush(lifted, signSnapshot(atk.gatewayEnv.BASHT_HQ_GATEWAY_SECRET, lifted)), false, 'nor in the plugin cache');
    assert.equal(atk.broker._hq.controls.activeHold({ taskId: 't1' }).hold_id, 'h1');
  } finally { await atk.stop(); }
  const observe = await world({ mode: 'observe', holds });
  try {
    const r = await observe.hostToolCall('mizan', 'broker__daftra_propose', { type: 'sales_invoice', input: invoiceInput, task_id: 't1' });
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
    const { writeFileSync } = await import('node:fs');
    for (const [cfg, ok] of [[{ mode: 'enforce', gatewayId: 'td-a' }, true], [{ mode: 'yolo' }, false], [{ bogus: 1 }, false]]) {
      base.plugins.entries['basht-hq'].config = cfg; writeFileSync(cfgPath, JSON.stringify(base));
      assert.equal(oc('config', 'validate').status === 0, ok, JSON.stringify(cfg));
    }
  } finally { await rm(tmp, { recursive: true, force: true }); }
});
