// basht-hq — the supervised internal pilot (L1) config for mizan, rawaj and ibdaa (plugins/basht-hq/pilot/l1-mizan-rawaj-ibdaa.json).
// Checks that the NON-SECRET config the owner pastes into BASHT_HQ_PLUGIN_CONFIG:
//   * passes the wrapper's own validator (src/hq-plugin.js parseHqPluginConfig) and the plugin's resolveConfig with no fail-closed warning;
//   * allow-lists ONLY tools this plugin actually registers (PLUGIN_TOOL_NAMES: no wildcard, nothing a spec names but nobody implements);
//   * stays inside each agent's shipped spec (alsoAllow, not denied), so OpenClaw shows the agent exactly these governed tools;
//   * is read-only / proposal-only: no effectful broker tool, no task creation, grant request or knowledge proposal for any pilot agent;
//   * keeps main observe-only and every pilot agent enforced, with the curated egress lists (official for mizan, research for rawaj/ibdaa);
//   * (with OPENCLAW_PACKAGE_ROOT) is accepted by the REAL OpenClaw config schema (`config validate`).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync, writeFileSync, cpSync } from 'node:fs';
import { mkdtemp, mkdir, rm } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { registerBashtHq, resolveConfig, PLUGIN_TOOL_NAMES } from '../lib/plugin.mjs';
import { classify } from '../lib/risk.mjs';
import { parseHqPluginConfig } from '../../../src/hq-plugin.js';

const pluginDir = fileURLToPath(new URL('..', import.meta.url));
const repo = fileURLToPath(new URL('../../..', import.meta.url));
const RAW = readFileSync(join(pluginDir, 'pilot', 'l1-mizan-rawaj-ibdaa.json'), 'utf8');
const CFG = JSON.parse(RAW);
const PILOT = ['mizan', 'rawaj', 'ibdaa'];
const SPEC = Object.fromEntries(PILOT.map((id) => [id, JSON.parse(readFileSync(join(repo, 'hq-agents', id, 'spec.json'), 'utf8'))]));
const matches = (tool, list) => list.some((p) => (p.endsWith('*') ? tool.startsWith(p.slice(0, -1)) : tool === p));
const HOOK = (a) => `agent:${a}:hook:hq:00000000-0000-4000-8000-000000000001`;
const WITHHELD = ['hq__task_create', 'hq__grant_request', 'hq__knowledge_propose', 'hq__egress_request', 'broker__daftra_propose', 'broker__web_fetch', 'broker__web_search',
  'broker__attachment_stage', 'broker__visual_check', 'hq__audit_read', 'hq__oversight_alert', 'hq__evidence_request', 'hq__task_delegate', 'hq__org_status'];

function load() {
  const warns = [];
  const api = { id: 'basht-hq', pluginConfig: CFG, config: {}, logger: { info() {}, warn: (l) => warns.push(JSON.parse(l)) }, on() {}, registerTool() {} };
  const r = registerBashtHq(api, { env: {}, fetcher: async () => { throw new Error('offline'); } });
  return { ...r, warns };
}

test('pilot config: wrapper validator accepts it, no secret-shaped value, resolveConfig has no fail-closed warning', () => {
  const p = parseHqPluginConfig(RAW);
  assert.equal(p.error, undefined, p.error); assert.deepEqual(p.config, CFG);
  const c = resolveConfig(CFG);
  assert.deepEqual(c.warnings, []);
  assert.equal(c.mode, 'enforce'); assert.deepEqual(c.observeAgents, ['main']); assert.equal(c.requireSessionBinding, true);
  assert.equal(c.runGuard.newAgentSessions, 'hook-only'); assert.equal(c.nativeWebSearch, 'deny');
  const { warns, runCeiling, egress } = load();
  assert.deepEqual(warns.map((w) => w.evt).sort(), ['hq_observe_only'], 'only the expected "main observed" notice: ' + JSON.stringify(warns));
  assert.deepEqual(runCeiling.warnings, []); assert.deepEqual(egress.configWarnings, []);
  assert.deepEqual(Object.keys(CFG.agentAllowlists).sort(), [...PILOT].sort(), 'no allowlist for any other agent (they get no governed tool)');
});

test('pilot config: every allow-listed tool is IMPLEMENTED by this plugin (exact name, no wildcard), classified, and inside the agent\'s shipped spec', () => {
  for (const id of PILOT) {
    const t = SPEC[id].entry.tools;
    for (const tool of CFG.agentAllowlists[id]) {
      assert.ok(!tool.endsWith('*'), `${id}: ${tool} is a wildcard`);
      assert.ok(PLUGIN_TOOL_NAMES.includes(tool), `${id}: ${tool} is not implemented by the plugin`);
      assert.ok(classify(tool), `${id}: ${tool} is unclassified`);
      assert.ok(matches(tool, t.alsoAllow), `${id}: ${tool} is not in the spec's alsoAllow`);
      assert.ok(!matches(tool, t.deny), `${id}: ${tool} is denied by the spec`);
    }
  }
});

test('pilot config: read-only / proposal-only — no effectful broker tool, nothing withheld reaches a pilot agent, native web is denied', () => {
  const { policy } = load();
  const eff = new Set(['financial', 'external-effect', 'cost']);
  for (const id of PILOT) {
    for (const tool of CFG.agentAllowlists[id]) assert.ok(!eff.has(classify(tool).risk), `${id}: ${tool} has an external effect`);
    for (const tool of WITHHELD) {
      const d = policy.decideSync({ toolName: tool, params: { task_id: '00000000-0000-4000-8000-000000000001' } }, { agentId: id, sessionKey: HOOK(id) });
      assert.equal(d.action, 'block', `${id} ${tool}`); assert.equal(d.code, 'NOT_IN_AGENT_ALLOWLIST', `${id} ${tool}: ${d.code}`);
    }
    assert.equal(policy.decideSync({ toolName: 'web_fetch', params: { url: 'https://zatca.gov.sa/' } }, { agentId: id, sessionKey: HOOK(id) }).code, 'NATIVE_WEB_FETCH_DENIED');
    assert.equal(policy.decideSync({ toolName: 'web_search', params: { query: 'vat' } }, { agentId: id, sessionKey: HOOK(id) }).code, 'NATIVE_WEB_SEARCH_DENIED');
    // an allowed governed tool is not refused synchronously: it goes on to the live session-binding / control-plane checks
    const d = policy.decideSync({ toolName: 'hq__knowledge_search', params: { query: 'x' } }, { agentId: id, sessionKey: HOOK(id) });
    assert.ok(d.pending && d.bind, `${id} knowledge_search must need a bound session`);
    assert.equal(policy.decideSync({ toolName: 'hq__knowledge_search', params: { query: 'x' } }, { agentId: id }).code, 'NO_SESSION');
  }
  // main stays observe-only (logged, never blocked); the pilot agents are enforced
  assert.equal(policy.observing('main'), true);
  for (const id of PILOT) assert.equal(policy.observing(id), false);
});

test('pilot config: curated egress — mizan official sources, rawaj research sources, ibdaa has no fetch tool at all', async () => {
  const { policy } = load();
  const fetch = (agent, url) => policy.decideSync({ toolName: 'broker__web_fetch_allowlisted', params: { url } }, { agentId: agent, sessionKey: HOOK(agent) });
  // a host OUTSIDE the curated list is only possible through an owner-approved temporary grant, asked of the control plane: without one
  // (here: no control-plane key at all) the call is blocked
  const offList = async (agent, url) => { const d = fetch(agent, url); assert.equal(d.grantHost, new URL(url).hostname, `${agent} ${url}`); const r = await policy.decideAsync(d); assert.equal(r.action, 'block', `${agent} ${url}`); };
  assert.ok(fetch('mizan', 'https://zatca.gov.sa/ar/RulesRegulations/Pages/default.aspx').pending, 'mizan: zatca.gov.sa');
  await offList('mizan', 'https://support.google.com/adspolicy/');
  assert.ok(fetch('rawaj', 'https://support.google.com/adspolicy/answer/6008942').pending, 'rawaj: ad-policy pages');
  assert.ok(fetch('rawaj', 'https://businesshelp.snapchat.com/').pending);
  await offList('rawaj', 'https://zatca.gov.sa/');
  await offList('rawaj', 'https://example.com/');
  assert.equal(fetch('ibdaa', 'https://www.w3.org/TR/alreq/').code, 'NOT_IN_AGENT_ALLOWLIST');
  assert.equal(fetch('rawaj', 'https://support.google.com/?q=SA0380000000608010167519').action, 'block', 'DLP on the URL');
});

test('pilot config: accepted by the REAL OpenClaw plugin config schema (config validate)', { timeout: 600_000 }, async (t) => {
  const root = process.env.OPENCLAW_PACKAGE_ROOT;
  if (!root || !existsSync(join(root, 'openclaw.mjs'))) return t.skip('OPENCLAW_PACKAGE_ROOT not set');
  const tmp = await mkdtemp(join(tmpdir(), 'basht-hq-pilot-'));
  try {
    cpSync(pluginDir, join(tmp, 'basht-hq'), { recursive: true });
    const env = { ...process.env, HOME: join(tmp, 'home'), OPENCLAW_STATE_DIR: join(tmp, 'state'), OPENCLAW_CONFIG_PATH: join(tmp, 'state', 'openclaw.json') };
    await mkdir(env.HOME, { recursive: true });
    const oc = (...args) => spawnSync(process.execPath, [join(root, 'openclaw.mjs'), ...args], { cwd: tmp, env, encoding: 'utf8', timeout: 240_000 });
    const inst = oc('plugins', 'install', '--link', join(tmp, 'basht-hq'), '--force', '--accept-capabilities');
    assert.equal(inst.status, 0, inst.stdout + inst.stderr);
    const c = JSON.parse(readFileSync(env.OPENCLAW_CONFIG_PATH, 'utf8'));
    c.plugins.entries['basht-hq'] = { ...c.plugins.entries['basht-hq'], enabled: true, hooks: { allowConversationAccess: true }, config: CFG };
    writeFileSync(env.OPENCLAW_CONFIG_PATH, JSON.stringify(c));
    const v = oc('config', 'validate');
    assert.equal(v.status, 0, v.stdout + v.stderr);
    // control: the same schema refuses a wildcard-free but unknown key (so the pass above is a real schema check)
    writeFileSync(env.OPENCLAW_CONFIG_PATH, JSON.stringify({ ...c, plugins: { ...c.plugins, entries: { ...c.plugins.entries, 'basht-hq': { ...c.plugins.entries['basht-hq'], config: { ...CFG, bogus: 1 } } } } }));
    assert.notEqual(oc('config', 'validate').status, 0, 'an unknown key is refused');
  } finally { await rm(tmp, { recursive: true, force: true }); }
});
