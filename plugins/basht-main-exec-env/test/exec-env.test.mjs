import test from 'node:test';
import assert from 'node:assert/strict';
import { resolveConfig, buildExecEnv, isHardDenied, registerMainExecEnv, DEFAULT_ALLOW, PLUGIN_ID } from '../lib/exec-env.mjs';

const GW_ENV = {
  OPENCLAW_GATEWAY_TOKEN: 'gw-token-aaaaaaaaaaaaaaaa', BASHT_HQ_CP_SECRET: 'cp-secret-bbbbbbbbbbbbbbbb', BASHT_HQ_GATEWAY_SECRET: 'attest-cccccccccccccccc',
  ANTHROPIC_API_KEY: 'sk-ant-dddddddddddddddd', OPENAI_API_KEY: 'sk-eeeeeeeeeeeeeeee', SETUP_PASSWORD: 'setup-ffffffffffffffff',
  DAFTRA_BROKER_TOKEN: 'main-own-broker-bearer-1111', DAFTRA_BROKER_URL: 'http://broker.internal:8080', DAFTRA_BASE_URL: 'https://x.daftra.com',
  DAFTRA_API_KEY: 'daftra-api-key-gggggggg', TZ: 'Asia/Riyadh', PATH: '/usr/bin',
};

test('default allowlist forwards only main own values, never gateway secrets', () => {
  const cfg = resolveConfig({});
  const out = buildExecEnv(cfg, { host: 'sandbox', agentId: 'main' }, GW_ENV);
  assert.deepEqual(Object.keys(out).sort(), ['DAFTRA_BASE_URL', 'DAFTRA_BROKER_TOKEN', 'DAFTRA_BROKER_URL', 'TZ']);
});

test('hard deny wins over allow and set; warnings are reported without values', () => {
  const cfg = resolveConfig({ allow: ['OPENCLAW_GATEWAY_TOKEN', 'BASHT_HQ_CP_SECRET', 'BASHT_HQ_GATEWAY_SECRET', 'ANTHROPIC_API_KEY', 'SETUP_PASSWORD', 'DAFTRA_API_KEY', 'FOO_SECRET', 'DAFTRA_BROKER_TOKEN'],
    set: { OPENCLAW_GATEWAY_TOKEN: 'x', BASHT_HQ_CP_SECRET: 'y', OPENAI_API_KEY: 'z', KEEP: 'ok' } });
  assert.deepEqual(cfg.allow, ['DAFTRA_BROKER_TOKEN']);
  assert.deepEqual(cfg.set, { KEEP: 'ok' });
  assert.ok(cfg.warnings.length >= 9);
  assert.ok(!JSON.stringify(cfg.warnings).includes('gw-token'));
  const out = buildExecEnv(cfg, { host: 'sandbox', agentId: 'main' }, GW_ENV);
  assert.deepEqual(out, { DAFTRA_BROKER_TOKEN: GW_ENV.DAFTRA_BROKER_TOKEN, KEEP: 'ok' });
});

test('isHardDenied covers prefixes and secret-looking names', () => {
  for (const n of ['OPENCLAW_GATEWAY_TOKEN', 'OPENCLAW_MCP_TOKEN', 'BASHT_HQ_CP_SECRET', 'BASHT_BRIDGE_SECRET', 'ANTHROPIC_API_KEY', 'AWS_ACCESS_KEY_ID', 'RAILWAY_TOKEN', 'MY_PASSWORD', 'X_PRIVATE_KEY', 'LAB_MOCK_API_TOKEN', 'BROKER_AGENT_TOKEN', 'GITHUB_TOKEN', 'DAFTRA_APPROVAL_SECRET']) assert.ok(isHardDenied(n), n);
  for (const n of ['DAFTRA_BROKER_TOKEN', 'DAFTRA_BROKER_URL', 'TZ', 'LANG', 'CHROMIUM_PATH']) assert.ok(!isHardDenied(n), n);
  assert.ok(!DEFAULT_ALLOW.some(isHardDenied));
});

test('only host sandbox and only configured agents; host exec is never widened', () => {
  const cfg = resolveConfig({});
  assert.equal(buildExecEnv(cfg, { host: 'gateway', agentId: 'main' }, GW_ENV), undefined);
  assert.equal(buildExecEnv(cfg, { host: 'node', agentId: 'main' }, GW_ENV), undefined);
  assert.equal(buildExecEnv(cfg, { host: 'sandbox', agentId: 'mizan' }, GW_ENV), undefined);
  assert.equal(buildExecEnv(cfg, { host: 'sandbox' }, GW_ENV), undefined);
  assert.ok(buildExecEnv(resolveConfig({ agents: ['mizan'] }), { host: 'sandbox', agentId: 'mizan' }, GW_ENV));
});

test('invalid agents/names fall back or are dropped', () => {
  assert.deepEqual(resolveConfig({ agents: ['Main!'] }).agents, ['main']);
  assert.deepEqual(resolveConfig({ allow: ['lower', 'A=B', 'OK_NAME'] }).allow, ['OK_NAME']);
  assert.deepEqual(resolveConfig({ set: { A: 'x\0y', B: 5 } }).set, {});
});

test('OPENCLAW_WORKSPACE_DIR only as a static absolute path', () => {
  assert.deepEqual(resolveConfig({ set: { OPENCLAW_WORKSPACE_DIR: '/data/.basht-sandbox/x/workspace' } }).set, { OPENCLAW_WORKSPACE_DIR: '/data/.basht-sandbox/x/workspace' });
  assert.deepEqual(resolveConfig({ set: { OPENCLAW_WORKSPACE_DIR: 'relative' } }).set, {});
  assert.deepEqual(resolveConfig({ allow: ['OPENCLAW_WORKSPACE_DIR'] }).allow, []);
});

test('a secret smuggled as a literal in set is dropped', () => {
  const cfg = resolveConfig({ allow: [], set: { INNOCENT: GW_ENV.OPENCLAW_GATEWAY_TOKEN } });
  assert.equal(buildExecEnv(cfg, { host: 'sandbox', agentId: 'main' }, GW_ENV), undefined);
});

test('a forwarded variable whose value equals a hard-denied secret is dropped', () => {
  const env = { ...GW_ENV, DAFTRA_BROKER_TOKEN: GW_ENV.OPENCLAW_GATEWAY_TOKEN };
  const out = buildExecEnv(resolveConfig({}), { host: 'sandbox', agentId: 'main' }, env);
  assert.ok(!('DAFTRA_BROKER_TOKEN' in out));
});

test('register wires resolve_exec_env, logs names only, warns on unsandboxed main', () => {
  const logs = []; const hooks = {};
  const api = { pluginConfig: {}, on: (n, f) => { hooks[n] = f; }, logger: { info: (m) => logs.push(m), warn: (m) => logs.push(m) } };
  registerMainExecEnv(api, { env: GW_ENV });
  assert.equal(typeof hooks.resolve_exec_env, 'function');
  const out = hooks.resolve_exec_env({ host: 'sandbox' }, { agentId: 'main' });
  assert.equal(out.DAFTRA_BROKER_TOKEN, GW_ENV.DAFTRA_BROKER_TOKEN);
  assert.equal(hooks.resolve_exec_env({ host: 'gateway' }, { agentId: 'main' }), undefined);
  const text = logs.join('\n');
  assert.ok(text.includes('exec_not_sandboxed') && text.includes('exec_env_forwarded'));
  for (const v of Object.values(GW_ENV)) assert.ok(!text.includes(v), 'no value is ever logged');
  assert.equal(PLUGIN_ID, 'basht-main-exec-env');
});

test('P2-R M9: generic credential-shaped names are hard-denied; main\'s own DAFTRA_BROKER_TOKEN stays forwardable', async () => {
  const { isHardDenied, DEFAULT_ALLOW } = await import('../lib/exec-env.mjs');
  for (const n of ['SLACK_BOT_TOKEN', 'SENTRY_DSN', 'DATABASE_URL', 'REDIS_URL', 'PGPASSWORD', 'MY_AUTH', 'X_ACCESS_KEY', 'APP_SIGNING_KEY', 'GITHUB_PAT'])
    assert.equal(isHardDenied(n), true, n);
  for (const n of DEFAULT_ALLOW) assert.equal(isHardDenied(n), false, n);
  for (const n of ['BROKER_AGENT_TOKEN', 'GH_TOKEN']) assert.equal(isHardDenied(n), true, n);
});
