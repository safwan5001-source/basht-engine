// Signed control-plane client: HMAC with a per-gateway secret read by env-var NAME; never leaks the value.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createControlPlaneClient, ControlPlaneError, cpCanonical, cpSign, verifyControlPlaneRequest } from '../lib/vendor/hq-cp-client.mjs';
import { startMockControlPlane } from './mock-control-plane.mjs';

const SECRET = 'gw-secret-td-a-0123456789-0123456789-abcdef';
const CTRL = 'controls-secret-0123456789-0123456789-abcdef';

test('requests are signed and accepted by the verifier; the secret comes from the named env var only', async () => {
  const cp = await startMockControlPlane({ secrets: { 'td-a': SECRET }, controlsSecret: CTRL, tasks: { t1: { task_id: 't1', assignee: 'mizan', state: 'assigned', tenant_id: 'nebras' } }, grants: ['mizan|t1|broker__daftra_propose'] });
  try {
    const c = createControlPlaneClient({ baseUrl: cp.url, gatewayId: 'td-a', secretEnv: 'HQ_TEST_SECRET', env: { HQ_TEST_SECRET: SECRET } });
    assert.equal(c.configured(), true);
    assert.equal((await c.getTask('t1')).assignee, 'mizan');
    assert.equal((await c.checkGrant({ agent_id: 'mizan', task_id: 't1', tool: 'broker__daftra_propose' })).active, true);
    assert.equal((await c.getBudget('mizan')).exceeded, false);
    assert.ok((await c.getControls()).signature.startsWith('v1='));
    await c.appendAudit({ tool: 'x' }); assert.equal(cp.state.audit.length, 1);
    await assert.rejects(c.getTask('missing'), (e) => e instanceof ControlPlaneError && e.status === 404);
    const wrong = createControlPlaneClient({ baseUrl: cp.url, gatewayId: 'td-a', secretEnv: 'HQ_TEST_SECRET', env: { HQ_TEST_SECRET: 'x'.repeat(40) } });
    await assert.rejects(wrong.getTask('t1'), (e) => e.status === 401);
    assert.deepEqual(cp.state.refused, ['bad_signature']);
    const missing = createControlPlaneClient({ baseUrl: cp.url, gatewayId: 'td-a', secretEnv: 'HQ_TEST_SECRET', env: {} });
    assert.equal(missing.configured(), false);
    await assert.rejects(missing.getTask('t1'), (e) => e.code === 'CP_NOT_CONFIGURED' && !String(e.message).includes(SECRET));
  } finally { await cp.close(); }
});

test('timeouts and unreachable control planes surface as typed errors; bad configuration is refused', async () => {
  const cp = await startMockControlPlane({ secrets: { 'td-a': SECRET }, controlsSecret: CTRL, delayMs: 300 });
  try {
    const c = createControlPlaneClient({ baseUrl: cp.url, gatewayId: 'td-a', env: { BASHT_HQ_GATEWAY_SECRET: SECRET }, timeoutMs: 50 });
    await assert.rejects(c.getBudget('mizan'), (e) => e.code === 'CP_TIMEOUT');
  } finally { await cp.close(); }
  const dead = createControlPlaneClient({ baseUrl: 'http://127.0.0.1:9', gatewayId: 'td-a', env: { BASHT_HQ_GATEWAY_SECRET: SECRET } });
  await assert.rejects(dead.getBudget('mizan'), (e) => e.code === 'CP_UNREACHABLE');
  assert.throws(() => createControlPlaneClient({ baseUrl: 'http://cp.example.com', gatewayId: 'td-a' }), /https/);
  assert.throws(() => createControlPlaneClient({ baseUrl: 'https://u:p@cp.example.com', gatewayId: 'td-a' }));
  assert.throws(() => createControlPlaneClient({ baseUrl: 'https://cp.example.com', gatewayId: 'TD A' }));
  assert.throws(() => createControlPlaneClient({ baseUrl: 'https://cp.example.com', gatewayId: 'td-a', secretEnv: 'lower-case' }));
  await assert.rejects(createControlPlaneClient({ gatewayId: 'td-a' }).getTask('x'), (e) => e.code === 'CP_NOT_CONFIGURED');
});

test('verifier: replay, skew, body mismatch and unknown gateways are refused', () => {
  const ts = Date.now(); const body = '{"a":1}';
  const sha = (s) => createHash('sha256').update(s).digest('hex');
  const headers = (o = {}) => { const h = { 'x-basht-gateway': 'td-a', 'x-basht-timestamp': String(ts), 'x-basht-nonce': 'n'.repeat(20), 'x-basht-content-sha256': sha(body), ...o };
    h['x-basht-signature'] = cpSign(SECRET, cpCanonical({ method: 'POST', target: '/v1/hq/audit', gateway: h['x-basht-gateway'], timestamp: h['x-basht-timestamp'], nonce: h['x-basht-nonce'], contentSha256: h['x-basht-content-sha256'] })); return h; };
  const seen = new Set();
  assert.equal(verifyControlPlaneRequest({ secrets: { 'td-a': SECRET }, method: 'POST', target: '/v1/hq/audit', headers: headers(), body, seen }).ok, true);
  assert.equal(verifyControlPlaneRequest({ secrets: { 'td-a': SECRET }, method: 'POST', target: '/v1/hq/audit', headers: headers(), body, seen }).reason, 'replay');
  assert.equal(verifyControlPlaneRequest({ secrets: { 'td-a': SECRET }, method: 'POST', target: '/v1/hq/audit', headers: headers({ 'x-basht-nonce': 'm'.repeat(20) }), body: '{"a":2}' }).reason, 'body_mismatch');
  assert.equal(verifyControlPlaneRequest({ secrets: { 'td-a': SECRET }, method: 'POST', target: '/v1/hq/audit', headers: headers({ 'x-basht-timestamp': String(ts - 120_000) }), body }).reason, 'stale');
  assert.equal(verifyControlPlaneRequest({ secrets: {}, method: 'POST', target: '/v1/hq/audit', headers: headers(), body }).reason, 'unknown_gateway');
});
