import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ORG_TOOLS, makeOrgTool } from '../lib/cp-tools.mjs';
import { RISK_TABLE } from '../lib/risk.mjs';

const tool = (name, ctx, cp) => makeOrgTool(ORG_TOOLS.find((t) => t.name === name), ctx, { cp });
const res = (r) => r.details;
const fakeCp = () => { const calls = []; const rec = (n) => async (...a) => { calls.push([n, ...a]); return { ok: n }; };
  return { calls, taskDelegate: rec('delegate'), orgStatus: rec('status'), taskTransition: rec('transition'), taskReport: rec('report') }; };

test('org tools: BASHT delegates and reads the board; specialists cannot', async () => {
  const cp = fakeCp();
  const d = await tool('hq__task_delegate', { agentId: 'main', sessionKey: 'agent:main:app:owner' }, cp).execute('call-1', { tenant_id: 'alpha', assignee: 'mizan', title: 'Q4', brief: 'do it' });
  assert.equal(res(d).ok, true); assert.equal(cp.calls[0][0], 'delegate'); assert.equal(cp.calls[0][1], 'main');
  assert.match(cp.calls[0][2].idempotency_key, /^dlg-[0-9a-f]{40}$/);
  await tool('hq__task_delegate', { agentId: 'main', sessionKey: 'agent:main:app:owner' }, cp).execute('call-1', { tenant_id: 'alpha', assignee: 'mizan', title: 'Q4', brief: 'do it' });
  await tool('hq__task_delegate', { agentId: 'main', sessionKey: 'agent:main:app:owner' }, cp).execute('call-1', { tenant_id: 'alpha', assignee: 'mizan', title: 'Q4', brief: 'changed' });
  const keys = cp.calls.filter((c) => c[0] === 'delegate').map((c) => c[2].idempotency_key);
  assert.equal(keys[0], keys[1], 'a retried identical call reuses its key'); assert.notEqual(keys[1], keys[2], 'a changed brief is a new key (P3-R M6)');
  assert.equal(res(await tool('hq__org_status', { agentId: 'main' }, cp).execute('c2', {})).ok, true);
  for (const name of ['hq__task_delegate', 'hq__org_status']) {
    const r = res(await tool(name, { agentId: 'mizan', sessionKey: 'agent:mizan:hook:hq:x' }, cp).execute('c3', { tenant_id: 'alpha', assignee: 'rawaj', title: 't', brief: 'b' }));
    assert.equal(r.refused, 'AGENT_NOT_ALLOWED', name);
  }
  assert.deepEqual(RISK_TABLE.hq__task_delegate.allow, ['main']); assert.deepEqual(RISK_TABLE.hq__org_status.allow, ['main']);
});

test('org tools: the assignee updates / reports with the HOST session (never a model-supplied task); BASHT cannot report', async () => {
  const cp = fakeCp(); const ctx = { agentId: 'mizan', sessionKey: 'agent:mizan:hook:hq:abc' };
  await tool('hq__task_update', ctx, cp).execute('c1', { status: 'in_progress', task_id: 'forged' });
  await tool('hq__task_report', ctx, cp).execute('c2', { summary: 'done', outcome: 'completed', artifacts: ['ref:1'] });
  assert.deepEqual(cp.calls.map((c) => [c[0], c[2].session_key]), [['transition', 'agent:mizan:hook:hq:abc'], ['report', 'agent:mizan:hook:hq:abc']]);
  assert.equal(cp.calls[0][2].task_id, undefined, 'no model-supplied task id is forwarded');
  assert.equal(res(await tool('hq__task_report', { agentId: 'main', sessionKey: 'agent:main:app:owner' }, cp).execute('c3', { summary: 'x', outcome: 'completed' })).refused, 'AGENT_NOT_ALLOWED');
  assert.equal(res(await tool('hq__task_update', { agentId: 'mizan' }, cp).execute('c4', { status: 'blocked' })).refused, 'AGENT_NOT_ALLOWED', 'no session -> refused');
  assert.equal(res(await tool('hq__task_update', ctx, null).execute('c5', { status: 'blocked' })).refused, 'NOT_CONFIGURED');
});

test('P4: hq__task_delegate forwards kind audit_request (BASHT assigns an audit to an overseer)', async () => {
  const calls = [];
  const cp = { taskDelegate: async (agent, body) => { calls.push([agent, body]); return { created: true }; } };
  const r = await tool('hq__task_delegate', { agentId: 'main', sessionKey: 'agent:main:app:owner' }, cp)
    .execute('call-a1', { tenant_id: 'alpha', assignee: 'miyar', kind: 'audit_request', title: 'Audit Q4', brief: 'sample 10' });
  assert.equal(JSON.parse(r.content[0].text).ok, true);
  assert.equal(calls[0][1].kind, 'audit_request'); assert.equal(calls[0][1].assignee, 'miyar');
  const def = ORG_TOOLS.find((t) => t.name === 'hq__task_delegate');
  assert.deepEqual(def.parameters.properties.kind.enum, ['work', 'audit_request']);
});
