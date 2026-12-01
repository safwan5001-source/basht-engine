import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createQuotaGuard, runKindOf, redactExcerpt } from '../lib/quota-guard.mjs';

const fakeCp = (route = { action: 'allow' }, fail = false) => {
  const calls = { route: [], signal: [] };
  return { calls, quotaRoute: async (agent, b) => { calls.route.push([agent, b]); if (fail) { const e = new Error('x'); e.code = 'CP_UNREACHABLE'; throw e; } return route; },
    quotaSignal: async (agent, b) => { calls.signal.push([agent, b]); return { recorded: true, pool_id: 'P1', state: 'exhausted' }; } };
};
const tick = () => new Promise((r) => setImmediate(r));

test('run kinds: task / background / interactive', () => {
  assert.equal(runKindOf('mizan', 'agent:mizan:hook:hq:abc'), 'task');
  assert.equal(runKindOf('main', 'agent:main:internal-session-effects:skill-workshop-review_123'), 'background');
  assert.equal(runKindOf('main', 'agent:main:cron:869ec158'), 'background');
  assert.equal(runKindOf('main', 'agent:main:whatsapp:direct:+966500000000'), 'interactive');
  assert.equal(runKindOf('main', 'agent:main:app:owner'), 'interactive');
});

test('BASHT interactive: no control-plane call at all, never blocked (even if the CP would defer)', async () => {
  const cp = fakeCp({ action: 'defer' }); const g = createQuotaGuard({ cp });
  assert.equal(g.hook({}, { agentId: 'main', sessionKey: 'agent:main:app:owner' }), undefined);
  await tick(); assert.equal(cp.calls.route.length, 0);
});

test('BASHT background: observe by default (route fired, never waited, never blocks); enforce defers only by owner decision', async () => {
  const cp = fakeCp({ action: 'defer', reason: 'background_yields_at_warn' }); const logs = [];
  const g = createQuotaGuard({ cp, log: (o) => logs.push(o) });
  assert.equal(g.hook({}, { agentId: 'main', sessionKey: 'agent:main:cron:x' }), undefined);
  await tick(); assert.equal(cp.calls.route[0][1].run_kind, 'background'); assert.equal(logs[0].mode, 'observe');
  const e = createQuotaGuard({ cp, mode: { mainBackground: 'enforce' } });
  const r = await e.hook({}, { agentId: 'main', sessionKey: 'agent:main:internal-session-effects:skill-workshop-review_1' });
  assert.equal(r.outcome, 'block'); assert.equal(r.reason, 'QUOTA_DEFERRED');
});

test('new agents: defer/deny block, throttle passes, CP failure fails OPEN (availability control)', async () => {
  for (const [action, blocked] of [['defer', true], ['deny', true], ['throttle', false], ['allow', false]]) {
    const r = await createQuotaGuard({ cp: fakeCp({ action }) }).hook({}, { agentId: 'rawaj', sessionKey: 'agent:rawaj:hook:hq:t1' });
    assert.equal(Boolean(r?.outcome === 'block'), blocked, action);
  }
  const logs = []; const r = await createQuotaGuard({ cp: fakeCp({}, true), log: (o) => logs.push(o) }).hook({}, { agentId: 'mizan', sessionKey: 'agent:mizan:hook:hq:t' });
  assert.equal(r, undefined); assert.equal(logs[0].fail, 'open');
  assert.equal(await createQuotaGuard({ cp: fakeCp({ action: 'defer' }), mode: { newAgents: 'observe' } }).hook({}, { agentId: 'mizan', sessionKey: 'agent:mizan:hook:hq:t' }), undefined);
});

test('signals: only failed runs, redacted excerpt, provider from the run\'s last llm_output', async () => {
  const cp = fakeCp(); const g = createQuotaGuard({ cp });
  g.onLlmOutput({ runId: 'r1', provider: 'claude-cli' }, { agentId: 'main' });
  g.onAgentEnd({ runId: 'r0', success: true }, { agentId: 'main' });
  g.onAgentEnd({ runId: 'r1', success: false, error: "You've hit your 5-hour limit · resets 10:10pm (UTC) user a.b@example.com +966 55 123 4567 https://x.io/p?token=abc sk_" + 'a'.repeat(40) },
    { agentId: 'main', sessionKey: 'agent:main:whatsapp:direct:+966500000000' });
  await tick();
  assert.equal(cp.calls.signal.length, 1);
  const [agent, body] = cp.calls.signal[0];
  assert.equal(agent, 'main'); assert.equal(body.kind, 'error'); assert.equal(body.run_kind, 'interactive'); assert.equal(body.provider, 'claude-cli');
  assert.match(body.excerpt, /hit your 5-hour limit · resets 10:10pm \(UTC\)/);
  for (const leak of ['a.b@example.com', '123 4567', 'token=abc', 'a'.repeat(40)]) assert.ok(!body.excerpt.includes(leak), leak);
  assert.equal(g.size(), 0, 'provider map entry dropped at agent_end');
  assert.ok(redactExcerpt('x'.repeat(1000)).length <= 400);
});
