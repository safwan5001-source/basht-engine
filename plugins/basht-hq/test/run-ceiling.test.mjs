import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRunCeiling } from '../lib/run-ceiling.mjs';

const call = (rc, agent, runId, usage) => rc.onLlmOutput({ runId, usage }, { agentId: agent, runId });

test('run ceiling (P2-R H2): a 20-call growing tool loop is stopped at the cap; overshoot bounded to one call', () => {
  const logs = []; const rc = createRunCeiling({ maxModelCalls: 30, maxInputTokens: 200_000, maxOutputTokens: 60_000 }, { log: (o) => logs.push(o) });
  let blockedAt = null;
  for (let i = 1; i <= 20; i++) {                                  // the reviewer's case: context grows 8k -> 60k
    call(rc, 'mizan', 'r1', { input: 8_000 + Math.round((52_000 * (i - 1)) / 19), output: 1_500 });
    const d = rc.beforeToolCall({ toolName: 'broker__daftra_read' }, { agentId: 'mizan', runId: 'r1', toolName: 'broker__daftra_read' });
    if (d?.block) { blockedAt = i; assert.match(d.blockReason, /RUN_CEILING/); break; }
  }
  assert.ok(blockedAt && blockedAt < 20, `blocked at call ${blockedAt}`);
  const r = rc.peek('r1'); assert.ok(r.input >= 200_000 && r.input < 200_000 + 60_000, 'stopped within one call of the cap');
  assert.equal(logs.filter((l) => l.evt === 'hq_run_ceiling').length, 1, 'logged once');
});

test('run ceiling: call-count and output caps; other runs unaffected; agent_end drops the run', () => {
  const rc = createRunCeiling({ maxModelCalls: 3, maxOutputTokens: 1_000 });
  for (let i = 0; i < 3; i++) call(rc, 'rawaj', 'a', { input: 10, output: 10 });
  assert.equal(rc.beforeToolCall({}, { agentId: 'rawaj', runId: 'a' })?.block, true);
  call(rc, 'rawaj', 'b', { input: 10, output: 1_000 });
  assert.equal(rc.beforeToolCall({}, { agentId: 'rawaj', runId: 'b' })?.block, true);
  call(rc, 'rawaj', 'c', { input: 10, output: 10 });
  assert.equal(rc.beforeToolCall({}, { agentId: 'rawaj', runId: 'c' }), undefined);
  rc.onAgentEnd({ runId: 'a' }, {}); assert.equal(rc.peek('a'), null);
  assert.equal(rc.beforeToolCall({}, { agentId: 'rawaj' }), undefined, 'no runId (direct invoke) -> policy.mjs governs');
});

test('run ceiling: main is OFF by default (Basht unchanged); observe logs without blocking; bad config fails closed for new agents', () => {
  const rc = createRunCeiling({ maxModelCalls: 1 });
  for (let i = 0; i < 50; i++) call(rc, 'main', 'm', { input: 100_000, output: 10_000 });
  assert.equal(rc.peek('m'), null, 'main not even counted');
  assert.equal(rc.beforeToolCall({}, { agentId: 'main', runId: 'm' }), undefined);
  const logs = []; const ob = createRunCeiling({ mode: 'observe', maxModelCalls: 1 }, { log: (o) => logs.push(o) });
  call(ob, 'ibdaa', 'x', { input: 1, output: 1 });
  assert.equal(ob.beforeToolCall({}, { agentId: 'ibdaa', runId: 'x' }), undefined); assert.equal(logs[0].mode, 'observe');
  const bad = createRunCeiling({ mode: 'nope', main: 'nope', maxModelCalls: -1 });
  assert.equal(bad.limits.mode, 'enforce'); assert.equal(bad.limits.main, 'off'); assert.equal(bad.limits.maxModelCalls, 30); assert.equal(bad.warnings.length, 3);
});
