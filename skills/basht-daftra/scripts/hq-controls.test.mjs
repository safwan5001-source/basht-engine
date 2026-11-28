// BASHT HQ kill switch + oversight-hold cache (review point 7).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createControlsCache, signSnapshot, verifySnapshot, sanitizeSnapshot, stableJson } from './hq-controls.mjs';

const KEY = 'controls-secret-0123456789-0123456789-abcdef';
const snap = (o = {}) => ({ version: 1, issued_at: '2026-11-28T10:00:00.000Z', kill: [], holds: [], ...o });

test('snapshots are signed over stable JSON; unsigned / wrongly signed pushes are refused', () => {
  const s = snap({ holds: [{ hold_id: 'h1', scope: 'task', id: 't1', active: true }] });
  assert.equal(stableJson({ b: 1, a: [2, { d: 1, c: 2 }] }), '{"a":[2,{"c":2,"d":1}],"b":1}');
  assert.ok(verifySnapshot(KEY, s, signSnapshot(KEY, s)));
  assert.ok(!verifySnapshot(KEY, { ...s, version: 2 }, signSnapshot(KEY, s)));
  const c = createControlsCache({ secret: KEY, now: () => 0 });
  assert.equal(c.applyPush(s, 'v1=' + '0'.repeat(64)), false);
  assert.equal(c.applyPush(s, undefined), false);
  assert.equal(c.applyPush(s, signSnapshot(KEY, s)), true);
  const noKey = createControlsCache({ now: () => 0 });
  assert.equal(noKey.applyPush(s, signSnapshot(KEY, s)), false, 'without a configured key nothing is accepted');
  assert.equal(noKey.fresh(), false);
});

test('freshness: stale after staleAfterMs; an older version never replaces a newer one', () => {
  const clock = { t: 0 };
  const c = createControlsCache({ secret: KEY, staleAfterMs: 15_000, now: () => clock.t });
  assert.equal(c.fresh(), false, 'nothing received yet = stale');
  const s2 = snap({ version: 2 });
  c.applyPush(s2, signSnapshot(KEY, s2)); assert.equal(c.fresh(), true);
  const s1 = snap({ version: 1, kill: [{ scope: '*', active: true }] });
  assert.equal(c.applyPush(s1, signSnapshot(KEY, s1)), false); assert.equal(c.isKilled({ agentId: 'mizan' }), null);
  clock.t = 15_001; assert.equal(c.fresh(), false);
});

test('kill switch scopes: global, agent, tenant', () => {
  const c = createControlsCache({ requireSignature: false, now: () => 0 });
  c.applyPush(snap({ kill: [{ scope: 'agent:rawaj', active: true }, { scope: 'tenant:awj', active: true }, { scope: 'agent:mizan', active: false }] }));
  assert.equal(c.isKilled({ agentId: 'rawaj' }).scope, 'agent:rawaj');
  assert.equal(c.isKilled({ agentId: 'mizan', tenantId: 'awj' }).scope, 'tenant:awj');
  assert.equal(c.isKilled({ agentId: 'mizan', tenantId: 'nebras' }), null);
  c.applyPush(snap({ version: 2, kill: [{ scope: '*', active: true }] }));
  assert.equal(c.isKilled({ agentId: 'anyone' }).scope, '*');
});

test('holds match task / agent / tenant scope only, and inactive holds are ignored', () => {
  const c = createControlsCache({ requireSignature: false, now: () => 0 });
  c.applyPush(snap({ holds: [{ hold_id: 'h1', scope: 'task', id: 'task-A', active: true }, { hold_id: 'h2', scope: 'agent', id: 'ibdaa', active: true }, { hold_id: 'h3', scope: 'tenant', id: 'awj', active: true }, { hold_id: 'h4', scope: 'task', id: 'task-B', active: false }] }));
  assert.equal(c.activeHold({ agentId: 'mizan', taskId: 'task-A' }).hold_id, 'h1');
  assert.equal(c.activeHold({ agentId: 'mizan', taskId: 'task-B' }), null);
  assert.equal(c.activeHold({ agentId: 'ibdaa', taskId: 'task-C' }).hold_id, 'h2');
  assert.equal(c.activeHold({ agentId: 'mizan', tenantId: 'awj' }).hold_id, 'h3');
  assert.equal(c.activeHold({ agentId: 'mizan', tenantId: 'nebras', taskId: 'task-C' }), null);
});

test('holders gain no execution capability: everything but the deny-only fields is dropped from a hold', () => {
  const s = sanitizeSnapshot(snap({ holds: [{ hold_id: 'h1', scope: 'task', id: 't1', active: true, action: 'execute', tool: 'exec', params: { command: 'rm -rf /' }, grant: { operations: ['*'] }, run_as: 'main' }], extra: { exec: true } }));
  assert.deepEqual(Object.keys(s.holds[0]).sort(), ['active', 'hold_id', 'id', 'reason', 'scope']);
  assert.equal(s.extra, undefined);
  for (const bad of [{ hold_id: 'h', scope: 'everything', id: 'x', active: true }, { hold_id: 'h', scope: 'task', id: 'bad id with spaces', active: true }, { scope: 'task', id: 't', active: true }])
    assert.equal(sanitizeSnapshot(snap({ holds: [bad] })).holds.length, 0);
  assert.equal(sanitizeSnapshot({ version: 'x' }), null);
  assert.equal(sanitizeSnapshot({ version: 1, issued_at: 'never' }), null);
});

test('polling: refresh pulls and verifies a snapshot; failures leave the cache stale and are reported', async () => {
  const clock = { t: 0 }; let fail = false; const logs = [];
  const s = snap();
  const c = createControlsCache({ secret: KEY, staleAfterMs: 10, now: () => clock.t, log: (l) => logs.push(l), fetchSnapshot: async () => { if (fail) throw Object.assign(new Error('x'), { code: 'CP_TIMEOUT' }); return { snapshot: s, signature: signSnapshot(KEY, s) }; } });
  assert.equal(await c.refresh(), true); assert.equal(c.fresh(), true);
  fail = true; clock.t = 100;
  assert.equal(await c.refresh(), false); assert.equal(c.fresh(), false);
  assert.equal(c.state().lastError, 'fetch_failed'); assert.ok(logs.some((l) => l.evt === 'hq_controls_poll_failed'));
  c.start(); c.stop();
});

test('Ed25519 snapshots: verifiers hold only the public key; HMAC signatures are not accepted against a public key (no downgrade)', async () => {
  const { generateKeyPairSync } = await import('node:crypto');
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const pem = publicKey.export({ type: 'spki', format: 'pem' });
  const s = snap({ holds: [{ hold_id: 'h1', scope: 'task', id: 't1', active: true }] });
  const sig = signSnapshot(privateKey, s);
  assert.match(sig, /^ed25519=/);
  assert.ok(verifySnapshot(pem, s, sig)); assert.ok(verifySnapshot(publicKey, s, sig));
  assert.ok(!verifySnapshot(pem, { ...s, holds: [] }, sig), 'lifting the hold breaks the signature');
  assert.ok(!verifySnapshot(pem, s, signSnapshot(KEY, s)), 'an HMAC signature never satisfies a public-key verifier');
  assert.ok(!verifySnapshot(pem, s, signSnapshot(pem, s)), 'knowing the public key does not let anyone sign');
  assert.ok(!verifySnapshot(KEY, s, sig), 'an ed25519 signature is not checked against an HMAC key');
  const c = createControlsCache({ secret: pem, now: () => 0 });
  assert.equal(c.applyPush(s, sig), true); assert.equal(c.activeHold({ taskId: 't1' }).hold_id, 'h1');
  const lifted = { ...s, version: 2, holds: [] };
  assert.equal(c.applyPush(lifted, signSnapshot(pem, lifted)), false); assert.equal(c.applyPush(lifted, signSnapshot(KEY, lifted)), false);
  assert.equal(c.activeHold({ taskId: 't1' }).hold_id, 'h1', 'a forged snapshot cannot lift the hold');
});
