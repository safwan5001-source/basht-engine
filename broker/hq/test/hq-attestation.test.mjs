// BASHT HQ gateway-audit attestation (review point 2): signature, replay, and correlation with the Gateway's own audit ledger.
import test from 'node:test';
import assert from 'node:assert/strict';
import { buildClaims, signAttestation, createAttestationVerifier, createAuditCorrelator, createMockAuditLedger, createRpcAuditLedger, parseAttestation, AttestationRefused } from '../lib/hq-attestation.mjs';

const SECRET = 'gw-secret-td-a-0123456789-0123456789-abcdef';
const OLD = 'gw-secret-td-a-previous-0123456789-0123456789';
const T = 1_790_000_000_000;
const clock = { t: T };
const now = () => clock.t;
const body = JSON.stringify({ url: 'https://zatca.gov.sa/' });
const claimsFor = (o = {}) => buildClaims({ gatewayId: 'td-a', agentId: 'mizan', runId: 'run-1', toolCallId: 'call-1', toolName: 'broker__web_fetch_allowlisted', sessionKey: 'agent:mizan:hq:task-1', taskId: 't1', path: '/v1/hq/web_fetch', body, now: clock.t, ...o });
const verifier = (keys = { 'td-a': [SECRET, OLD] }) => createAttestationVerifier({ keys, now });
const refusedWith = (code) => (e) => e instanceof AttestationRefused && e.code === code;

test('a correctly signed attestation verifies and binds method, path, body and tool', () => {
  const c = claimsFor(); const h = signAttestation(SECRET, c);
  const out = verifier().verify({ header: h, method: 'POST', path: '/v1/hq/web_fetch', body, expectTool: 'broker__web_fetch_allowlisted' });
  assert.equal(out.agent, 'mizan'); assert.equal(out.call, 'call-1');
  const v = verifier();
  assert.throws(() => v.verify({ header: signAttestation(SECRET, claimsFor()), method: 'POST', path: '/v1/hq/web_fetch', body: body + ' ', expectTool: 'broker__web_fetch_allowlisted' }), refusedWith('ATTEST_BODY_MISMATCH'));
  assert.throws(() => v.verify({ header: signAttestation(SECRET, claimsFor()), method: 'POST', path: '/v1/propose', body }), refusedWith('ATTEST_TARGET_MISMATCH'));
  assert.throws(() => v.verify({ header: signAttestation(SECRET, claimsFor()), method: 'POST', path: '/v1/hq/web_fetch', body, expectTool: 'broker__daftra_propose' }), refusedWith('ATTEST_TOOL_MISMATCH'));
});

test('tampered claims, wrong or unknown keys are refused; the previous key still works during rotation', () => {
  const c = claimsFor(); const h = signAttestation(SECRET, c);
  const [, , sig] = h.split('.');
  const forged = 'v1.' + Buffer.from(JSON.stringify({ ...c, agent: 'main' })).toString('base64url') + '.' + sig;
  assert.throws(() => verifier().verify({ header: forged, method: 'POST', path: c.path, body }), refusedWith('ATTEST_BAD_SIGNATURE'));
  assert.throws(() => verifier().verify({ header: signAttestation('another-secret-0123456789-0123456789-xyz', c), method: 'POST', path: c.path, body }), refusedWith('ATTEST_BAD_SIGNATURE'));
  assert.throws(() => verifier().verify({ header: signAttestation(SECRET, claimsFor({ gatewayId: 'td-x' })), method: 'POST', path: c.path, body }), refusedWith('ATTEST_UNKNOWN_GATEWAY'));
  assert.equal(verifier().verify({ header: signAttestation(OLD, claimsFor()), method: 'POST', path: c.path, body }).agent, 'mizan');
  for (const bad of [undefined, '', 'v1.x', 'v2.' + h.slice(3), h + 'a']) assert.throws(() => verifier().verify({ header: bad, method: 'POST', path: c.path, body }), (e) => e instanceof AttestationRefused);
  assert.throws(() => buildClaims({ gatewayId: 'td-a', agentId: 'Mizan; rm', runId: 'r', toolCallId: 'c', toolName: 't', path: '/v1/x' }), refusedWith('ATTEST_MALFORMED'));
  assert.throws(() => buildClaims({ gatewayId: 'td-a', agentId: 'mizan', runId: 'r\nx', toolCallId: 'c', toolName: 't', path: '/v1/x' }), refusedWith('ATTEST_MALFORMED'));
  assert.throws(() => signAttestation('short', c));
});

test('clock window and one-time nonce', () => {
  const v = verifier();
  const h = signAttestation(SECRET, claimsFor());
  assert.ok(v.verify({ header: h, method: 'POST', path: '/v1/hq/web_fetch', body }));
  assert.throws(() => v.verify({ header: h, method: 'POST', path: '/v1/hq/web_fetch', body }), refusedWith('ATTEST_REPLAY'));
  const old = signAttestation(SECRET, claimsFor({ now: T - 61_000 }));
  assert.throws(() => v.verify({ header: old, method: 'POST', path: '/v1/hq/web_fetch', body }), refusedWith('ATTEST_STALE'));
  const future = signAttestation(SECRET, claimsFor({ now: T + 61_000 }));
  assert.throws(() => v.verify({ header: future, method: 'POST', path: '/v1/hq/web_fetch', body }), refusedWith('ATTEST_STALE'));
});

test('correlation: a real tool call (recorded by the Gateway) passes, even when the audit row becomes visible late', async () => {
  const ledger = createMockAuditLedger({ now });
  ledger.recordToolStarted({ agentId: 'mizan', runId: 'run-1', toolCallId: 'call-1', toolName: 'broker__web_fetch_allowlisted', sessionKey: 'agent:mizan:hq:task-1' });
  ledger.setVisibilityDelay(2);                                   // the Gateway's audit queue drains asynchronously
  const sleeps = [];
  const corr = createAuditCorrelator({ ledger, sleep: async (ms) => { sleeps.push(ms); }, now });
  const r = await corr.correlate(parseAttestation(signAttestation(SECRET, claimsFor())).claims);
  assert.equal(r.ok, true); assert.equal(sleeps.length, 2);
});

test('correlation rejects a request that is not a live tool call of that agent (forged by main\'s exec with a stolen key)', async () => {
  const ledger = createMockAuditLedger({ now });
  // main is really running exec; it signs a claim pretending to be mizan
  ledger.recordToolStarted({ agentId: 'main', runId: 'run-main', toolCallId: 'exec-9', toolName: 'exec', sessionKey: 'agent:main:whatsapp:owner' });
  const corr = createAuditCorrelator({ ledger, sleep: async () => {}, now });
  const c = (o) => parseAttestation(signAttestation(SECRET, claimsFor(o))).claims;
  await assert.rejects(corr.correlate(c({})), refusedWith('AUDIT_NO_TOOL_CALL'));
  await assert.rejects(corr.correlate(c({ agentId: 'mizan', runId: 'run-main', toolCallId: 'exec-9' })), refusedWith('AUDIT_NO_TOOL_CALL'), 'main\'s own run under mizan\'s name');
  await assert.rejects(corr.correlate(c({ agentId: 'main', runId: 'run-main', toolCallId: 'exec-9', sessionKey: 'agent:main:whatsapp:owner' })), refusedWith('AUDIT_TOOL_MISMATCH'), 'an exec call is not a broker tool call');
});

test('correlation: finished calls, session mismatch, reuse of a toolCallId, and an unreadable ledger are all refused', async () => {
  const ledger = createMockAuditLedger({ now });
  const conflicts = [];
  const corr = createAuditCorrelator({ ledger, sleep: async () => {}, onConflict: (f) => conflicts.push(f), now });
  const c = (o) => parseAttestation(signAttestation(SECRET, claimsFor(o))).claims;
  ledger.recordToolStarted({ agentId: 'mizan', runId: 'run-1', toolCallId: 'call-1', toolName: 'broker__web_fetch_allowlisted', sessionKey: 'agent:mizan:hq:task-1' });
  assert.equal((await corr.correlate(c({}))).ok, true);
  await assert.rejects(corr.correlate(c({})), refusedWith('AUDIT_CALL_REUSED'));
  assert.equal(conflicts.length, 1);
  ledger.recordToolFinished({ agentId: 'mizan', runId: 'run-1', toolCallId: 'call-1', toolName: 'broker__web_fetch_allowlisted' });
  await assert.rejects(createAuditCorrelator({ ledger, sleep: async () => {}, now }).correlate(c({})), refusedWith('AUDIT_CALL_FINISHED'));
  ledger.recordToolStarted({ agentId: 'mizan', runId: 'run-2', toolCallId: 'call-2', toolName: 'broker__web_fetch_allowlisted', sessionKey: 'agent:main:hq:task-1' });
  await assert.rejects(corr.correlate(c({ runId: 'run-2', toolCallId: 'call-2', sessionKey: '' })), refusedWith('AUDIT_SESSION_MISMATCH'));
  ledger.fail(new Error('down'));
  await assert.rejects(corr.correlate(c({ runId: 'run-3', toolCallId: 'call-3' })), refusedWith('AUDIT_UNAVAILABLE'));
});

test('activity+inspect mode also requires the run identity context to name the agent', async () => {
  const ledger = createMockAuditLedger({ now });
  ledger.recordToolStarted({ agentId: 'mizan', runId: 'run-1', toolCallId: 'call-1', toolName: 'broker__web_fetch_allowlisted' });
  const c = parseAttestation(signAttestation(SECRET, claimsFor())).claims;
  await assert.rejects(createAuditCorrelator({ ledger, mode: 'activity+inspect', sleep: async () => {}, now }).correlate(c), refusedWith('AUDIT_IDENTITY_MISMATCH'));
  ledger.setInspect('run-1', { schemaVersion: 1, run: { runId: 'run-1', status: 'known' }, identity: { state: 'present', context: { runId: 'run-1', agentPrincipal: { kind: 'agent', domainRef: 'gw', principalRef: 'mizan' } } }, decisionDisplays: [], coverage: { state: 'unknown', missingEvidence: [] } });
  assert.equal((await createAuditCorrelator({ ledger, mode: 'activity+inspect', sleep: async () => {}, now }).correlate(c)).ok, true);
});

test('RPC adapter maps to the documented Gateway methods', async () => {
  const calls = [];
  const l = createRpcAuditLedger({ rpc: async (m, p) => { calls.push([m, p]); return { events: [] }; } });
  await l.listActivity({ agentId: 'mizan', kind: 'tool_action' }); await l.inspectRun({ runId: 'r' });
  assert.deepEqual(calls.map((c) => c[0]), ['audit.activity.list', 'audit.run.inspect']);
  assert.throws(() => createRpcAuditLedger({}));
  assert.throws(() => createAuditCorrelator({ mode: 'activity' }));
});
