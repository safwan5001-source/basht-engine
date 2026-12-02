// BASHT HQ gateway-audit attestation (review point 2): signature, replay, and correlation with the Gateway's own audit ledger.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildClaims, signAttestation, createAttestationVerifier, createAuditCorrelator, createMockAuditLedger, createRpcAuditLedger, createReplayCache, parseAttestation, AttestationRefused, ledgerCallIdOf, sameCall } from '../lib/hq-attestation.mjs';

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

test('R4 L2: the ledger row must carry the session and it must EQUAL the attested session (no fallback to the claim)', async () => {
  const ledger = createMockAuditLedger({ now });
  const corr = createAuditCorrelator({ ledger, sleep: async () => {}, now });
  const c = (o) => parseAttestation(signAttestation(SECRET, claimsFor(o))).claims;
  ledger.recordToolStarted({ agentId: 'mizan', runId: 'r-ns', toolCallId: 'c-ns', toolName: 'broker__web_fetch_allowlisted' });          // no sessionKey on the row
  await assert.rejects(corr.correlate(c({ runId: 'r-ns', toolCallId: 'c-ns', sessionKey: 'agent:mizan:hook:hq:chosen' })), refusedWith('AUDIT_SESSION_MISSING'));
  ledger.recordToolStarted({ agentId: 'mizan', runId: 'r-eq', toolCallId: 'c-eq', toolName: 'broker__web_fetch_allowlisted', sessionKey: 'agent:mizan:hook:hq:a' });
  await assert.rejects(corr.correlate(c({ runId: 'r-eq', toolCallId: 'c-eq', sessionKey: '' })), refusedWith('AUDIT_SESSION_MISMATCH'), 'an empty claim is not equal');
  await assert.rejects(corr.correlate(c({ runId: 'r-eq', toolCallId: 'c-eq', sessionKey: 'agent:mizan:hook:hq:b' })), refusedWith('AUDIT_SESSION_MISMATCH'));
  assert.equal((await corr.correlate(c({ runId: 'r-eq', toolCallId: 'c-eq', sessionKey: 'agent:mizan:hook:hq:a' }))).ok, true);
});

test('R4 L3: replay and consumed-call caches persist on the broker volume (TTL); memory-only caches refuse pre-start attestations', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'hq-replay-'));
  try {
    const file = join(dir, 'replay.tsv'); const t = { now: 1_000_000 };
    const a = createReplayCache({ ttlMs: 1000, now: () => t.now, persistFile: file });
    assert.equal(a.use('TD-A|n1'), true); assert.equal(a.use('TD-A|n1'), false);
    const b = createReplayCache({ ttlMs: 1000, now: () => t.now, persistFile: file });          // "restarted" broker
    assert.equal(b.use('TD-A|n1'), false, 'still refused after a restart');
    assert.equal(b.use('TD-A|n2'), true);
    t.now += 1001;
    const c = createReplayCache({ ttlMs: 1000, now: () => t.now, persistFile: file });
    assert.equal(c.size(), 0, 'expired lines are dropped (TTL) and the file is compacted on load');
    assert.equal(readFileSync(file, 'utf8'), '');
    assert.equal((statSync(file).mode & 0o777), 0o600);
    // a verifier with a memory-only cache refuses claims issued before its start
    const v = createAttestationVerifier({ keys: { 'td-a': SECRET }, now, notBefore: clock.t + 1 });
    assert.throws(() => v.verify({ header: signAttestation(SECRET, claimsFor()), method: 'POST', path: '/v1/hq/web_fetch', body }), refusedWith('ATTEST_STALE'));
    // the consumed-call cache of the correlator is injectable (the router passes the persistent one)
    const consumedFile = join(dir, 'consumed.tsv');
    const ledger = createMockAuditLedger({ now });
    ledger.recordToolStarted({ agentId: 'mizan', runId: 'run-1', toolCallId: 'call-1', toolName: 'broker__web_fetch_allowlisted', sessionKey: 'agent:mizan:hq:task-1' });
    const cl = parseAttestation(signAttestation(SECRET, claimsFor())).claims;
    assert.equal((await createAuditCorrelator({ ledger, sleep: async () => {}, now, consumed: createReplayCache({ ttlMs: 86_400_000, now, persistFile: consumedFile }) }).correlate(cl)).ok, true);
    await assert.rejects(createAuditCorrelator({ ledger, sleep: async () => {}, now, consumed: createReplayCache({ ttlMs: 86_400_000, now, persistFile: consumedFile }) }).correlate(cl), refusedWith('AUDIT_CALL_REUSED'), 'a toolCallId stays consumed across a restart');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('activity+inspect mode also requires the run identity context to name the agent', async () => {
  const ledger = createMockAuditLedger({ now });
  ledger.recordToolStarted({ agentId: 'mizan', runId: 'run-1', toolCallId: 'call-1', toolName: 'broker__web_fetch_allowlisted', sessionKey: 'agent:mizan:hq:task-1' });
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

test('R2.2 M6 (lab): the Gateway ledger stores toolCallId as "sha256:<hex>" of the raw id; correlation matches it (and the raw form)', async () => {
  // a real row from the pinned OpenClaw 2026.11.10 lab run (evidence/R2_2_M6/audit_tool_action_mizan.json)
  assert.equal(ledgerCallIdOf('call_38dd6cccbfdb'), 'sha256:bcb690292b5b87a3694f643cd5febaec8e1fa6593e24a04f3cd8eeb0a1ca2853');
  assert.equal(ledgerCallIdOf('tool_call:call_38dd6cccbfdb:hq__task_read:1'), 'sha256:781ae0eb34b0d0b98932f21c95c46c741c277c51e34fa40eb988f2a306ee7b7d', 'the inner call of dispatch_action');
  assert.ok(sameCall('call-1', 'call-1') && sameCall(ledgerCallIdOf('call-1'), 'call-1') && !sameCall(ledgerCallIdOf('call-2'), 'call-1') && !sameCall(undefined, 'x'));
  for (const hashed of [true, false]) {
    const ledger = createMockAuditLedger({ now, hashToolCallIds: hashed });
    ledger.recordToolStarted({ agentId: 'mizan', runId: 'run-1', toolCallId: 'call-1', toolName: 'broker__web_fetch_allowlisted', sessionKey: 'agent:mizan:hq:task-1' });
    if (hashed) assert.match(ledger.events[0].toolCallId, /^sha256:[0-9a-f]{64}$/);
    const c = parseAttestation(signAttestation(SECRET, claimsFor())).claims;
    assert.equal((await createAuditCorrelator({ ledger, sleep: async () => {}, now }).correlate(c)).ok, true, 'hashed=' + hashed);
  }
});
