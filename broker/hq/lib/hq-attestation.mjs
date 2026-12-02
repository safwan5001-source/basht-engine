// BASHT HQ — "gateway-audit attestation" of agent identity for broker calls (review point 2, TD-A).
//
// INERT unless the HQ router is constructed (BROKER_HQ_ENABLED=1). Vendored byte-for-byte into plugins/basht-hq/lib/vendor/.
//
// The basht-hq OpenClaw plugin executes every broker__* tool itself. For each call it builds the claims
//     { gw, agent, run, call, tool, session, task, ts, nonce, method, path, body }
// from the HOST-supplied tool context (ctx.agentId / ctx.runId / toolCallId — never from model arguments), signs them with the
// per-gateway secret, and sends them in the `X-Basht-Attestation` header. The broker:
//   1. verifies the HMAC (per-gateway key, rotation supported), the body hash, method, path and the expected tool name;
//   2. enforces a ±60 s clock window and a one-time nonce (replay cache);
//   3. when correlation is enabled, asks the Gateway's OWN audit ledger (`audit.activity.list`, scope operator.read) whether a
//      `tool_action` event with exactly this agentId + runId + toolCallId + toolName is currently `started`; optionally also
//      `audit.run.inspect` (execution identity) for the run's agent principal. A toolCallId is accepted once.
// Why (3): the per-gateway secret lives on the TD-A host, where `main` has `exec`; `main` can therefore SIGN anything. What a
// process outside a real tool call cannot do through the Gateway is make the Gateway record a live tool_action for another
// agent. A request forged by `main`'s exec (curl to the broker) has no such row and is rejected.
//
// Residual risk (documented in reports/R2): `exec` on the same host as the Gateway runs as the same OS user and can, in principle,
// read or write the Gateway's state database directly (insert a fake row) or race a live call's toolCallId. Correlation raises the
// bar and makes such forgery detectable (a later duplicate claim of a consumed toolCallId is audited as a conflict), but only the
// Phase-2 move of `main`'s exec into an SSH sandbox without the state dir and secrets closes it.
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { appendFileSync, readFileSync, renameSync, writeFileSync, lstatSync } from 'node:fs';

export const ATTEST_SPEC = 'basht-attest-v1';
export const ATTEST_HEADER = 'x-basht-attestation';
export const MAX_SKEW_MS = 60_000;

const FIELD = {
  gw: /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/,                       // e.g. TD-A (the control plane's gateway names)
  agent: /^[a-z][a-z0-9_-]{1,31}$/,                              // the control plane's agent-id grammar
  run: /^[A-Za-z0-9:_.-]{1,200}$/,
  call: /^[A-Za-z0-9:_.-]{1,200}$/,
  tool: /^[a-z0-9_]{1,128}$/,
  session: /^[^\n\r]{0,300}$/,
  task: /^[A-Za-z0-9_-]{0,80}$/,
  nonce: /^[A-Za-z0-9_-]{16,64}$/,
  method: /^[A-Z]{3,7}$/,
  path: /^\/[A-Za-z0-9/_.-]{0,200}$/,
  body: /^[0-9a-f]{64}$/,
};
const ORDER = ['gw', 'agent', 'run', 'call', 'tool', 'session', 'task', 'ts', 'nonce', 'method', 'path', 'body'];

export const sha256Hex = (buf) => createHash('sha256').update(buf ?? '').digest('hex');
const b64u = (s) => Buffer.from(s, 'utf8').toString('base64url');

export class AttestationRefused extends Error {
  constructor(code, message) { super(message); this.name = 'AttestationRefused'; this.code = code; }
}

function validateClaims(c) {
  if (!c || typeof c !== 'object' || Array.isArray(c)) throw new AttestationRefused('ATTEST_MALFORMED', 'claims must be an object');
  const keys = Object.keys(c).sort();
  if (keys.join(',') !== [...ORDER].sort().join(',')) throw new AttestationRefused('ATTEST_MALFORMED', 'unexpected claim set');
  for (const k of ORDER) {
    if (k === 'ts') { if (!Number.isSafeInteger(c.ts) || c.ts <= 0) throw new AttestationRefused('ATTEST_MALFORMED', 'bad ts'); continue; }
    if (typeof c[k] !== 'string' || !FIELD[k].test(c[k])) throw new AttestationRefused('ATTEST_MALFORMED', 'bad claim ' + k);
  }
  return c;
}

export function canonicalClaims(c) { return [ATTEST_SPEC, ...ORDER.map((k) => String(c[k]))].join('\n'); }
const mac = (secret, c) => createHmac('sha256', secret).update(canonicalClaims(c)).digest('hex');

/** Build claims (plugin side). `body` is the exact request body bytes/string. */
export function buildClaims({ gatewayId, agentId, runId, toolCallId, toolName, sessionKey = '', taskId = '', method = 'POST', path, body = '', now = Date.now() }) {
  return validateClaims({
    gw: String(gatewayId ?? ''), agent: String(agentId ?? ''), run: String(runId ?? ''), call: String(toolCallId ?? ''), tool: String(toolName ?? ''),
    session: String(sessionKey ?? ''), task: String(taskId ?? ''), ts: Math.trunc(now), nonce: randomBytes(18).toString('base64url'),
    method: String(method).toUpperCase(), path: String(path ?? ''), body: sha256Hex(body),
  });
}

export function signAttestation(secret, claims) {
  if (typeof secret !== 'string' || secret.length < 32) throw new Error('attestation secret must be at least 32 characters');
  validateClaims(claims);
  return 'v1.' + b64u(JSON.stringify(claims)) + '.' + mac(secret, claims);
}

export function parseAttestation(header) {
  const m = /^v1\.([A-Za-z0-9_-]{1,4096})\.([0-9a-f]{64})$/.exec(String(header ?? ''));
  if (!m) throw new AttestationRefused('ATTEST_MALFORMED', 'attestation header is malformed');
  let claims; try { claims = JSON.parse(Buffer.from(m[1], 'base64url').toString('utf8')); } catch { throw new AttestationRefused('ATTEST_MALFORMED', 'attestation claims are not JSON'); }
  return { claims: validateClaims(claims), sig: m[2] };
}

/**
 * Single-use key cache with a TTL. R4 L3: with `persistFile` (the broker volume, e.g. /broker-data/hq/replay.jsonl) every accepted key
 * is appended (`key\texpiry`) BEFORE it is reported as fresh, and the file is reloaded (expired lines dropped, then compacted) at
 * start, so a restart does not reopen the replay window. A write failure refuses the key (fail closed). Keys never contain tabs or
 * newlines (claims are validated first). Without a file the cache is memory-only (the plugin side, tests).
 */
export function createReplayCache({ ttlMs = 3 * MAX_SKEW_MS, max = 20_000, now = Date.now, persistFile = null, compactEvery = 5_000 } = {}) {
  const seen = new Map();
  let appended = 0;
  function compact() {
    if (!persistFile) return;
    const t = now(); const lines = [];
    for (const [k, exp] of seen) if (exp > t) lines.push(k + '\t' + exp);
    const tmp = persistFile + '.tmp-' + process.pid;
    writeFileSync(tmp, lines.length ? lines.join('\n') + '\n' : '', { mode: 0o600 });
    renameSync(tmp, persistFile); appended = 0;
  }
  if (persistFile) {
    try { if (lstatSync(persistFile).isSymbolicLink()) throw Object.assign(new Error('replay cache file is a symlink'), { code: 'REPLAY_CACHE_SYMLINK' }); } catch (e) { if (e.code !== 'ENOENT') throw e; }
    let raw = ''; try { raw = readFileSync(persistFile, 'utf8'); } catch (e) { if (e.code !== 'ENOENT') throw e; }
    const t = now();
    for (const line of raw.split('\n')) {
      const i = line.lastIndexOf('\t'); if (i <= 0) continue;
      const exp = Number(line.slice(i + 1)); if (Number.isSafeInteger(exp) && exp > t) seen.set(line.slice(0, i), Math.max(exp, seen.get(line.slice(0, i)) ?? 0));
    }
    compact();
  }
  return {
    /** true on first use; false if replayed. Bounded: expired entries are pruned when full; a cache full of live entries refuses
     *  (fail closed: only callers that already passed the HMAC check reach it, so filling it needs the secret). */
    use(key) {
      const t = now();
      if (seen.size >= max) for (const [k, exp] of seen) if (exp <= t) seen.delete(k);
      const exp = seen.get(key);
      if (exp !== undefined && exp > t) return false;
      if (seen.size >= max) return false;
      if (persistFile) {
        try { appendFileSync(persistFile, key + '\t' + (t + ttlMs) + '\n', { mode: 0o600 }); } catch { return false; }
        if (++appended >= compactEvery) { try { seen.set(key, t + ttlMs); compact(); } catch { /* the append above already persisted it */ } }
      }
      seen.set(key, t + ttlMs); return true;
    },
    size: () => seen.size,
    persistent: Boolean(persistFile),
  };
}

/**
 * createAttestationVerifier({ keys, now, replay, maxSkewMs, notBefore })
 *   keys: Map|object gatewayId -> secret | secret[] (current first, previous second for rotation)
 *   notBefore: refuse claims issued before this time (ms). R4 L3: with a memory-only replay cache the caller passes its own start
 *              time, so a header captured before a restart cannot be replayed after it; with a persistent cache it is not needed.
 * verify({ header, method, path, body, expectTool }) -> claims (throws AttestationRefused)
 */
export function createAttestationVerifier({ keys, now = Date.now, replay = createReplayCache({ now }), maxSkewMs = MAX_SKEW_MS, notBefore = null } = {}) {
  const table = new Map(Object.entries(keys instanceof Map ? Object.fromEntries(keys) : (keys ?? {}))
    .map(([gw, s]) => [gw, (Array.isArray(s) ? s : [s]).filter((x) => typeof x === 'string' && x.length >= 32)]));
  return {
    verify({ header, method, path, body = '', expectTool }) {
      if (!header) throw new AttestationRefused('ATTEST_MISSING', 'request carries no attestation');
      const { claims, sig } = parseAttestation(header);
      const secrets = table.get(claims.gw) ?? [];
      if (!secrets.length) throw new AttestationRefused('ATTEST_UNKNOWN_GATEWAY', 'unknown gateway');
      const given = Buffer.from(sig, 'hex');
      const okSig = secrets.some((s) => { const want = Buffer.from(mac(s, claims), 'hex'); return want.length === given.length && timingSafeEqual(want, given); });
      if (!okSig) throw new AttestationRefused('ATTEST_BAD_SIGNATURE', 'attestation signature is invalid');
      if (claims.method !== String(method).toUpperCase() || claims.path !== path) throw new AttestationRefused('ATTEST_TARGET_MISMATCH', 'attestation is for another request');
      if (claims.body !== sha256Hex(body)) throw new AttestationRefused('ATTEST_BODY_MISMATCH', 'attestation does not match the body');
      if (expectTool && claims.tool !== expectTool) throw new AttestationRefused('ATTEST_TOOL_MISMATCH', 'attestation is for another tool');
      if (Math.abs(now() - claims.ts) > maxSkewMs) throw new AttestationRefused('ATTEST_STALE', 'attestation timestamp is outside the window');
      if (notBefore !== null && claims.ts < notBefore) throw new AttestationRefused('ATTEST_STALE', 'attestation was issued before this broker started');
      if (!replay.use(claims.gw + '|' + claims.nonce)) throw new AttestationRefused('ATTEST_REPLAY', 'attestation nonce was already used');
      return claims;
    },
  };
}

// ---------------------------------------------------------------------------------------------------------------------
// Gateway audit ledger (interface + adapters)
//   ledger.listActivity(params) -> { events: AuditActivityEventV1[], nextCursor? }   ~ RPC audit.activity.list (operator.read)
//   ledger.inspectRun(params)   -> AuditRunInspectResult                              ~ RPC audit.run.inspect   (operator.read)
// ---------------------------------------------------------------------------------------------------------------------

/** Adapter over any authenticated Gateway RPC function `rpc(method, params)` holding an operator.read device token. */
export function createRpcAuditLedger({ rpc }) {
  if (typeof rpc !== 'function') throw new Error('rpc function required');
  return {
    listActivity: (params) => rpc('audit.activity.list', params),
    inspectRun: (params) => rpc('audit.run.inspect', params),
  };
}

/**
 * The Gateway's ledger stores the host toolCallId PSEUDONYMISED: `"sha256:" + sha256hex(rawToolCallId)` (observed on the pinned
 * OpenClaw 2026.11.10, lab R2.2 M6: evidence/R2_2_M6/audit_tool_action_mizan.json). A raw value is accepted too (older builds).
 */
export const ledgerCallIdOf = (rawCallId) => 'sha256:' + sha256Hex(String(rawCallId));
export const sameCall = (ledgerId, rawCallId) => typeof ledgerId === 'string' && (ledgerId === rawCallId || ledgerId === ledgerCallIdOf(rawCallId));

/** In-memory ledger shaped like the documented V1 activity events (tests and the lab); toolCallId hashed like the real Gateway. */
export function createMockAuditLedger({ now = Date.now, hashToolCallIds = true } = {}) {
  const idOf = (c) => (hashToolCallIds && c !== undefined ? ledgerCallIdOf(c) : c);
  const events = []; let seq = 0; let failing = null; let delayVisible = 0;
  const inspect = new Map();
  return {
    events,
    fail(err) { failing = err; },
    setVisibilityDelay(n) { delayVisible = n; },                     // the first n reads miss the newest event (async audit queue)
    recordToolStarted({ agentId, runId, toolCallId, toolName, sessionKey }) {
      seq++; events.push({ eventType: 'tool_action', schemaVersion: 1, eventId: 'ev' + seq, sequence: seq, sourceSequence: seq, occurredAt: now(), kind: 'tool_action',
        action: 'tool.action.started', status: 'started', actor: { type: 'agent', id: agentId }, redaction: 'metadata_only', agentId, runId, toolCallId: idOf(toolCallId), toolName, ...(sessionKey ? { sessionKey } : {}) });
    },
    recordToolFinished({ agentId, runId, toolCallId, toolName, status = 'succeeded' }) {
      seq++; events.push({ eventType: 'tool_action', schemaVersion: 1, eventId: 'ev' + seq, sequence: seq, sourceSequence: seq, occurredAt: now(), kind: 'tool_action',
        action: 'tool.action.finished', status, actor: { type: 'agent', id: agentId }, redaction: 'metadata_only', agentId, runId, toolCallId: idOf(toolCallId), toolName });
    },
    setInspect(runId, result) { inspect.set(runId, result); },
    async listActivity(p = {}) {
      if (failing) throw failing;
      let rows = events.slice();
      if (delayVisible > 0) { delayVisible--; rows = rows.slice(0, -1); }
      rows = rows.filter((e) => (!p.agentId || e.agentId === p.agentId) && (!p.runId || e.runId === p.runId) && (!p.kind || e.kind === p.kind)
        && (!p.status || e.status === p.status) && (p.after === undefined || e.occurredAt >= p.after));
      return { events: rows.reverse().slice(0, p.limit ?? 100) };
    },
    async inspectRun({ runId }) {
      if (failing) throw failing;
      return inspect.get(runId) ?? { schemaVersion: 1, run: { runId, status: 'unknown' }, identity: { state: 'unknown', reasonCode: 'unknown_run', missingEvidence: [], remediation: [] }, decisionDisplays: [], coverage: { state: 'unknown', missingEvidence: [] } };
    },
  };
}

/**
 * createAuditCorrelator({ ledger, mode, attempts, delayMs, windowMs, sleep })
 *   mode: 'off' | 'activity' | 'activity+inspect'
 * correlate(claims) -> { ok: true, evidence } | throws AttestationRefused
 */
export function createAuditCorrelator({ ledger, mode = 'activity', attempts = 6, delayMs = 150, windowMs = 120_000, consumedTtlMs = 24 * 3600_000,
  sleep = (ms) => new Promise((r) => setTimeout(r, ms)), onConflict = () => {}, now = Date.now, consumed: consumedCache = null } = {}) {
  if (!['off', 'activity', 'activity+inspect'].includes(mode)) throw new Error('bad correlation mode');
  if (mode !== 'off' && !ledger) throw new Error('correlation needs an audit ledger');
  const consumed = consumedCache ?? createReplayCache({ ttlMs: consumedTtlMs, max: 100_000, now });

  async function findStarted(c) {
    for (let i = 0; i < attempts; i++) {
      let page;
      try { page = await ledger.listActivity({ agentId: c.agent, runId: c.run, kind: 'tool_action', after: c.ts - windowMs, limit: 200 }); }
      catch { throw new AttestationRefused('AUDIT_UNAVAILABLE', 'the gateway audit ledger could not be read (fail closed)'); }
      const rows = (page?.events ?? []).filter((e) => e && e.eventType === 'tool_action' && e.agentId === c.agent && e.runId === c.run && sameCall(e.toolCallId, c.call));
      if (rows.some((e) => e.status !== 'started')) throw new AttestationRefused('AUDIT_CALL_FINISHED', 'that tool call has already finished');
      const hit = rows.find((e) => e.status === 'started' && e.toolName === c.tool);
      if (hit) return hit;
      if (rows.length) throw new AttestationRefused('AUDIT_TOOL_MISMATCH', 'the recorded tool call is for another tool');
      if (i < attempts - 1) await sleep(delayMs);                 // audit writes are queued asynchronously by the Gateway
    }
    throw new AttestationRefused('AUDIT_NO_TOOL_CALL', 'no live tool call of this agent matches the request (not a real tool call)');
  }

  return {
    mode,
    async correlate(c) {
      if (mode === 'off') return { ok: true, evidence: 'none' };
      const ev = await findStarted(c);
      // R4 L2: the ledger row MUST carry the session and it MUST equal the attested one (the broker's binding lookup uses it)
      if (typeof ev.sessionKey !== 'string' || !ev.sessionKey) throw new AttestationRefused('AUDIT_SESSION_MISSING', 'the recorded tool call carries no session (fail closed)');
      if (ev.sessionKey !== c.session) throw new AttestationRefused('AUDIT_SESSION_MISMATCH', 'session does not match the recorded tool call');
      if (!ev.sessionKey.startsWith('agent:' + c.agent + ':')) throw new AttestationRefused('AUDIT_SESSION_MISMATCH', 'recorded session does not belong to the agent');
      if (mode === 'activity+inspect') {
        let r; try { r = await ledger.inspectRun({ runId: c.run }); } catch { throw new AttestationRefused('AUDIT_UNAVAILABLE', 'run inspection failed (fail closed)'); }
        const ctx = r?.identity?.state === 'present' ? r.identity.context : null;
        // ASSUMPTION (not verifiable from the docs): agentPrincipal.principalRef carries the configured agent id for kind "agent".
        if (!ctx || ctx.runId !== c.run || ctx.agentPrincipal?.kind !== 'agent' || ctx.agentPrincipal?.principalRef !== c.agent)
          throw new AttestationRefused('AUDIT_IDENTITY_MISMATCH', 'run identity does not prove this agent');
      }
      if (!consumed.use(c.gw + '|' + c.run + '|' + c.call)) {
        try { onConflict({ gw: c.gw, agent: c.agent, run: c.run, call: c.call, tool: c.tool }); } catch { /* ignore */ }
        throw new AttestationRefused('AUDIT_CALL_REUSED', 'this tool call was already used for a broker request');
      }
      return { ok: true, evidence: { eventId: ev.eventId, sequence: ev.sequence } };
    },
  };
}
