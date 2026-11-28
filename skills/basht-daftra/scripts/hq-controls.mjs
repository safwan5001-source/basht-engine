// BASHT HQ — kill-switch and oversight-hold cache (review point 7, hook + broker side).
//
// INERT unless constructed. Vendored byte-for-byte into plugins/basht-hq/lib/vendor/.
//
// The control plane publishes a signed CONTROLS SNAPSHOT:
//   { version, issued_at, kill: [{ scope: '*' | 'agent:<id>' | 'tenant:<id>', active, reason? }],
//     holds: [{ hold_id, scope: 'task' | 'agent' | 'tenant', id, active, reason?, placed_by? }] }
// The cache receives it by PUSH (applyPush, signature checked) or POLL (fetchSnapshot every pollIntervalMs) and answers:
//   isKilled({ agentId, tenantId })            -> matching kill scope or null
//   activeHold({ agentId, tenantId, taskId })  -> matching hold or null
//   fresh()                                    -> false when the last good snapshot is older than staleAfterMs
// Semantics enforced by the callers (plugin hook, broker):
//   * a kill switch blocks the agent (all tools of a new agent; governed hq__/broker__ tools of main);
//   * an oversight HOLD blocks EFFECTFUL actions only (reads continue) for its task / agent / tenant;
//   * a stale cache blocks effectful tools of NEW agents only (main's native tools never depend on this cache).
// Holds are deny-only data: the cache keeps only { hold_id, scope, id, active, reason }; every other field a snapshot carries
// (e.g. an "action" or "tool" a holder might try to smuggle in) is dropped, so placing a hold can never make anything RUN.
import { createHmac, timingSafeEqual, createPublicKey, sign as edSign, verify as edVerify, KeyObject } from 'node:crypto';

export const CONTROLS_SPEC = 'basht-hq-controls-v1';
const SCOPE_ID = /^[a-z0-9][a-z0-9_.:-]{0,127}$/i;

/** Stable JSON (sorted keys) so both sides sign the same bytes. */
export function stableJson(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(stableJson).join(',') + ']';
  return '{' + Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => JSON.stringify(k) + ':' + stableJson(v[k])).join(',') + '}';
}
// Two signature schemes:
//   "ed25519=<base64>"  PREFERRED: the control plane signs with its private key; every verifier (plugin on the TD-A host, broker)
//                       holds only the PUBLIC key, so nothing on the agents' host can mint a snapshot (e.g. one that lifts a hold).
//   "v1=<hex hmac>"     shared-secret fallback; only acceptable where the verifier's key is held by nobody who could misuse it
//                       (never on the TD-A host, where main's exec can read it).
// A verifier configured with a public key accepts ONLY ed25519 signatures (no downgrade to HMAC).
const payloadOf = (snapshot) => Buffer.from(CONTROLS_SPEC + '\n' + stableJson(snapshot));
const isPublicKeyPem = (k) => typeof k === 'string' && k.includes('-----BEGIN PUBLIC KEY-----');
export function signSnapshot(key, snapshot) {
  if (key instanceof KeyObject && key.type === 'private') return 'ed25519=' + edSign(null, payloadOf(snapshot), key).toString('base64');
  return 'v1=' + createHmac('sha256', key).update(payloadOf(snapshot)).digest('hex');
}
export function verifySnapshot(key, snapshot, signature) {
  if (typeof signature !== 'string') return false;
  const pub = key instanceof KeyObject ? (key.type === 'public' ? key : null) : (isPublicKeyPem(key) ? (() => { try { return createPublicKey(key); } catch { return null; } })() : null);
  if (pub || isPublicKeyPem(key)) {
    const m = /^ed25519=([A-Za-z0-9+/]{86}==)$/.exec(signature);
    if (!m || !pub) return false;
    try { return edVerify(null, payloadOf(snapshot), pub, Buffer.from(m[1], 'base64')); } catch { return false; }
  }
  if (typeof key !== 'string' || !/^v1=[0-9a-f]{64}$/.test(signature)) return false;
  const want = Buffer.from(signSnapshot(key, snapshot)); const got = Buffer.from(signature);
  return want.length === got.length && timingSafeEqual(want, got);
}

/** Keep only well-formed, known fields. Returns null when the snapshot itself is unusable. */
export function sanitizeSnapshot(s) {
  if (!s || typeof s !== 'object' || !Number.isSafeInteger(s.version) || s.version < 0) return null;
  const issued = Date.parse(s.issued_at);
  if (!Number.isFinite(issued)) return null;
  const kill = (Array.isArray(s.kill) ? s.kill : []).filter((k) => k && typeof k.scope === 'string' && (k.scope === '*' || /^(agent|tenant):/.test(k.scope)) && SCOPE_ID.test(k.scope.replace(/^\*$/, 'all')))
    .map((k) => ({ scope: k.scope, active: k.active === true, reason: typeof k.reason === 'string' ? k.reason.slice(0, 200) : undefined }));
  const holds = (Array.isArray(s.holds) ? s.holds : []).filter((h) => h && typeof h.hold_id === 'string' && SCOPE_ID.test(h.hold_id) && ['task', 'agent', 'tenant'].includes(h.scope) && typeof h.id === 'string' && SCOPE_ID.test(h.id))
    .map((h) => ({ hold_id: h.hold_id, scope: h.scope, id: h.id, active: h.active === true, reason: typeof h.reason === 'string' ? h.reason.slice(0, 200) : undefined }));
  return { version: s.version, issued_at: new Date(issued).toISOString(), kill, holds };
}

/**
 * createControlsCache({ fetchSnapshot, secret, pollIntervalMs, staleAfterMs, now, log })
 *   fetchSnapshot: async () => ({ snapshot, signature })   (poll path; e.g. GET /v1/hq/controls on the control plane)
 *   secret: verification key — an Ed25519 PUBLIC key (PEM or KeyObject; preferred) or an HMAC secret. Every snapshot (poll or
 *           push) must carry a valid signature under it. Without a key every snapshot is
 *           refused (the cache stays stale => effectful tools of new agents stay blocked) unless requireSignature is false
 *           (tests / an in-process source only).
 */
export function createControlsCache({ fetchSnapshot, secret, requireSignature = true, pollIntervalMs = 5_000, staleAfterMs = 15_000, now = Date.now, log = () => {} } = {}) {
  let current = null; let receivedAt = 0; let timer = null; let inflight = null; let lastError = null;

  function accept(raw, signature, source) {
    if (!secret && requireSignature) { lastError = 'no_secret'; log({ evt: 'hq_controls_rejected', source, reason: 'no_secret' }); return false; }
    if (secret && !verifySnapshot(secret, raw, signature)) { lastError = 'bad_signature'; log({ evt: 'hq_controls_rejected', source, reason: 'bad_signature' }); return false; }
    const snap = sanitizeSnapshot(raw);
    if (!snap) { lastError = 'malformed'; log({ evt: 'hq_controls_rejected', source, reason: 'malformed' }); return false; }
    if (current && snap.version < current.version) return false;          // never roll back to an older snapshot
    current = snap; receivedAt = now(); lastError = null; return true;
  }

  async function refresh() {
    if (!fetchSnapshot) return false;
    if (inflight) return inflight;
    inflight = (async () => {
      try { const r = await fetchSnapshot(); return accept(r?.snapshot, r?.signature, 'poll'); }
      catch (e) { lastError = 'fetch_failed'; log({ evt: 'hq_controls_poll_failed', code: e?.code ?? e?.name ?? 'error' }); return false; }
      finally { inflight = null; }
    })();
    return inflight;
  }

  const fresh = () => current !== null && now() - receivedAt <= staleAfterMs;
  const activeKills = () => (current?.kill ?? []).filter((k) => k.active);
  const activeHolds = () => (current?.holds ?? []).filter((h) => h.active);

  return {
    applyPush: (snapshot, signature) => accept(snapshot, signature, 'push'),
    refresh,
    start() { if (timer || !fetchSnapshot) return; refresh(); timer = setInterval(refresh, pollIntervalMs); timer.unref?.(); },
    stop() { if (timer) { clearInterval(timer); timer = null; } },
    fresh,
    state: () => ({ fresh: fresh(), version: current?.version ?? null, ageMs: current ? now() - receivedAt : null, lastError }),
    isKilled({ agentId, tenantId } = {}) {
      return activeKills().find((k) => k.scope === '*' || (agentId && k.scope === 'agent:' + agentId) || (tenantId && k.scope === 'tenant:' + tenantId)) ?? null;
    },
    activeHold({ agentId, tenantId, taskId } = {}) {
      return activeHolds().find((h) => (h.scope === 'task' && taskId && h.id === taskId) || (h.scope === 'agent' && agentId && h.id === agentId) || (h.scope === 'tenant' && tenantId && h.id === tenantId)) ?? null;
    },
  };
}
