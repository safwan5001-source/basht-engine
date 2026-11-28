// BASHT HQ — kill switch / oversight hold / budget / readiness via the control plane's POST /internal/v1/hq/preflight
// (review point 7, hook + broker side). INERT unless constructed. Vendored byte-for-byte into plugins/basht-hq/lib/vendor/.
//
// The control plane answers { decision: "allow" | "deny", reasons: [codes] } and NEVER returns a finding, evidence or anything
// executable (app/hq/store.py preflight). This module only maps reason codes to a refusal, so a preflight (and therefore a hold)
// can never make anything run. Unknown codes are a deny (fail closed).
//   live({...})      every EFFECTFUL action: a fresh preflight with tenant, task and (when a grant is needed) the operation.
//                    Control-plane failure => the caller blocks (fail closed).
//   agentState(id, sessionKey?)  READS of governed tools: a cached agent-scope preflight (TTL `ttlMs`, default 5 s, refreshed in
//                    the background; keyed by agent AND host session, because the CP derives the tenant from the session's binding).
//                    Only kill switches / a paused agent block reads; a stale or missing cache never blocks a read.
//   legacyControls(...)  R4 H1: the agent-less check for UNATTESTED legacy requests (today's skill path, i.e. main): only the kill
//                    switches and oversight holds count (agent:main and tenant scope); budget, readiness and grants are NOT applied
//                    to the legacy path (main unchanged). Throws on control-plane failure (callers fail closed for writes).
export const REASONS = Object.freeze({
  kill_switch_global: 'KILL_SWITCH', kill_switch_agent: 'KILL_SWITCH', kill_switch_tenant: 'KILL_SWITCH',
  oversight_hold: 'OVERSIGHT_HOLD', budget_exhausted: 'BUDGET_EXCEEDED', no_active_grant: 'NO_GRANT', tenant_forbidden: 'TENANT_FORBIDDEN',
  agent_target: 'AGENT_NOT_READY', agent_paused: 'AGENT_PAUSED', unknown_agent: 'UNKNOWN_AGENT',
});
const ORDER = ['KILL_SWITCH', 'OVERSIGHT_HOLD', 'AGENT_PAUSED', 'UNKNOWN_AGENT', 'AGENT_NOT_READY', 'TENANT_FORBIDDEN', 'BUDGET_EXCEEDED', 'NO_GRANT', 'CP_DENY'];
const READ_BLOCKING = new Set(['kill_switch_global', 'kill_switch_agent', 'agent_paused']);
// R4 H1: what an oversight hold / kill switch means for the legacy (unattested) path; everything else is ignored there
export const LEGACY_BLOCKING = new Set(['kill_switch_global', 'kill_switch_agent', 'kill_switch_tenant', 'oversight_hold']);

/** Map a preflight reply to null (allow) or { code, reason, reasons }. Anything unexpected is a deny. */
export function denialOf(reply) {
  const reasons = Array.isArray(reply?.reasons) ? reply.reasons.filter((r) => typeof r === 'string').slice(0, 20) : null;
  if (!reasons || (reply.decision !== 'allow' && reply.decision !== 'deny')) return { code: 'CP_BAD_REPLY', reason: 'malformed preflight reply', reasons: [] };
  if (reply.decision === 'allow' && reasons.length === 0) return null;
  const codes = reasons.map((r) => REASONS[r] ?? 'CP_DENY');
  if (!codes.length) codes.push('CP_DENY');
  const code = ORDER.find((c) => codes.includes(c)) ?? 'CP_DENY';
  return { code, reason: 'control plane preflight: ' + (reasons.join(', ') || 'deny'), reasons };
}

export function createPreflightCache({ cp, ttlMs = 5_000, now = Date.now, log = () => {}, tenantFor = () => undefined } = {}) {
  const cache = new Map();                                     // agentId + session -> { at, reasons }
  const inflight = new Map();
  const keyOf = (agentId, sessionKey) => agentId + '\n' + (sessionKey ?? '');
  // kill switches / a paused agent are facts about the AGENT, not the session: every session of that agent sees them at once
  const remember = (agentId, reasons) => { const agentLevel = reasons.filter((r) => READ_BLOCKING.has(r)); if (agentLevel.length) cache.set(keyOf(agentId), { at: now(), reasons: agentLevel }); };
  async function refreshAgent(agentId, sessionKey) {
    if (!cp) return null;
    const k = keyOf(agentId, sessionKey);
    if (inflight.has(k)) return inflight.get(k);
    const p = (async () => {
      try {
        const r = await cp.preflight(agentId, { agent_id: agentId, session_key: sessionKey, tenant_id: sessionKey ? undefined : tenantFor(agentId) });
        const reasons = Array.isArray(r?.reasons) ? r.reasons.filter((x) => typeof x === 'string') : [];
        if (cache.size > 5000) cache.delete(cache.keys().next().value);
        cache.set(k, { at: now(), reasons }); remember(agentId, reasons); return reasons;
      } catch (e) { log({ evt: 'hq_preflight_refresh_failed', code: e?.code ?? 'error' }); return null; }
      finally { inflight.delete(k); }
    })();
    inflight.set(k, p); return p;
  }
  return {
    refreshAgent,
    /** Synchronous: { fresh, blockReads: null | {code, reason} }. Triggers a background refresh when stale. */
    agentState(agentId, sessionKey) {
      const c = cache.get(keyOf(agentId, sessionKey));
      const agentLevel = sessionKey ? cache.get(keyOf(agentId)) : null;
      const fresh = Boolean(c) && now() - c.at <= ttlMs;
      if (!fresh) refreshAgent(agentId, sessionKey).catch(() => {});
      const live = (e) => (e && now() - e.at <= ttlMs ? e.reasons : []);
      const hit = [...(c?.reasons ?? []), ...live(agentLevel)].find((r) => READ_BLOCKING.has(r));
      return { fresh, blockReads: hit ? { code: REASONS[hit], reason: 'control plane: ' + hit } : null };
    },
    /** Live preflight for an effectful action. Throws on control-plane failure (callers fail closed). */
    async live({ agentId, tenantId, taskId, operation, sessionKey, signal }) {
      if (!cp) { const e = new Error('control plane is not configured'); e.code = 'CP_NOT_CONFIGURED'; throw e; }
      const r = await cp.preflight(agentId, { agent_id: agentId, session_key: sessionKey, tenant_id: tenantId, task_id: taskId, operation }, { signal });
      const blocking = (Array.isArray(r?.reasons) ? r.reasons : []).filter((x) => typeof x === 'string' && READ_BLOCKING.has(x));
      cache.set(keyOf(agentId, sessionKey), { at: now(), reasons: blocking }); remember(agentId, blocking);
      return denialOf(r);
    },
    /**
     * R4 H1 — legacy (unattested) EFFECTFUL request: preflight for `agentId` (main) in `tenantId` without a session, and keep only
     * kill switches and oversight holds. Returns null (allow) or a denial. Throws on control-plane failure / a malformed reply.
     */
    async legacyControls({ agentId = 'main', tenantId, signal }) {
      if (!cp) { const e = new Error('control plane is not configured'); e.code = 'CP_NOT_CONFIGURED'; throw e; }
      const r = await cp.preflight(agentId, { agent_id: agentId, tenant_id: tenantId }, { signal });
      const reasons = Array.isArray(r?.reasons) ? r.reasons.filter((x) => typeof x === 'string') : null;
      if (!reasons || (r.decision !== 'allow' && r.decision !== 'deny')) { const e = new Error('malformed preflight reply'); e.code = 'CP_BAD_REPLY'; throw e; }
      const hits = reasons.filter((x) => LEGACY_BLOCKING.has(x));
      if (!hits.length) return null;
      const code = hits.includes('oversight_hold') && !hits.some((x) => x.startsWith('kill_switch')) ? 'OVERSIGHT_HOLD' : 'KILL_SWITCH';
      return { code, reason: 'control plane (legacy path): ' + hits.join(', '), reasons: hits };
    },
  };
}

/**
 * Session <-> task binding (lab finding E-16: a model can pass another tenant's task_id). The control plane binds the hook session it
 * created when waking an agent to exactly one (tenant, task); every hq__/broker__ call of a NEW agent, reads included, must come from
 * a bound session and may name only that task/tenant.
 * Cache (R4 L1): a positive entry lives at most min(`ttlMs`, expires_at - now); `ttlMs` defaults to 10 s and is CAPPED at
 * `maxStalenessMs` (10 s), so an unbind or a finished task is honoured within 10 s at worst. "Not bound" is cached `negativeTtlMs`
 * (default 2 s). `invalidate(agent, session)` / `invalidateAll()` drop entries at once, and `noteVersion(v)` flushes everything when
 * the control plane reports a different bindings version (any reply carrying `bindings_version` / `binding_version`).
 * Control-plane failure without a cached binding => the caller refuses (fail closed).
 * get(agentId, sessionKey) -> { tenant_id, task_id, binding_id?, expires_at? } | null (not bound); throws on control-plane failure.
 */
export const BINDING_MAX_STALENESS_MS = 10_000;
export function createBindingCache({ cp, ttlMs = BINDING_MAX_STALENESS_MS, negativeTtlMs = 2_000, maxStalenessMs = BINDING_MAX_STALENESS_MS, now = Date.now } = {}) {
  const cache = new Map();
  const ttl = Math.max(0, Math.min(Number(ttlMs) || 0, maxStalenessMs));
  const negTtl = Math.max(0, Math.min(Number(negativeTtlMs) || 0, maxStalenessMs));
  let version = null;
  function noteVersion(v) {
    if (v === undefined || v === null) return;
    const s = String(v); if (version !== null && s !== version) cache.clear();
    version = s;
  }
  return {
    ttlMs: ttl,
    noteVersion,
    invalidate: (agentId, sessionKey) => cache.delete(agentId + '\n' + sessionKey),
    invalidateAll: () => cache.clear(),
    size: () => cache.size,
    async get(agentId, sessionKey, { signal } = {}) {
      if (!cp) { const e = new Error('control plane is not configured'); e.code = 'CP_NOT_CONFIGURED'; throw e; }
      const k = agentId + '\n' + sessionKey; const c = cache.get(k); const t = now();
      if (c && t < c.until) return c.binding;
      if (c) cache.delete(k);
      let binding = null; let until = t + negTtl;
      try {
        const r = await cp.getSessionBinding(agentId, { session_key: sessionKey }, { signal });
        if (!r || r.agent_id !== agentId || r.session_key !== sessionKey || typeof r.tenant_id !== 'string' || typeof r.task_id !== 'string') { const e = new Error('malformed binding'); e.code = 'CP_BAD_REPLY'; throw e; }
        noteVersion(r.bindings_version ?? r.binding_version);
        const exp = r.expires_at ? Date.parse(r.expires_at) : NaN;
        if (r.expires_at && !(exp > t)) binding = null;                       // expired (or unparsable expiry): not bound
        else {
          binding = { tenant_id: r.tenant_id, task_id: r.task_id.toLowerCase(), ...(r.binding_id ? { binding_id: String(r.binding_id) } : {}), ...(r.expires_at ? { expires_at: r.expires_at } : {}) };
          until = Math.min(t + ttl, Number.isFinite(exp) ? exp : t + ttl);
        }
      } catch (e) { if (e?.status !== 404) throw e; }
      if (cache.size > 5000) cache.delete(cache.keys().next().value);
      if (until > t) cache.set(k, { until, binding });
      return binding;
    },
  };
}
