// BASHT HQ — kill switch / oversight hold / budget / readiness via the control plane's POST /internal/v1/hq/preflight
// (review point 7, hook + broker side). INERT unless constructed. Vendored byte-for-byte into plugins/basht-hq/lib/vendor/.
//
// The control plane answers { decision: "allow" | "deny", reasons: [codes] } and NEVER returns a finding, evidence or anything
// executable (app/hq/store.py preflight). This module only maps reason codes to a refusal, so a preflight (and therefore a hold)
// can never make anything run. Unknown codes are a deny (fail closed).
//   live({...})      every EFFECTFUL action: a fresh preflight with tenant, task and (when a grant is needed) the operation.
//                    Control-plane failure => the caller blocks (fail closed).
//   agentState(id)   READS of governed tools: a cached agent-scope preflight (TTL `ttlMs`, default 5 s, refreshed in the background).
//                    Only kill switches / a paused agent block reads; a stale or missing cache never blocks a read.
export const REASONS = Object.freeze({
  kill_switch_global: 'KILL_SWITCH', kill_switch_agent: 'KILL_SWITCH', kill_switch_tenant: 'KILL_SWITCH',
  oversight_hold: 'OVERSIGHT_HOLD', budget_exhausted: 'BUDGET_EXCEEDED', no_active_grant: 'NO_GRANT', tenant_forbidden: 'TENANT_FORBIDDEN',
  agent_target: 'AGENT_NOT_READY', agent_paused: 'AGENT_PAUSED', unknown_agent: 'UNKNOWN_AGENT',
});
const ORDER = ['KILL_SWITCH', 'OVERSIGHT_HOLD', 'AGENT_PAUSED', 'UNKNOWN_AGENT', 'AGENT_NOT_READY', 'TENANT_FORBIDDEN', 'BUDGET_EXCEEDED', 'NO_GRANT', 'CP_DENY'];
const READ_BLOCKING = new Set(['kill_switch_global', 'kill_switch_agent', 'agent_paused']);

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

export function createPreflightCache({ cp, ttlMs = 5_000, now = Date.now, log = () => {} } = {}) {
  const cache = new Map();                                     // agentId -> { at, reasons }
  const inflight = new Map();
  async function refreshAgent(agentId) {
    if (!cp) return null;
    if (inflight.has(agentId)) return inflight.get(agentId);
    const p = (async () => {
      try {
        const r = await cp.preflight(agentId, { agent_id: agentId });
        const reasons = Array.isArray(r?.reasons) ? r.reasons.filter((x) => typeof x === 'string') : [];
        cache.set(agentId, { at: now(), reasons }); return reasons;
      } catch (e) { log({ evt: 'hq_preflight_refresh_failed', code: e?.code ?? 'error' }); return null; }
      finally { inflight.delete(agentId); }
    })();
    inflight.set(agentId, p); return p;
  }
  return {
    refreshAgent,
    /** Synchronous: { fresh, blockReads: null | {code, reason} }. Triggers a background refresh when stale. */
    agentState(agentId) {
      const c = cache.get(agentId);
      const fresh = Boolean(c) && now() - c.at <= ttlMs;
      if (!fresh) refreshAgent(agentId).catch(() => {});
      const hit = c?.reasons.find((r) => READ_BLOCKING.has(r));
      return { fresh, blockReads: hit ? { code: REASONS[hit], reason: 'control plane: ' + hit } : null };
    },
    /** Live preflight for an effectful action. Throws on control-plane failure (callers fail closed). */
    async live({ agentId, tenantId, taskId, operation, signal }) {
      if (!cp) { const e = new Error('control plane is not configured'); e.code = 'CP_NOT_CONFIGURED'; throw e; }
      const r = await cp.preflight(agentId, { agent_id: agentId, tenant_id: tenantId, task_id: taskId, operation }, { signal });
      cache.set(agentId, { at: now(), reasons: (Array.isArray(r?.reasons) ? r.reasons : []).filter((x) => typeof x === 'string' && READ_BLOCKING.has(x)) });
      return denialOf(r);
    },
  };
}

/**
 * Session <-> task binding (lab finding E-16: a model can pass another tenant's task_id). The control plane binds the hook session it
 * created when waking an agent to exactly one (tenant, task); every hq__/broker__ call of a NEW agent, reads included, must come from
 * a bound session and may name only that task/tenant. Bindings are immutable, so they are cached (`ttlMs`, default 60 s); "not
 * bound" is cached briefly too. Control-plane failure without a cached binding => the caller refuses (fail closed).
 * get(agentId, sessionKey) -> { tenant_id, task_id } | null (not bound); throws on control-plane failure.
 */
export function createBindingCache({ cp, ttlMs = 60_000, negativeTtlMs = 5_000, now = Date.now } = {}) {
  const cache = new Map();
  return {
    async get(agentId, sessionKey, { signal } = {}) {
      if (!cp) { const e = new Error('control plane is not configured'); e.code = 'CP_NOT_CONFIGURED'; throw e; }
      const k = agentId + '\n' + sessionKey; const c = cache.get(k);
      if (c && now() - c.at <= (c.binding ? ttlMs : negativeTtlMs)) return c.binding;
      let binding = null;
      try {
        const r = await cp.getSessionBinding(agentId, { session_key: sessionKey }, { signal });
        if (!r || r.agent_id !== agentId || r.session_key !== sessionKey || typeof r.tenant_id !== 'string' || typeof r.task_id !== 'string') { const e = new Error('malformed binding'); e.code = 'CP_BAD_REPLY'; throw e; }
        if (r.expires_at && Date.parse(r.expires_at) <= now()) binding = null;
        else binding = { tenant_id: r.tenant_id, task_id: r.task_id.toLowerCase() };
      } catch (e) { if (e?.status !== 404) throw e; }
      if (cache.size > 5000) cache.delete(cache.keys().next().value);
      cache.set(k, { at: now(), binding }); return binding;
    },
  };
}
