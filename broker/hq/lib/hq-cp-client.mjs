// BASHT HQ — client for the REAL control plane (safwan-api `services/api/app/hq/`, routes under /internal/v1/hq/*).
// INERT unless constructed. Vendored byte-for-byte into plugins/basht-hq/lib/vendor/.
//
// Wire contract (app/hq/auth.py; docs/hq/HQ-CONTROL-PLANE-COORDINATION.md §7). Four principals; this client speaks the three
// machine ones:
//   gateway  x-hq-gw TD-A | TD-B   key = the CP's HQ_GATEWAY_TDA_SECRET / HQ_GATEWAY_TDB_SECRET (the basht-hq PLUGIN on a gateway)
//            x-hq-sig = hex(HMAC-SHA256(key, "basht-hq-gw-v1\n<gw>\n<METHOD>\n<path?query>\n<ts>\n<nonce>\n<sha256(body)>\n<agent>"))
//   BROKER   x-hq-gw BROKER         key = the CP's HQ_BROKER_SECRET (the broker; R1.2, R4 M8: it holds NO gateway key)
//            x-hq-sig = hex(HMAC-SHA256(key, "basht-hq-broker-v1\nBROKER\n<METHOD>\n<path?query>\n<ts>\n<nonce>\n<sha256(body)>\n<agent>"))
//   headers  x-hq-gw, x-hq-agent, x-hq-ts (unix SECONDS), x-hq-nonce ([A-Za-z0-9_-]{22,64}), x-hq-sig (hex), each exactly once
//   The asserted agent is INSIDE the signature: one request asserts exactly one agent (the host-resolved / attested agentId).
//   TD-A and BROKER may assert any agent except miyar/haseen; TD-B may assert only miyar/haseen (403 agent_not_in_gateway_domain).
//   BROKER may call only BROKER_ROUTES (403 broker_route_forbidden elsewhere; refused locally here before any network).
//   Effect OUTCOMES (in_flight, confirm, fail, retry) are BROKER-only (403 effect_outcome_broker_only; refused locally for gateways).
//   Key: the env var NAMED in `secretEnv`; never logged.
// Session rule (R1.2 §7.4): every gateway / broker call on tenant data carries the acting agent's HOST session key (`session_key`);
// the CP derives tenant/task from the live binding and refuses a contradicting tenant/task. Only `main` without a binding omits it
// and then names the tenant explicitly.
// Errors are FastAPI HTTPExceptions: { "detail": { "code": "...", ...extra } } — 401 service_auth_failed (no oracle), 403 policy,
// 404, 409, 422, 423 effect_paused {reasons}, 429, 503. Parameterised reads are POST with a JSON body.
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export const CP_SPEC = 'basht-hq-gw-v1';
export const CP_BROKER_SPEC = 'basht-hq-broker-v1';
// P2-C (CP auth.py, HQ_TDA_KEY_MODE optional|required): a TD-A agent's OWN sub-key HQ_GATEWAY_TDA_SECRET_<AGENT> signs the same canonical
// string under this context (headers unchanged, x-hq-gw: TD-A); it verifies only for the agent it is named after.
export const CP_AGENT_SPEC = 'basht-hq-gw-agent-v1';
export const CP_PREFIX = '/internal/v1/hq';
export const CP_MAX_SKEW_S = 60;
export const BROKER_PRINCIPAL = 'BROKER';
export const GATEWAYS = Object.freeze(['TD-A', 'TD-B']);
export const PRINCIPALS = Object.freeze([...GATEWAYS, BROKER_PRINCIPAL]);
export const OVERSIGHT_AGENTS = Object.freeze(['miyar', 'haseen']);
// §7.3: the only routes the BROKER principal may call
export const BROKER_ROUTES = Object.freeze(['/sessions/binding', '/preflight', '/effects/reserve', '/effects/in_flight', '/effects/confirm', '/effects/unknown',
  '/effects/fail', '/effects/retry', '/effects/get', '/approvals/consume', '/usage', '/broker/events',
  // P2 (CP Track C auth.py BROKER_ROUTES: hq_business_check / _legacy_reserve / _legacy_resolve, hq_egress_check)
  '/business/fingerprints/check', '/business/fingerprints/reserve', '/business/fingerprints/resolve', '/egress/grants/check',
  // Phase 3 (P2-R M7, CP auth.py hq_search_consume): the persistent search meter
  '/egress/search/consume',
  // Phase 4 (V2, CP auth.py hq_visual_asset_gate): approved brand assets for the visual gate
  '/visual-assets/gate']);
// P2 routes the engine calls, as implemented by the CP's Track C (services/api/app/hq/router.py + business.py / usage.py / egress.py /
// knowledge_import.py; uncommitted in the CP worktree at the time of writing — re-check against its coordination doc §8 when it lands).
export const P2_ROUTES = Object.freeze(['/business/fingerprints/check', '/business/fingerprints/reserve', '/business/fingerprints/resolve',
  '/egress/grants/check', '/egress/grants/request', '/usage/model-events', '/budget/precheck', '/budget/release']);
export const BROKER_ONLY_ROUTES = Object.freeze(['/effects/in_flight', '/effects/confirm', '/effects/fail', '/effects/retry', '/broker/events']);
const AGENT_RE = /^[a-z][a-z0-9_-]{1,31}$/;
const SESSION_RE = /^[A-Za-z0-9:_.-]{1,200}$/;
const sha = (b) => createHash('sha256').update(b ?? '').digest('hex');

export class ControlPlaneError extends Error {
  constructor(message, { status = 0, code = 'CP_ERROR', reasons, extra } = {}) { super(message); this.name = 'ControlPlaneError'; this.status = status; this.code = code; if (reasons) this.reasons = reasons; if (extra) this.extra = extra; }
}

const specOf = (principal) => (principal === BROKER_PRINCIPAL ? CP_BROKER_SPEC : CP_SPEC);
export const cpCanonical = ({ gateway, method, target, ts, nonce, bodySha256, agent, agentKey = false }) =>
  [agentKey ? CP_AGENT_SPEC : specOf(gateway), gateway, String(method).toUpperCase(), target, String(ts), nonce, bodySha256, agent].join('\n');
export const agentKeyEnv = (prefix, agent) => prefix + String(agent).toUpperCase().replace(/-/g, '_');
export const cpSign = (secret, canonical) => createHmac('sha256', secret).update(canonical).digest('hex');
/** Same static binding rule as app/hq/auth.py assertion_allowed() (BROKER = the TD-A rule). */
export function assertionAllowed(gateway, agent) {
  if (agent === 'owner') return false;
  if (OVERSIGHT_AGENTS.includes(agent)) return gateway === 'TD-B';
  return gateway === 'TD-A' || gateway === BROKER_PRINCIPAL;
}
/** Adds `session_key` when one is given (gateway / broker on tenant data); never sends an empty one. */
const withSession = (body, sessionKey) => (typeof sessionKey === 'string' && sessionKey ? { session_key: sessionKey, ...body } : body);
const defined = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && v !== null && v !== ''));

function validateBaseUrl(raw) {
  const u = new URL(String(raw));
  const loop = ['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname);
  const priv = /\.railway\.internal$/.test(u.hostname);
  if (u.username || u.password || u.search || u.hash || (u.pathname !== '/' && u.pathname !== '')) throw new Error('control-plane URL must be a bare origin (no credentials, path, query or fragment)');
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && (loop || priv))) throw new Error('control-plane URL must be https (http only for loopback or *.railway.internal)');
  return u;
}

/**
 * createControlPlaneClient({ baseUrl, gateway, secretEnv, env, fetcher, timeoutMs, now })
 *   request(method, path, body, { agent, signal }) -> parsed JSON; path is relative to /internal/v1/hq (e.g. '/preflight')
 */
export function createControlPlaneClient({ baseUrl, gateway = 'TD-A', secretEnv = 'BASHT_HQ_CP_SECRET', agentSecretEnvPrefix = null, env = process.env, fetcher = fetch, timeoutMs = 3_000, now = Date.now } = {}) {
  const base = baseUrl ? validateBaseUrl(baseUrl) : null;
  if (!PRINCIPALS.includes(gateway)) throw new Error('principal must be TD-A, TD-B or BROKER');
  const isBroker = gateway === BROKER_PRINCIPAL;
  if (!/^[A-Z][A-Z0-9_]{2,63}$/.test(String(secretEnv))) throw new Error('secretEnv must be an environment variable NAME');
  if (agentSecretEnvPrefix !== null && (gateway !== 'TD-A' || !/^[A-Z][A-Z0-9_]{2,40}_$/.test(String(agentSecretEnvPrefix)))) throw new Error('agentSecretEnvPrefix: TD-A only, an env-var NAME prefix ending in _');

  async function request(method, path, body, { agent, signal } = {}) {
    if (!base) throw new ControlPlaneError('control plane is not configured', { code: 'CP_NOT_CONFIGURED' });
    if (typeof agent !== 'string' || !AGENT_RE.test(agent)) throw new ControlPlaneError('a host-resolved agent id is required', { code: 'CP_BAD_AGENT' });
    // per-agent TD-A sub-key when one is configured for THIS agent (CP HQ_TDA_KEY_MODE optional|required), else the domain key
    const own = agentSecretEnvPrefix ? env[agentKeyEnv(agentSecretEnvPrefix, agent)] : undefined;
    const agentKey = typeof own === 'string' && Buffer.byteLength(own) >= 32;
    const secret = agentKey ? own : env[secretEnv];
    if (typeof secret !== 'string' || Buffer.byteLength(secret) < 32) throw new ControlPlaneError('gateway key is not configured', { code: 'CP_NOT_CONFIGURED' });
    if (!assertionAllowed(gateway, agent)) throw new ControlPlaneError(`gateway ${gateway} cannot assert ${agent}`, { code: 'agent_not_in_gateway_domain', status: 403 });
    if (!/^\/[a-z][a-z0-9/_-]{0,80}$/.test(path)) throw new ControlPlaneError('bad control-plane path', { code: 'CP_BAD_PATH' });
    if (isBroker && !BROKER_ROUTES.includes(path)) throw new ControlPlaneError('the broker principal may not call ' + path, { code: 'broker_route_forbidden', status: 403 });
    if (!isBroker && BROKER_ONLY_ROUTES.includes(path)) throw new ControlPlaneError(path + ' is recorded by the broker only', { code: 'effect_outcome_broker_only', status: 403 });
    if (body && typeof body === 'object' && body.session_key !== undefined && !SESSION_RE.test(String(body.session_key))) throw new ControlPlaneError('session key does not match the host session grammar', { code: 'CP_BAD_SESSION' });
    const target = CP_PREFIX + path;
    const payload = body === undefined ? '' : JSON.stringify(body);
    const ts = Math.floor(now() / 1000); const nonce = randomBytes(24).toString('base64url');
    const sig = cpSign(secret, cpCanonical({ gateway, method, target, ts, nonce, bodySha256: sha(payload), agent, agentKey }));
    const timeout = AbortSignal.timeout(timeoutMs);
    let res;
    try {
      res = await fetcher(new URL(target, base), {
        method, redirect: 'manual', signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
        headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'x-hq-gw': gateway, 'x-hq-agent': agent, 'x-hq-ts': String(ts), 'x-hq-nonce': nonce, 'x-hq-sig': sig },
        ...(payload ? { body: payload } : {}),
      });
    } catch (e) { throw new ControlPlaneError('control plane unreachable (' + (e?.name === 'TimeoutError' ? 'timeout' : (e?.cause?.code ?? e?.name ?? 'error')) + ')', { code: e?.name === 'TimeoutError' ? 'CP_TIMEOUT' : 'CP_UNREACHABLE' }); }
    const text = await res.text();
    if (text.length > 1024 * 1024) throw new ControlPlaneError('control-plane reply too large', { status: res.status, code: 'CP_REPLY_TOO_LARGE' });
    let json = null; try { json = text ? JSON.parse(text) : {}; } catch { throw new ControlPlaneError('control-plane reply is not JSON', { status: res.status, code: 'CP_BAD_REPLY' }); }
    if (res.status < 200 || res.status >= 300) {
      const d = json?.detail && typeof json.detail === 'object' ? json.detail : {};
      const extra = {}; for (const k of ['blocking_effect_id', 'blocking_state', 'action_class', 'state', 'kind', 'fingerprint', 'blocking_fingerprint_id', 'blocking_source', 'blocking_task_id', 'reason']) if (typeof d[k] === 'string') extra[k] = d[k];
      throw new ControlPlaneError('control plane refused (' + res.status + ')', { status: res.status, code: typeof d.code === 'string' ? d.code : 'CP_HTTP_' + res.status, reasons: Array.isArray(d.reasons) ? d.reasons.filter((r) => typeof r === 'string') : undefined, extra: Object.keys(extra).length ? extra : undefined });
    }
    return json;
  }

  const as = (agent, o) => ({ ...(o ?? {}), agent });
  return {
    request, gateway, principal: gateway, isBroker,
    configured: () => Boolean(base) && typeof env[secretEnv] === 'string' && Buffer.byteLength(env[secretEnv]) >= 32,
    // tasks        -> task row { tenant_id, task_id, assignee, state, effect_status, ... } | 404 task_not_found
    getTask: (agent, { tenant_id, task_id, session_key }, o) => request('POST', '/tasks/get', withSession(defined({ tenant_id, task_id }), session_key), as(agent, o)),
    createTask: (agent, body, o) => request('POST', '/tasks', body, as(agent, o)),
    transitionTask: (agent, body, o) => request('POST', '/tasks/transition', body, as(agent, o)),
    // grants       -> { active, grant_id, valid_until } | { active: false, reason }
    checkGrant: (agent, { agent_id = agent, tenant_id, operation, task_id, session_key }, o) => request('POST', '/grants/check', withSession(defined({ agent_id, tenant_id, operation, task_id }), session_key), as(agent, o)),
    // preflight    -> { decision: allow|deny, reasons: [...], tenant_id, task_id } (kill switch, oversight hold, budget, readiness,
    //                 tenant, grant; the BOUND tenant's holds / kill switch are always evaluated)
    preflight: (agent, { agent_id = agent, tenant_id, task_id, operation, session_key } = {}, o) => request('POST', '/preflight', withSession(defined({ agent_id, tenant_id, task_id, operation }), session_key), as(agent, o)),
    // budget       -> { agent_id, decision, alert_level, budgets }
    checkBudget: (agent, o) => request('POST', '/budget/check', { agent_id: agent }, as(agent, o)),
    recordUsage: (agent, body, o) => request('POST', '/usage', { agent_id: agent, ...body }, as(agent, o)),
    // effects (R1.2 §7.5): reserve {session_key, step, payload_digest, action, ...} -> { execute, effect } | 409 effect_unresolved
    //   | 423 effect_paused; in_flight (BROKER: the send permission) -> confirm | fail (definite) | unknown; retry only from not_found
    reserveEffect: (agent, body, o) => request('POST', '/effects/reserve', defined(body), as(agent, o)),
    getEffect: (agent, { tenant_id, effect_id, session_key }, o) => request('POST', '/effects/get', withSession(defined({ tenant_id, effect_id }), session_key), as(agent, o)),
    markEffectInFlight: (agent, { tenant_id, effect_id, lease_seconds, session_key }, o) => request('POST', '/effects/in_flight', withSession(defined({ tenant_id, effect_id, lease_seconds }), session_key), as(agent, o)),
    confirmEffect: (agent, { tenant_id, effect_id, effect_ref, session_key }, o) => request('POST', '/effects/confirm', withSession(defined({ tenant_id, effect_id, effect_ref }), session_key), as(agent, o)),
    markEffectUnknown: (agent, { tenant_id, effect_id, error, session_key }, o) => request('POST', '/effects/unknown', withSession(defined({ tenant_id, effect_id, error }), session_key), as(agent, o)),
    failEffect: (agent, { tenant_id, effect_id, error, session_key }, o) => request('POST', '/effects/fail', withSession(defined({ tenant_id, effect_id, error }), session_key), as(agent, o)),
    retryEffect: (agent, { tenant_id, effect_id, session_key }, o) => request('POST', '/effects/retry', withSession(defined({ tenant_id, effect_id }), session_key), as(agent, o)),
    // session binding (E-16, R1.1): POST /sessions/binding {agent_id, session_key}
    //   -> { agent_id, session_key, tenant_id, task_id, bound_at, expires_at, binding_id, gateway } | 404 session_not_bound | 403
    getSessionBinding: (agent, { session_key }, o) => request('POST', '/sessions/binding', { agent_id: agent, session_key }, as(agent, o)),
    // approvals    -> request { created, approval }; consume (verify_and_consume) -> approval row | 409 approval_* / grant_inactive
    requestApproval: (agent, body, o) => request('POST', '/approvals/request', defined(body), as(agent, o)),
    consumeApproval: (agent, { tenant_id, task_id, request_id, action, payload_digest, session_key }, o) => request('POST', '/approvals/consume', withSession(defined({ tenant_id, task_id, request_id, action, payload_digest }), session_key), as(agent, o)),
    // R1.1 gateway tool-call audit export (append-only hash chain): metadata only
    appendToolEvent: (agent, event, o) => request('POST', '/gateway/tool-events', defined(event), as(agent, o)),
    // R1.2 broker audit events (BROKER only): {session_key?, event, outcome, effect_id?, params_digest?, risk?, tenant_id?} -> { seq }
    brokerEvent: (agent, body, o) => request('POST', '/broker/events', defined(body), as(agent, o)),
    // ---- P2 ----------------------------------------------------------------------------------------------------------------------
    // egress beyond the curated allowlist (CP egress.py): an owner-managed CATEGORY the agent belongs to, or a live owner-approved GRANT
    //   check   {session_key?, agent_id, domain} -> { agent_id, domain, allowed, via: "category"|"grant"|null, grant_id?, valid_until?, reason? }
    //   request (gateway) {session_key?, agent_id, domain, include_subdomains?, reason (<=300), ttl_seconds (60..7 d)} -> { grant: {...status}, pre_approved }
    checkEgressGrant: (agent, { domain, session_key }, o) => request('POST', '/egress/grants/check', withSession({ agent_id: agent, domain }, session_key), as(agent, o)),
    requestEgress: (agent, { domain, include_subdomains, reason, ttl_seconds, session_key }, o) => request('POST', '/egress/grants/request', withSession(defined({ agent_id: agent, domain, include_subdomains, reason, ttl_seconds }), session_key), as(agent, o)),
    // cross-task business fingerprints (CP computes the fingerprint from `business`; app/hq/business.py)
    //   check   (dry run)  {session_key?, tenant_id?, business} -> { kind, fingerprint, duplicate, blocking_state?, blocking_source?, ... }
    //   reserve (BROKER, legacy proposals) {session_key?, tenant_id?, business, proposal_ref, action, payload_digest}
    //           -> { reserved, replay, fingerprint: { fingerprint_id, ... } } | 409 duplicate_business_operation {kind, fingerprint, blocking_*}
    //   resolve (BROKER) {session_key?, tenant_id?, fingerprint_id, outcome: confirmed|failed|unknown, effect_ref?} -> fingerprint row
    //   (attested, bound effects carry `business` on /effects/reserve instead)
    businessCheck: (agent, { tenant_id, business, session_key }, o) => request('POST', '/business/fingerprints/check', withSession(defined({ tenant_id, business }), session_key), as(agent, o)),
    businessReserve: (agent, { tenant_id, business, proposal_ref, action, payload_digest, session_key }, o) =>
      request('POST', '/business/fingerprints/reserve', withSession(defined({ tenant_id, business, proposal_ref, action, payload_digest }), session_key), as(agent, o)),
    businessResolve: (agent, { tenant_id, fingerprint_id, outcome, effect_ref, session_key }, o) =>
      request('POST', '/business/fingerprints/resolve', withSession(defined({ tenant_id, fingerprint_id, outcome, effect_ref }), session_key), as(agent, o)),
    // authoritative usage meter (CP usage.py): the PROVIDER-REPORTED tokens after a call; the CP prices it, idempotent by (provider,
    // request_id), settles the call's reservation
    //   {session_key?, agent_id, provider, model, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, request_id, ts, reservation_id?}
    recordModelUsage: (agent, { session_key, ...body }, o) => request('POST', '/usage/model-events', withSession(defined({ agent_id: agent, ...body }), session_key), as(agent, o)),
    // pre-call budget guard: allow/deny + a RESERVATION of the estimated cost  {agent_id, provider, model, est_input_tokens, est_output_tokens, ...}
    //   -> { decision, reasons, reservation_id, expires_at?, alert_level?, estimated_cost_usd, ... };  release {reservation_id} if no call happened
    budgetPrecheck: (agent, body, o) => request('POST', '/budget/precheck', defined({ agent_id: agent, ...body }), as(agent, o)),
    budgetRelease: (agent, { reservation_id }, o) => request('POST', '/budget/release', { reservation_id }, as(agent, o)),
    // quota sentinel (CP quota.py, HQ 0008): a failed run's redacted error excerpt (classified by the CP) or a probe result,
    //   {agent_id, kind: error|probe_ok|probe_fail, provider?, pool_id?, run_kind?, excerpt?}; and the per-run class decision
    //   {agent_id, run_kind: interactive|task|background} -> {action: allow|throttle|defer|deny, class, pool, reason, pools}
    quotaSignal: (agent, body, o) => request('POST', '/quota/signal', defined({ agent_id: agent, ...body }), as(agent, o)),
    quotaRoute: (agent, { run_kind }, o) => request('POST', '/quota/route', { agent_id: agent, run_kind }, as(agent, o)),
    // Phase 3 organisational operation (CP dispatch.py / org.py, HQ 0010): BASHT delegates and reads the board; the assignee
    // updates / reports from its bound session (the CP derives tenant and task from it)
    taskDelegate: (agent, body, o) => request('POST', '/tasks/delegate', defined(body), as(agent, o)),
    orgStatus: (agent, o) => request('POST', '/org/status', {}, as(agent, o)),
    taskTransition: (agent, { session_key, ...body }, o) => request('POST', '/tasks/transition', withSession(defined(body), session_key), as(agent, o)),
    taskReport: (agent, { session_key, ...body }, o) => request('POST', '/tasks/report', withSession(defined(body), session_key), as(agent, o)),
    // persistent search meter (CP egress.py, HQ 0009; BROKER principal only): {agent_id, query_chars} -> {allowed, queries, max_queries, ...}
    searchConsume: (agent, { query_chars }, o) => request('POST', '/egress/search/consume', { agent_id: agent, query_chars }, as(agent, o)),
    // P4 V2 (HQ 0011, BROKER_ROUTES hq_visual_asset_gate): the APPROVED brand assets of the bound session's tenant, for the visual gate
    visualAssetsGate: (agent, { session_key } = {}, o) => request('POST', '/visual-assets/gate', withSession({}, session_key), as(agent, o)),
  };
}

/** Server-side verifier mirroring app/hq/auth.py (for the contract mock). Returns { ok, gateway, agent } or { ok:false, status, code }. */
export function verifyGatewayRequest({ keys, method, target, headers, body = '', nowS = () => Math.floor(Date.now() / 1000), seen = new Set() }) {
  const h = (n) => headers[n];
  const [gw, agent, tsRaw, nonce, sig] = ['x-hq-gw', 'x-hq-agent', 'x-hq-ts', 'x-hq-nonce', 'x-hq-sig'].map(h);
  const deny = { ok: false, status: 401, code: 'service_auth_failed' };
  if (!gw || !agent || !tsRaw || !nonce || !sig) return deny;
  if (!PRINCIPALS.includes(gw) || !AGENT_RE.test(agent) || !/^[0-9]{1,12}$/.test(tsRaw) || !/^[A-Za-z0-9_-]{22,64}$/.test(nonce) || !/^[0-9a-f]{64}$/.test(sig)) return deny;
  const ks = keys?.[gw] ?? [];
  if (!ks.length) return { ok: false, status: 503, code: 'hq_gateway_unconfigured' };
  if (Math.abs(nowS() - Number(tsRaw)) > CP_MAX_SKEW_S) return deny;
  const msg = cpCanonical({ gateway: gw, method, target, ts: tsRaw, nonce, bodySha256: sha(body), agent });
  const got = Buffer.from(sig);
  if (!ks.some((k) => { const want = Buffer.from(cpSign(k, msg)); return want.length === got.length && timingSafeEqual(want, got); })) return deny;
  if (seen.has(nonce)) return deny;
  seen.add(nonce);
  if (!assertionAllowed(gw, agent)) return { ok: false, status: 403, code: 'agent_not_in_gateway_domain' };
  return { ok: true, gateway: gw, agent };
}
