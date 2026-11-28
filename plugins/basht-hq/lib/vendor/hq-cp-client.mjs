// BASHT HQ — client for the REAL control plane (safwan-api `services/api/app/hq/`, routes under /internal/v1/hq/*).
// INERT unless constructed. Vendored byte-for-byte into plugins/basht-hq/lib/vendor/.
//
// Wire contract (app/hq/auth.py, principal = gateway):
//   headers  x-hq-gw (TD-A | TD-B), x-hq-agent, x-hq-ts (unix SECONDS), x-hq-nonce ([A-Za-z0-9_-]{22,64}), x-hq-sig (hex)
//   x-hq-sig = hex(HMAC-SHA256(key, "basht-hq-gw-v1\n<gw>\n<METHOD>\n<path?query>\n<ts>\n<nonce>\n<sha256(body)>\n<agent>"))
//   The asserted agent is INSIDE the signature: one request asserts exactly one agent (the host-resolved agentId).
//   TD-A may assert any agent except miyar/haseen; TD-B may assert only miyar/haseen (403 agent_not_in_gateway_domain).
//   Key: the env var NAMED in `secretEnv` (the value of the control plane's HQ_GATEWAY_TDA_SECRET / _TDB_SECRET); never logged.
// Errors are FastAPI HTTPExceptions: { "detail": { "code": "...", ...extra } } — 401 service_auth_failed (no oracle), 403 policy,
// 404, 409, 422, 423 effect_paused {reasons}, 429, 503. Parameterised reads are POST with a JSON body.
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export const CP_SPEC = 'basht-hq-gw-v1';
export const CP_PREFIX = '/internal/v1/hq';
export const CP_MAX_SKEW_S = 60;
export const GATEWAYS = Object.freeze(['TD-A', 'TD-B']);
export const OVERSIGHT_AGENTS = Object.freeze(['miyar', 'haseen']);
const AGENT_RE = /^[a-z][a-z0-9_-]{1,31}$/;
const sha = (b) => createHash('sha256').update(b ?? '').digest('hex');

export class ControlPlaneError extends Error {
  constructor(message, { status = 0, code = 'CP_ERROR', reasons } = {}) { super(message); this.name = 'ControlPlaneError'; this.status = status; this.code = code; if (reasons) this.reasons = reasons; }
}

export const cpCanonical = ({ gateway, method, target, ts, nonce, bodySha256, agent }) =>
  [CP_SPEC, gateway, String(method).toUpperCase(), target, String(ts), nonce, bodySha256, agent].join('\n');
export const cpSign = (secret, canonical) => createHmac('sha256', secret).update(canonical).digest('hex');
/** Same static binding rule as app/hq/auth.py assertion_allowed(). */
export function assertionAllowed(gateway, agent) {
  if (agent === 'owner') return false;
  if (OVERSIGHT_AGENTS.includes(agent)) return gateway === 'TD-B';
  return gateway === 'TD-A';
}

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
export function createControlPlaneClient({ baseUrl, gateway = 'TD-A', secretEnv = 'BASHT_HQ_CP_SECRET', env = process.env, fetcher = fetch, timeoutMs = 3_000, now = Date.now } = {}) {
  const base = baseUrl ? validateBaseUrl(baseUrl) : null;
  if (!GATEWAYS.includes(gateway)) throw new Error('gateway must be TD-A or TD-B');
  if (!/^[A-Z][A-Z0-9_]{2,63}$/.test(String(secretEnv))) throw new Error('secretEnv must be an environment variable NAME');

  async function request(method, path, body, { agent, signal } = {}) {
    if (!base) throw new ControlPlaneError('control plane is not configured', { code: 'CP_NOT_CONFIGURED' });
    const secret = env[secretEnv];
    if (typeof secret !== 'string' || Buffer.byteLength(secret) < 32) throw new ControlPlaneError('gateway key is not configured', { code: 'CP_NOT_CONFIGURED' });
    if (typeof agent !== 'string' || !AGENT_RE.test(agent)) throw new ControlPlaneError('a host-resolved agent id is required', { code: 'CP_BAD_AGENT' });
    if (!assertionAllowed(gateway, agent)) throw new ControlPlaneError(`gateway ${gateway} cannot assert ${agent}`, { code: 'agent_not_in_gateway_domain', status: 403 });
    if (!/^\/[a-z][a-z0-9/_-]{0,80}$/.test(path)) throw new ControlPlaneError('bad control-plane path', { code: 'CP_BAD_PATH' });
    const target = CP_PREFIX + path;
    const payload = body === undefined ? '' : JSON.stringify(body);
    const ts = Math.floor(now() / 1000); const nonce = randomBytes(24).toString('base64url');
    const sig = cpSign(secret, cpCanonical({ gateway, method, target, ts, nonce, bodySha256: sha(payload), agent }));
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
      throw new ControlPlaneError('control plane refused (' + res.status + ')', { status: res.status, code: typeof d.code === 'string' ? d.code : 'CP_HTTP_' + res.status, reasons: Array.isArray(d.reasons) ? d.reasons.filter((r) => typeof r === 'string') : undefined });
    }
    return json;
  }

  const as = (agent, o) => ({ ...(o ?? {}), agent });
  return {
    request, gateway,
    configured: () => Boolean(base) && typeof env[secretEnv] === 'string' && Buffer.byteLength(env[secretEnv]) >= 32,
    // tasks        -> task row { tenant_id, task_id, assignee, state, effect_status, ... } | 404 task_not_found
    getTask: (agent, { tenant_id, task_id }, o) => request('POST', '/tasks/get', { tenant_id, task_id }, as(agent, o)),
    createTask: (agent, body, o) => request('POST', '/tasks', body, as(agent, o)),
    transitionTask: (agent, body, o) => request('POST', '/tasks/transition', body, as(agent, o)),
    // grants       -> { active, grant_id, valid_until } | { active: false, reason }
    checkGrant: (agent, { agent_id = agent, tenant_id, operation, task_id }, o) => request('POST', '/grants/check', { agent_id, tenant_id, operation, ...(task_id ? { task_id } : {}) }, as(agent, o)),
    // preflight    -> { decision: allow|deny, reasons: [...] } (kill switch, oversight hold, budget, readiness, tenant, grant)
    preflight: (agent, { agent_id = agent, tenant_id, task_id, operation } = {}, o) => request('POST', '/preflight', { agent_id, ...(tenant_id ? { tenant_id } : {}), ...(task_id ? { task_id } : {}), ...(operation ? { operation } : {}) }, as(agent, o)),
    // budget       -> { agent_id, decision, alert_level, budgets }
    checkBudget: (agent, o) => request('POST', '/budget/check', { agent_id: agent }, as(agent, o)),
    recordUsage: (agent, body, o) => request('POST', '/usage', { agent_id: agent, ...body }, as(agent, o)),
    // effects      -> reserve/retry { execute, effect }; confirm/unknown/fail/get -> effect row
    reserveEffect: (agent, body, o) => request('POST', '/effects/reserve', body, as(agent, o)),
    getEffect: (agent, { tenant_id, effect_id }, o) => request('POST', '/effects/get', { tenant_id, effect_id }, as(agent, o)),
    confirmEffect: (agent, { tenant_id, effect_id, effect_ref }, o) => request('POST', '/effects/confirm', { tenant_id, effect_id, effect_ref }, as(agent, o)),
    markEffectUnknown: (agent, { tenant_id, effect_id, error }, o) => request('POST', '/effects/unknown', { tenant_id, effect_id, error }, as(agent, o)),
    failEffect: (agent, { tenant_id, effect_id, error }, o) => request('POST', '/effects/fail', { tenant_id, effect_id, error }, as(agent, o)),
    retryEffect: (agent, { tenant_id, effect_id }, o) => request('POST', '/effects/retry', { tenant_id, effect_id }, as(agent, o)),
    // session binding (E-16) — PROPOSED, NOT IN R1: POST /sessions/binding {agent_id, session_key}
    //   -> { agent_id, session_key, tenant_id, task_id, bound_at, expires_at } | 404 session_not_bound | 403 binding_of_another_agent
    //   (the binding itself is written by the control plane when it wakes the agent for a task: POST /sessions/bind, owner/CP only)
    getSessionBinding: (agent, { session_key }, o) => request('POST', '/sessions/binding', { agent_id: agent, session_key }, as(agent, o)),
    // approvals    -> request { created, approval }; consume (verify_and_consume) -> approval row | 409 approval_* / grant_inactive
    requestApproval: (agent, body, o) => request('POST', '/approvals/request', body, as(agent, o)),
    consumeApproval: (agent, { tenant_id, task_id, request_id, action, payload_digest }, o) => request('POST', '/approvals/consume', { tenant_id, task_id, request_id, action, payload_digest }, as(agent, o)),
  };
}

/** Server-side verifier mirroring app/hq/auth.py (for the contract mock). Returns { ok, gateway, agent } or { ok:false, status, code }. */
export function verifyGatewayRequest({ keys, method, target, headers, body = '', nowS = () => Math.floor(Date.now() / 1000), seen = new Set() }) {
  const h = (n) => headers[n];
  const [gw, agent, tsRaw, nonce, sig] = ['x-hq-gw', 'x-hq-agent', 'x-hq-ts', 'x-hq-nonce', 'x-hq-sig'].map(h);
  const deny = { ok: false, status: 401, code: 'service_auth_failed' };
  if (!gw || !agent || !tsRaw || !nonce || !sig) return deny;
  if (!GATEWAYS.includes(gw) || !AGENT_RE.test(agent) || !/^[0-9]{1,12}$/.test(tsRaw) || !/^[A-Za-z0-9_-]{22,64}$/.test(nonce) || !/^[0-9a-f]{64}$/.test(sig)) return deny;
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
