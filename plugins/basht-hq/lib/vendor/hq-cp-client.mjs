// BASHT HQ — small HMAC-signed HTTP client for the control plane (safwan-api, not built yet: endpoints are ASSUMED here and
// mocked in tests). INERT unless constructed. Vendored byte-for-byte into plugins/basht-hq/lib/vendor/.
//
// The per-gateway secret is read from the environment variable NAMED in `secretEnv` at request time; the value is never logged,
// returned or put in an error. Signing ("basht-hq-cp-v1", same shape as the app bridge's basht-bridge-v1):
//   X-Basht-Gateway, X-Basht-Timestamp (ms), X-Basht-Nonce, X-Basht-Content-SHA256, X-Basht-Signature: v1=<hex hmac>
//   canonical = join("\n", ["basht-hq-cp-v1", METHOD, path+query, gateway, timestamp, nonce, content-sha256])
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export const CP_SPEC = 'basht-hq-cp-v1';
export const CP_MAX_SKEW_MS = 60_000;
const sha = (b) => createHash('sha256').update(b ?? '').digest('hex');

export class ControlPlaneError extends Error {
  constructor(message, { status = 0, code = 'CP_ERROR' } = {}) { super(message); this.name = 'ControlPlaneError'; this.status = status; this.code = code; }
}

export const cpCanonical = ({ method, target, gateway, timestamp, nonce, contentSha256 }) => [CP_SPEC, String(method).toUpperCase(), target, gateway, String(timestamp), nonce, contentSha256].join('\n');
export const cpSign = (secret, canonical) => 'v1=' + createHmac('sha256', secret).update(canonical).digest('hex');

function validateBaseUrl(raw) {
  const u = new URL(String(raw));
  const loop = ['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname);
  const priv = /\.railway\.internal$/.test(u.hostname);
  if (u.username || u.password || u.search || u.hash) throw new Error('control-plane URL must not carry credentials, a query or a fragment');
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && (loop || priv))) throw new Error('control-plane URL must be https (http only for loopback or *.railway.internal)');
  return u;
}

/**
 * createControlPlaneClient({ baseUrl, gatewayId, secretEnv, env, fetcher, timeoutMs, now })
 * request(method, path, body?) -> parsed JSON (throws ControlPlaneError)
 */
export function createControlPlaneClient({ baseUrl, gatewayId, secretEnv = 'BASHT_HQ_GATEWAY_SECRET', env = process.env, fetcher = fetch, timeoutMs = 3_000, now = Date.now } = {}) {
  const base = baseUrl ? validateBaseUrl(baseUrl) : null;
  if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(String(gatewayId ?? ''))) throw new Error('gatewayId is required (lowercase id)');
  if (!/^[A-Z][A-Z0-9_]{2,63}$/.test(String(secretEnv))) throw new Error('secretEnv must be an environment variable NAME');

  async function request(method, path, body, { signal } = {}) {
    if (!base) throw new ControlPlaneError('control plane is not configured', { code: 'CP_NOT_CONFIGURED' });
    const secret = env[secretEnv];
    if (typeof secret !== 'string' || secret.length < 32) throw new ControlPlaneError('gateway secret is not configured', { code: 'CP_NOT_CONFIGURED' });
    if (!/^\/v1\/hq\/[A-Za-z0-9/_.?=&%-]{0,300}$/.test(path)) throw new ControlPlaneError('bad control-plane path', { code: 'CP_BAD_PATH' });
    const payload = body === undefined ? '' : JSON.stringify(body);
    const ts = now(); const nonce = randomBytes(18).toString('base64url'); const contentSha256 = sha(payload);
    const signature = cpSign(secret, cpCanonical({ method, target: path, gateway: gatewayId, timestamp: ts, nonce, contentSha256 }));
    const timeout = AbortSignal.timeout(timeoutMs);
    let res;
    try {
      res = await fetcher(new URL(path, base), {
        method, redirect: 'manual', signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
        headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-Basht-Gateway': gatewayId, 'X-Basht-Timestamp': String(ts),
          'X-Basht-Nonce': nonce, 'X-Basht-Content-SHA256': contentSha256, 'X-Basht-Signature': signature },
        ...(payload ? { body: payload } : {}),
      });
    } catch (e) { throw new ControlPlaneError('control plane unreachable (' + (e?.name === 'TimeoutError' ? 'timeout' : (e?.cause?.code ?? e?.name ?? 'error')) + ')', { code: e?.name === 'TimeoutError' ? 'CP_TIMEOUT' : 'CP_UNREACHABLE' }); }
    const text = await res.text();
    if (text.length > 1024 * 1024) throw new ControlPlaneError('control-plane reply too large', { status: res.status, code: 'CP_REPLY_TOO_LARGE' });
    let json = null; try { json = text ? JSON.parse(text) : {}; } catch { throw new ControlPlaneError('control-plane reply is not JSON', { status: res.status, code: 'CP_BAD_REPLY' }); }
    if (res.status < 200 || res.status >= 300) throw new ControlPlaneError(String(json?.error ?? 'control plane refused').slice(0, 200), { status: res.status, code: typeof json?.code === 'string' ? json.code : 'CP_HTTP_' + res.status });
    return json;
  }

  const enc = encodeURIComponent;
  return {
    request,
    configured: () => Boolean(base) && typeof env[secretEnv] === 'string' && env[secretEnv].length >= 32,
    getTask: (taskId, o) => request('GET', '/v1/hq/tasks/' + enc(taskId), undefined, o),                         // -> { task_id, tenant_id, assignee, state }
    checkGrant: (q, o) => request('POST', '/v1/hq/grants/check', q, o),                                          // -> { active, grant_id? }
    getBudget: (agentId, o) => request('GET', '/v1/hq/budgets/' + enc(agentId), undefined, o),                  // -> { exceeded, remaining_usd? }
    getControls: (o) => request('GET', '/v1/hq/controls', undefined, o),                                         // -> { snapshot, signature }
    appendAudit: (event, o) => request('POST', '/v1/hq/audit', event, o),                                        // -> { seq }
  };
}

/** Server-side verifier (the future control plane; the mock control plane in tests). Returns { ok, gateway } or { ok:false, reason }. */
export function verifyControlPlaneRequest({ secrets, method, target, headers, body = '', now = Date.now, seen = new Set() }) {
  const h = (n) => headers[n] ?? headers[n.toLowerCase()];
  const gateway = h('x-basht-gateway'); const ts = Number(h('x-basht-timestamp')); const nonce = h('x-basht-nonce');
  const contentSha256 = h('x-basht-content-sha256'); const sig = h('x-basht-signature');
  const secret = secrets?.[gateway];
  if (!secret) return { ok: false, reason: 'unknown_gateway' };
  if (!Number.isFinite(ts) || Math.abs(now() - ts) > CP_MAX_SKEW_MS) return { ok: false, reason: 'stale' };
  if (typeof nonce !== 'string' || !/^[A-Za-z0-9_-]{16,64}$/.test(nonce) || seen.has(nonce)) return { ok: false, reason: 'replay' };
  if (contentSha256 !== sha(body)) return { ok: false, reason: 'body_mismatch' };
  const want = Buffer.from(cpSign(secret, cpCanonical({ method, target, gateway, timestamp: ts, nonce, contentSha256 })));
  const got = Buffer.from(String(sig ?? ''));
  if (want.length !== got.length || !timingSafeEqual(want, got)) return { ok: false, reason: 'bad_signature' };
  seen.add(nonce);
  return { ok: true, gateway };
}
