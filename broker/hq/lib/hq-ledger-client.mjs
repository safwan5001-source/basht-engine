// BASHT HQ — the broker's client for the Gateway audit ledger (attestation correlation, review point 2 / Codex P1 on PR #4).
//
// The broker is a separate Railway service and holds NO Gateway token or device identity. The OpenClaw wrapper (service `OpenClaw`)
// already holds one authenticated loopback link to its own Gateway and exposes, on the private network only, a narrow read-only
// proxy for exactly the two reads the correlator needs (src/audit-ledger-endpoint.js in the wrapper):
//     POST <BROKER_HQ_LEDGER_URL>/internal/v1/audit-ledger   {method: "audit.activity.list" | "audit.run.inspect", params}
// Every request is HMAC-signed with BASHT_AUDIT_LEDGER_SECRET (a dedicated internal secret shared by the two services, >= 32 chars;
// rotation: _PREVIOUS is accepted for verifying answers, the current secret signs), with a timestamp and a single-use nonce. Every
// answer must carry the wrapper's signature bound to that nonce, status and body; anything else is an error.
//
// createRpcAuditLedger({ rpc }) (hq-attestation.mjs) wraps the rpc built here. ANY failure (no answer, non-200, bad signature, bad
// JSON, timeout) throws, which the correlator turns into AUDIT_UNAVAILABLE: the attested request is refused with 503 (fail closed).
// Nothing here logs params (agent / run / call identifiers).
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { createRpcAuditLedger } from './hq-attestation.mjs';

export const LEDGER_PATH = '/internal/v1/audit-ledger';
export const LEDGER_SPEC = 'basht-ledger-v1';
export const LEDGER_RESPONSE_SPEC = 'basht-ledger-resp-v1';
export const LEDGER_CALLER = 'basht-broker';
export const LEDGER_METHODS = Object.freeze(['audit.activity.list', 'audit.run.inspect']);
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
const H = { caller: 'x-basht-ledger-caller', ts: 'x-basht-ledger-ts', nonce: 'x-basht-ledger-nonce', signature: 'x-basht-ledger-signature', response: 'x-basht-ledger-response-signature' };
// The wrapper's private-network name (Railway: <service>.railway.internal) or loopback (development, tests). Never a public host.
const PRIVATE_HOST = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+railway\.internal$|^localhost$|^127\.0\.0\.1$|^\[::1\]$/;

const sha256Hex = (b) => createHash('sha256').update(b ?? '').digest('hex');
const hmacHex = (secret, text) => createHmac('sha256', secret).update(text).digest('hex');
export const ledgerCanonical = ({ path = LEDGER_PATH, caller, ts, nonce, body }) => [LEDGER_SPEC, 'POST', path, caller, String(ts), nonce, sha256Hex(body)].join('\n');
export const ledgerResponseCanonical = ({ nonce, status, body }) => [LEDGER_RESPONSE_SPEC, nonce, String(status), sha256Hex(body)].join('\n');

export class LedgerUnavailable extends Error {
  constructor(code, message) { super(message); this.name = 'LedgerUnavailable'; this.code = code; }
}

/**
 * ledgerConfigFromEnv(env) -> { url, secrets, issues }. Only meaningful when correlation is on; never throws.
 *   BROKER_HQ_LEDGER_URL                 origin of the wrapper's internal endpoint, e.g. http://openclaw.railway.internal:8091
 *   BASHT_AUDIT_LEDGER_SECRET (+ _PREVIOUS)   the shared internal secret (the SAME value on the OpenClaw service)
 */
export function ledgerConfigFromEnv(env = process.env) {
  const issues = [];
  let url = null;
  const raw = env.BROKER_HQ_LEDGER_URL;
  if (!raw) issues.push('BROKER_HQ_LEDGER_URL is not set (the OpenClaw wrapper\'s private audit-ledger endpoint, e.g. http://openclaw.railway.internal:8091)');
  else {
    try {
      const u = new URL(raw);
      if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password || u.search || u.hash || (u.pathname !== '/' && u.pathname !== '')) throw new Error('shape');
      if (!PRIVATE_HOST.test(u.hostname.toLowerCase())) throw new Error('host');
      url = new URL(LEDGER_PATH, u.origin).href;
    } catch (e) { issues.push(e.message === 'host' ? 'BROKER_HQ_LEDGER_URL must name a private-network host (*.railway.internal) or loopback' : 'BROKER_HQ_LEDGER_URL must be a bare http(s) origin (no path, query or credentials)'); }
  }
  const cur = env.BASHT_AUDIT_LEDGER_SECRET; const prev = env.BASHT_AUDIT_LEDGER_SECRET_PREVIOUS;
  if (typeof cur !== 'string' || cur.length < 32) issues.push('BASHT_AUDIT_LEDGER_SECRET is missing or shorter than 32 characters (the same value must be set on the OpenClaw service)');
  if (typeof prev === 'string' && prev !== '' && prev.length < 32) issues.push('BASHT_AUDIT_LEDGER_SECRET_PREVIOUS must be at least 32 characters (or unset)');
  const secrets = [cur, prev].filter((s) => typeof s === 'string' && s.length >= 32);
  return { url, secrets, issues };
}

async function readCapped(res, cap) {
  const declared = Number(res.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > cap) throw new LedgerUnavailable('LEDGER_RESPONSE_TOO_LARGE', 'audit-ledger answer is too large');
  if (!res.body) return Buffer.from(await res.arrayBuffer());
  const chunks = []; let size = 0;
  for await (const c of res.body) { size += c.length; if (size > cap) throw new LedgerUnavailable('LEDGER_RESPONSE_TOO_LARGE', 'audit-ledger answer is too large'); chunks.push(Buffer.from(c)); }
  return Buffer.concat(chunks);
}

/** rpc(method, params) over the wrapper's signed internal endpoint. Throws LedgerUnavailable on anything but a verified 200. */
export function createLedgerRpc({ url, secrets, fetcher = fetch, now = Date.now, timeoutMs = 5000, caller = LEDGER_CALLER }) {
  const keys = (secrets ?? []).filter((s) => typeof s === 'string' && s.length >= 32);
  if (!url || !keys.length) throw new Error('ledger url and secret required');
  const path = new URL(url).pathname;
  return async function rpc(method, params) {
    if (!LEDGER_METHODS.includes(method)) throw new LedgerUnavailable('LEDGER_METHOD_NOT_ALLOWED', 'not an audit-ledger method');
    const body = JSON.stringify({ method, params });
    const ts = Math.trunc(now()); const nonce = randomBytes(18).toString('base64url');
    const sig = hmacHex(keys[0], ledgerCanonical({ path, caller, ts, nonce, body }));
    let res;
    try {
      res = await fetcher(url, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(timeoutMs),
        headers: { 'content-type': 'application/json', [H.caller]: caller, [H.ts]: String(ts), [H.nonce]: nonce, [H.signature]: sig }, body });
    } catch (e) { throw new LedgerUnavailable('LEDGER_UNREACHABLE', 'audit-ledger endpoint unreachable (' + (e?.name === 'TimeoutError' ? 'timeout' : (e?.cause?.code ?? e?.code ?? 'error')) + ')'); }
    let raw;
    try { raw = await readCapped(res, MAX_RESPONSE_BYTES); } catch (e) { throw e instanceof LedgerUnavailable ? e : new LedgerUnavailable('LEDGER_UNREACHABLE', 'audit-ledger answer could not be read'); }
    let j = null; try { j = JSON.parse(raw.toString('utf8')); } catch { /* not JSON */ }
    if (res.status !== 200) throw new LedgerUnavailable(typeof j?.code === 'string' && /^[A-Z_]{1,40}$/.test(j.code) ? j.code : 'LEDGER_HTTP_' + res.status, 'audit-ledger endpoint answered ' + res.status);
    const given = String(res.headers.get(H.response) ?? '');
    const text = ledgerResponseCanonical({ nonce, status: 200, body: raw });
    const g = /^[0-9a-f]{64}$/.test(given) ? Buffer.from(given, 'hex') : null;
    if (!g || !keys.some((k) => { const w = Buffer.from(hmacHex(k, text), 'hex'); return w.length === g.length && timingSafeEqual(w, g); }))
      throw new LedgerUnavailable('LEDGER_BAD_RESPONSE_SIGNATURE', 'audit-ledger answer is not signed for this request');
    if (!j || j.ok !== true || !('result' in j)) throw new LedgerUnavailable('LEDGER_BAD_RESPONSE', 'audit-ledger answer is malformed');
    return j.result;
  };
}

/** The ledger the HQ router uses when none is injected: { ledger, issues } (ledger null when not configured). */
export function auditLedgerFromEnv(env = process.env, { fetcher = fetch, now = Date.now } = {}) {
  const cfg = ledgerConfigFromEnv(env);
  if (cfg.issues.length || !cfg.url) return { ledger: null, issues: cfg.issues };
  return { ledger: createRpcAuditLedger({ rpc: createLedgerRpc({ url: cfg.url, secrets: cfg.secrets, fetcher, now }) }), issues: [] };
}
