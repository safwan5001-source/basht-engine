// BASHT HQ — broker extension (review points 2, 4, 7; point 3's executor lives in hq-effects.mjs).
//
// OFF BY DEFAULT. daftra-broker-service.mjs constructs this router ONLY when BROKER_HQ_ENABLED=1; otherwise no route, check or
// fetch wrapper below exists and the service behaves exactly as before.
//
// When enabled:
//   * POST /v1/hq/web_fetch          `broker__web_fetch_allowlisted`: attested + audit-correlated agent identity, per-agent policy,
//                                    kill switch, unified egress policy + DLP on the URL, every redirect hop re-checked.
//   * POST /v1/hq/controls/push      signed controls snapshot pushed by the control plane (kill switches, oversight holds).
//   * gate(...) for the existing Daftra routes: attested identity -> actor derived from the VERIFIED claims (never from body text),
//     per-agent policy, kill switch, oversight holds (effectful only), stale-controls rule (effectful, new agents only).
//   * wrapFetch(...) puts the broker's own Daftra traffic under the same egress module (`daftra` channel: host allowlist).
//
// Environment (all optional; never printed):
//   BROKER_HQ_ENABLED=1                       turn the extension on (default off)
//   BROKER_HQ_ATTESTATION=optional|required   Daftra routes: verify when present (default) / refuse unattested requests
//   BROKER_HQ_GATEWAYS=td-a[,td-b]            gateway ids; secret in BROKER_HQ_GATEWAY_SECRET_<ID> (+ _PREVIOUS for rotation)
//   BROKER_HQ_AUDIT_CORRELATION=activity|activity+inspect|off   (default activity; needs an injected audit ledger client)
//   BROKER_HQ_TENANT_ID                       tenant id of this broker's Daftra account (tenant-scope kill/holds)
//   BROKER_HQ_EGRESS_ALLOWLISTS               JSON { agentId: [domain, ...] } (default: mizan/miyar official Saudi domains)
//   BROKER_HQ_DLP_CANARIES                    comma-separated canary tokens
//   BROKER_HQ_DLP_CUSTOMER_NAMES_FILE         JSON array of customer names (file, so names never sit in the environment)
//   BROKER_HQ_CONTROLS_PUBLIC_KEY             PREFERRED: control plane's Ed25519 public key (PEM, not a secret) for controls snapshots
//   BROKER_HQ_CONTROLS_SECRET                 fallback HMAC key (>= 32 chars) — must be a broker-only key, never the one on the TD-A host.
//                                             With neither, every snapshot is refused => effectful requests of new agents stay blocked
//   BROKER_HQ_CONTROL_PLANE_URL               optional: poll GET /v1/hq/controls (signed client, gateway id "broker",
//                                             request secret in BROKER_HQ_CONTROL_PLANE_SECRET)
import { readFileSync } from 'node:fs';
import { createDlp } from './hq-dlp.mjs';
import { createEgressPolicy, DEFAULT_AGENT_ALLOWLISTS, EgressRefused } from './hq-egress.mjs';
import { ATTEST_HEADER, AttestationRefused, createAttestationVerifier, createAuditCorrelator } from './hq-attestation.mjs';
import { createControlsCache } from './hq-controls.mjs';
import { createAgentPolicy, DAFTRA_CMD_TOOLS, EFFECTFUL_RISKS } from './hq-agent-policy.mjs';
import { createControlPlaneClient } from './hq-cp-client.mjs';

export class HqRefused extends Error {
  constructor(status, code, message) { super(message); this.name = 'HqRefused'; this.status = status; this.code = code; }
}

const WEB_FETCH_TOOL = 'broker__web_fetch_allowlisted';
const MAX_FETCH_BYTES = 2 * 1024 * 1024;
const MAX_REDIRECTS = 3;
const TEXT_TYPES = /^(text\/[a-z0-9.+-]+|application\/(json|xml|xhtml\+xml|rss\+xml|atom\+xml|ld\+json))(\s*;.*)?$/i;

export function hqConfigFromEnv(env = process.env) {
  const issues = [];
  const enabled = env.BROKER_HQ_ENABLED === '1';
  const attestation = env.BROKER_HQ_ATTESTATION === 'required' ? 'required' : 'optional';
  const correlation = env.BROKER_HQ_AUDIT_CORRELATION ?? 'activity';
  if (!['off', 'activity', 'activity+inspect'].includes(correlation)) issues.push('BROKER_HQ_AUDIT_CORRELATION must be off, activity or activity+inspect');
  const keys = {};
  for (const gw of String(env.BROKER_HQ_GATEWAYS ?? '').split(',').map((s) => s.trim()).filter(Boolean)) {
    if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(gw)) { issues.push('BROKER_HQ_GATEWAYS has an invalid id'); continue; }
    const name = 'BROKER_HQ_GATEWAY_SECRET_' + gw.toUpperCase().replace(/-/g, '_');
    const list = [env[name], env[name + '_PREVIOUS']].filter((s) => typeof s === 'string' && s.length >= 32);
    if (!list.length) issues.push(name + ' is missing or shorter than 32 characters'); else keys[gw] = list;
  }
  if (enabled && !Object.keys(keys).length) issues.push('no gateway secret is configured (BROKER_HQ_GATEWAYS + BROKER_HQ_GATEWAY_SECRET_<ID>)');
  let allowlists = DEFAULT_AGENT_ALLOWLISTS;
  if (env.BROKER_HQ_EGRESS_ALLOWLISTS) {
    try { const j = JSON.parse(env.BROKER_HQ_EGRESS_ALLOWLISTS); if (!j || typeof j !== 'object' || Array.isArray(j) || !Object.values(j).every((v) => Array.isArray(v) && v.every((d) => typeof d === 'string'))) throw new Error(); allowlists = j; }
    catch { issues.push('BROKER_HQ_EGRESS_ALLOWLISTS must be JSON {agent: [domains]}'); }
  }
  const canaries = String(env.BROKER_HQ_DLP_CANARIES ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  let customerNames = [];
  if (env.BROKER_HQ_DLP_CUSTOMER_NAMES_FILE) {
    try { const j = JSON.parse(readFileSync(env.BROKER_HQ_DLP_CUSTOMER_NAMES_FILE, 'utf8')); if (!Array.isArray(j)) throw new Error(); customerNames = j.filter((n) => typeof n === 'string'); }
    catch { issues.push('BROKER_HQ_DLP_CUSTOMER_NAMES_FILE is unreadable or not a JSON array'); }
  }
  const tenantId = env.BROKER_HQ_TENANT_ID && /^[a-z0-9][a-z0-9_-]{0,63}$/.test(env.BROKER_HQ_TENANT_ID) ? env.BROKER_HQ_TENANT_ID : null;
  return { enabled, attestation, correlation, keys, allowlists, canaries, customerNames, tenantId, issues };
}

/**
 * createHqRouter({ env, fetcher, now, log, audit, auditLedger, controls, controlsSecret, agentPolicy, sleep })
 *   auditLedger: { listActivity, inspectRun } (hq-attestation.mjs createRpcAuditLedger over an operator.read Gateway client)
 *   controls:    a createControlsCache() instance (else one is built that only receives pushes)
 */
export function createHqRouter(options = {}) {
  const env = options.env ?? process.env;
  const cfg = hqConfigFromEnv(env);
  const now = options.now ?? Date.now;
  const log = options.log ?? (() => {});
  const audit = (event, fields) => { try { const r = options.audit?.(event, fields); if (r?.catch) r.catch(() => {}); } catch { /* never break a request */ } };
  const issues = [...cfg.issues];
  if (cfg.correlation !== 'off' && !options.auditLedger) issues.push('audit correlation is enabled but no Gateway audit ledger client is configured');
  let ready = issues.length === 0;
  const verifier = createAttestationVerifier({ keys: cfg.keys, now });
  const correlator = cfg.correlation === 'off' ? createAuditCorrelator({ mode: 'off' })
    : (options.auditLedger ? createAuditCorrelator({ ledger: options.auditLedger, mode: cfg.correlation, now, sleep: options.sleep, onConflict: (f) => audit('hq_attest_call_reused', f) }) : null);
  const policy = options.agentPolicy ?? createAgentPolicy();
  const dlp = createDlp({ canaries: cfg.canaries, customerNames: cfg.customerNames });
  let tenantHost = null; try { tenantHost = new URL(env.DAFTRA_BASE_URL).hostname.toLowerCase(); } catch { /* not configured */ }
  const pdfHosts = String(env.DAFTRA_PDF_REDIRECT_HOSTS ?? '').split(',').map((h) => h.trim().toLowerCase()).filter(Boolean);
  const egress = createEgressPolicy({ allowlists: cfg.allowlists, dlp, audit, channels: { daftra: { hosts: [tenantHost, ...pdfHosts].filter(Boolean), domains: ['daftra.com'], dlp: false } } });
  const pem = typeof env.BROKER_HQ_CONTROLS_PUBLIC_KEY === 'string' && env.BROKER_HQ_CONTROLS_PUBLIC_KEY.includes('-----BEGIN PUBLIC KEY-----') ? env.BROKER_HQ_CONTROLS_PUBLIC_KEY : undefined;
  const controlsSecret = options.controlsSecret ?? pem ?? (typeof env.BROKER_HQ_CONTROLS_SECRET === 'string' && env.BROKER_HQ_CONTROLS_SECRET.length >= 32 ? env.BROKER_HQ_CONTROLS_SECRET : undefined);
  let fetchSnapshot;
  if (!options.controls && env.BROKER_HQ_CONTROL_PLANE_URL) {
    try { const cp = createControlPlaneClient({ baseUrl: env.BROKER_HQ_CONTROL_PLANE_URL, gatewayId: 'broker', secretEnv: 'BROKER_HQ_CONTROL_PLANE_SECRET', env, fetcher: options.fetcher ?? fetch }); fetchSnapshot = () => cp.getControls(); }
    catch { issues.push('BROKER_HQ_CONTROL_PLANE_URL is invalid'); }
  }
  const controls = options.controls ?? createControlsCache({ secret: controlsSecret, fetchSnapshot, now, log });
  const rawFetch = options.fetcher ?? fetch;

  async function verifyIdentity(req, path, rawBody, tool) {
    if (!ready || !correlator) throw new HqRefused(503, 'HQ_NOT_READY', 'HQ broker extension is not fully configured');
    let claims;
    try { claims = verifier.verify({ header: req.headers[ATTEST_HEADER], method: req.method, path, body: rawBody, expectTool: tool }); await correlator.correlate(claims); }
    catch (e) {
      if (e instanceof AttestationRefused) { audit('hq_attest_refused', { code: e.code, tool, agent: safeAgent(e, claims) }); throw new HqRefused(e.code === 'AUDIT_UNAVAILABLE' ? 503 : 401, e.code, e.message); }
      throw e;
    }
    return claims;
  }
  const safeAgent = (_e, claims) => claims?.agent ?? null;

  function checkControls({ agentId, taskId, effectful, attested }) {
    const kill = controls.isKilled({ agentId: attested ? agentId : undefined, tenantId: cfg.tenantId ?? undefined });
    if (kill) { audit('hq_kill_switch_block', { agent: agentId ?? null, scope: kill.scope }); throw new HqRefused(423, 'KILL_SWITCH', 'stopped by the kill switch (' + kill.scope + ')'); }
    if (!effectful) return;
    const hold = controls.activeHold({ agentId: attested ? agentId : undefined, tenantId: cfg.tenantId ?? undefined, taskId: attested ? taskId || undefined : undefined });
    if (hold) { audit('hq_oversight_hold_block', { agent: agentId ?? null, hold_id: hold.hold_id, scope: hold.scope }); throw new HqRefused(423, 'OVERSIGHT_HOLD', 'blocked by oversight hold ' + hold.hold_id + ' (effectful actions only)'); }
    if (attested && agentId !== 'main' && !controls.fresh()) { audit('hq_controls_stale_block', { agent: agentId }); throw new HqRefused(503, 'CONTROLS_STALE', 'kill-switch/hold state is stale: effectful actions of new agents are blocked'); }
  }

  /** Gate for the existing Daftra routes. Returns { actor, claims } (claims null for an accepted unattested legacy request). */
  async function gate({ req, cmd, path, rawBody }) {
    const map = DAFTRA_CMD_TOOLS[cmd];
    if (!map) return { actor: null, claims: null };
    const effectful = EFFECTFUL_RISKS.has(policy.riskOf(map.op));
    if (!req.headers[ATTEST_HEADER]) {
      if (cfg.attestation === 'required') { audit('hq_attest_refused', { code: 'ATTEST_MISSING', tool: map.tool }); throw new HqRefused(401, 'ATTEST_MISSING', 'this broker requires an attested agent identity'); }
      checkControls({ effectful, attested: false });
      return { actor: 'agent:unattested', claims: null };                       // NOT the free-text body actor
    }
    const claims = await verifyIdentity(req, path, rawBody, map.tool);
    if (!policy.allows(claims.agent, map.op)) { audit('hq_policy_refused', { agent: claims.agent, op: map.op }); throw new HqRefused(403, 'AGENT_NOT_ALLOWED', `${claims.agent} may not use ${map.op}`); }
    checkControls({ agentId: claims.agent, taskId: claims.task, effectful, attested: true });
    return { actor: policy.actorFor(claims), claims };
  }

  async function webFetch(claims, body) {
    if (!body || typeof body !== 'object' || typeof body.url !== 'string' || Object.keys(body).some((k) => !['url', 'task_id'].includes(k))) throw new HqRefused(400, 'BAD_REQUEST', 'body must be {url, task_id?}');
    if (body.task_id !== undefined && body.task_id !== claims.task) throw new HqRefused(400, 'TASK_MISMATCH', 'task_id does not match the attested task');
    if (!policy.allows(claims.agent, 'web_fetch')) { audit('hq_policy_refused', { agent: claims.agent, op: 'web_fetch' }); throw new HqRefused(403, 'AGENT_NOT_ALLOWED', `${claims.agent} may not use web_fetch`); }
    checkControls({ agentId: claims.agent, taskId: claims.task, effectful: false, attested: true });
    let url;
    try { url = egress.assertUrl(claims.agent, body.url); } catch (e) { if (e instanceof EgressRefused) throw new HqRefused(403, e.code, e.message); throw e; }
    let res; let hops = 0;
    for (;;) {
      try { res = await rawFetch(url, { method: 'GET', redirect: 'manual', headers: { Accept: 'text/html,application/json,text/plain;q=0.9,*/*;q=0.1', 'User-Agent': 'basht-broker/1' }, signal: AbortSignal.timeout(15_000) }); }
      catch { return { status: 502, error: 'upstream unreachable' }; }
      if (![301, 302, 303, 307, 308].includes(res.status)) break;
      if (++hops > MAX_REDIRECTS) throw new HqRefused(502, 'TOO_MANY_REDIRECTS', 'too many redirects');
      const loc = res.headers.get('location');
      try { url = egress.assertUrl(claims.agent, new URL(loc ?? '', url).href); } catch (e) { if (e instanceof EgressRefused) throw new HqRefused(403, 'REDIRECT_' + e.code, 'redirect refused: ' + e.message); throw e; }
    }
    const type = res.headers.get('content-type') ?? '';
    if (!TEXT_TYPES.test(type)) return { status: res.status, content_type: type.slice(0, 100), error: 'unsupported content type (text, HTML, JSON and XML only)' };
    const buf = Buffer.from(await res.arrayBuffer());
    const truncated = buf.length > MAX_FETCH_BYTES;
    audit('hq_web_fetch', { agent: claims.agent, run: claims.run, call: claims.call, host: url.hostname, status: res.status, bytes: Math.min(buf.length, MAX_FETCH_BYTES) });
    return { status: res.status, url: url.origin + url.pathname, content_type: type.slice(0, 100), truncated, text: buf.subarray(0, MAX_FETCH_BYTES).toString('utf8') };
  }

  ready = issues.length === 0;
  const ROUTES = new Set(['/v1/hq/web_fetch', '/v1/hq/controls/push']);
  return {
    enabled: cfg.enabled, ready, issues, controls, egress, cfg,
    start: () => controls.start?.(),
    stop: () => controls.stop?.(),
    ownsPath: (p) => cfg.enabled && ROUTES.has(p),
    gate,
    wrapFetch: (f) => egress.wrapFetch(f, 'daftra'),
    /** Returns { status, body } for an HQ route; the service writes the JSON reply. */
    async handle({ req, path, rawBody, body }) {
      try {
        if (path === '/v1/hq/controls/push') {
          const ok = body && typeof body === 'object' && controls.applyPush(body.snapshot, body.signature);
          audit(ok ? 'hq_controls_pushed' : 'hq_controls_push_refused', { version: body?.snapshot?.version ?? null });
          return ok ? { status: 200, body: { ok: true, result: controls.state() } } : { status: 400, body: { ok: false, error: 'snapshot refused', refused: 'BAD_SNAPSHOT' } };
        }
        const claims = await verifyIdentity(req, path, rawBody, WEB_FETCH_TOOL);
        return { status: 200, body: { ok: true, result: await webFetch(claims, body) } };
      } catch (e) {
        if (e instanceof HqRefused) return { status: e.status, body: { ok: false, error: e.message, refused: e.code } };
        log({ level: 'error', evt: 'hq_route_error', code: e?.code ?? e?.name ?? 'error' });
        return { status: 500, body: { ok: false, error: 'internal error', refused: 'HQ_ERROR' } };
      }
    },
  };
}
