// BASHT HQ — broker extension (review points 2, 4, 7; point 3's executor lives in hq-effects.mjs).
//
// OFF BY DEFAULT and OUTSIDE the Daftra skill bundle: lives in broker/hq/lib (/app/hq in the broker image). The broker service
// (skills/basht-daftra/scripts/daftra-broker-service.mjs) loads it ONLY when BROKER_HQ_ENABLED=1.
//
// When enabled:
//   * POST /v1/hq/web_fetch   `broker__web_fetch_allowlisted`: attested + audit-correlated identity, per-agent policy, kill switch,
//                             unified egress policy + DLP on the URL, every redirect hop re-checked.
//   * gate(...) for the existing Daftra routes: attested identity -> actor derived from the VERIFIED claims (never from body text),
//     per-agent policy, and the control plane's POST /internal/v1/hq/preflight (kill switch, oversight hold, budget, readiness,
//     tenant access, grant) — live for effectful requests (fail closed), cached for reads (only kill switch / paused blocks).
//     Unattested legacy requests (today's skill path) get NO HQ control checks: their behaviour is unchanged.
//   * wrapFetch(...) puts the broker's own Daftra traffic under the same egress module (`daftra` channel: host allowlist).
//
// Environment (all optional; never printed):
//   BROKER_HQ_ENABLED=1                       turn the extension on (default off)
//   BROKER_HQ_ATTESTATION=optional|required   Daftra routes: verify when present (default) / refuse unattested requests
//   BROKER_HQ_GATEWAYS=TD-A[,TD-B]            attesting gateways; key in BROKER_HQ_GATEWAY_SECRET_<ID> (TD_A) (+ _PREVIOUS)
//   BROKER_HQ_AUDIT_CORRELATION=activity|activity+inspect|off   (default activity; needs an injected audit ledger client)
//   BROKER_HQ_TENANT_ID                       control-plane tenant id of this broker's Daftra account (^[a-z][a-z0-9-]{1,47}$)
//   BROKER_HQ_CONTROL_PLANE_URL               safwan-api origin; requests signed basht-hq-gw-v1 with the key in
//                                             BROKER_HQ_CP_SECRET_TD_A (= the control plane's HQ_GATEWAY_TDA_SECRET) and, for
//                                             miyar/haseen, BROKER_HQ_CP_SECRET_TD_B. The broker asserts the VERIFIED agent only.
//   BROKER_HQ_REQUIRE_SESSION_BINDING=0       opt out of the E-16 rule (default ON): an attested request of a NEW agent must come from a
//                                             session the control plane bound to one task (POST /sessions/binding, PROPOSED), and may
//                                             name only that task; the bound tenant must be this broker's tenant. Reads included.
//   BROKER_HQ_EGRESS_ALLOWLISTS               JSON { agentId: [domain, ...] } (default: mizan/miyar official Saudi domains)
//   BROKER_HQ_DLP_CANARIES                    comma-separated canary tokens
//   BROKER_HQ_DLP_CUSTOMER_NAMES_FILE         JSON array of customer names (file, so names never sit in the environment)
import { readFileSync } from 'node:fs';
import { createDlp } from './hq-dlp.mjs';
import { createEgressPolicy, DEFAULT_AGENT_ALLOWLISTS, EgressRefused } from './hq-egress.mjs';
import { ATTEST_HEADER, AttestationRefused, createAttestationVerifier, createAuditCorrelator } from './hq-attestation.mjs';
import { createPreflightCache, createBindingCache } from './hq-preflight.mjs';
import { createAgentPolicy, DAFTRA_CMD_TOOLS, EFFECTFUL_RISKS } from './hq-agent-policy.mjs';
import { createControlPlaneClient, OVERSIGHT_AGENTS } from './hq-cp-client.mjs';

export class HqRefused extends Error {
  constructor(status, code, message) { super(message); this.name = 'HqRefused'; this.status = status; this.code = code; }
}

const WEB_FETCH_TOOL = 'broker__web_fetch_allowlisted';
const MAX_FETCH_BYTES = 2 * 1024 * 1024;
const MAX_REDIRECTS = 3;
const TEXT_TYPES = /^(text\/[a-z0-9.+-]+|application\/(json|xml|xhtml\+xml|rss\+xml|atom\+xml|ld\+json))(\s*;.*)?$/i;
const TENANT_RE = /^[a-z][a-z0-9-]{1,47}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function hqConfigFromEnv(env = process.env) {
  const issues = [];
  const enabled = env.BROKER_HQ_ENABLED === '1';
  const attestation = env.BROKER_HQ_ATTESTATION === 'required' ? 'required' : 'optional';
  const correlation = env.BROKER_HQ_AUDIT_CORRELATION ?? 'activity';
  if (!['off', 'activity', 'activity+inspect'].includes(correlation)) issues.push('BROKER_HQ_AUDIT_CORRELATION must be off, activity or activity+inspect');
  const keys = {};
  for (const gw of String(env.BROKER_HQ_GATEWAYS ?? '').split(',').map((s) => s.trim()).filter(Boolean)) {
    if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(gw)) { issues.push('BROKER_HQ_GATEWAYS has an invalid id'); continue; }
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
  let tenantId = null;
  if (env.BROKER_HQ_TENANT_ID) { if (TENANT_RE.test(env.BROKER_HQ_TENANT_ID)) tenantId = env.BROKER_HQ_TENANT_ID; else issues.push('BROKER_HQ_TENANT_ID is not a control-plane tenant id'); }
  return { enabled, attestation, correlation, keys, allowlists, canaries, customerNames, tenantId, issues };
}

/**
 * createHqRouter({ env, fetcher, now, log, audit, auditLedger, controlPlane, sleep })
 *   auditLedger:  { listActivity, inspectRun } (hq-attestation.mjs createRpcAuditLedger over an operator.read Gateway client)
 *   controlPlane: { 'TD-A': client, 'TD-B'?: client } (hq-cp-client.mjs); else built from BROKER_HQ_CONTROL_PLANE_URL
 */
export function createHqRouter(options = {}) {
  const env = options.env ?? process.env;
  const cfg = hqConfigFromEnv(env);
  const now = options.now ?? Date.now;
  const log = options.log ?? (() => {});
  const audit = (event, fields) => { try { const r = options.audit?.(event, fields); if (r?.catch) r.catch(() => {}); } catch { /* never break a request */ } };
  const issues = [...cfg.issues];
  if (cfg.correlation !== 'off' && !options.auditLedger) issues.push('audit correlation is enabled but no Gateway audit ledger client is configured');
  const verifier = createAttestationVerifier({ keys: cfg.keys, now });
  const correlator = cfg.correlation === 'off' ? createAuditCorrelator({ mode: 'off' })
    : (options.auditLedger ? createAuditCorrelator({ ledger: options.auditLedger, mode: cfg.correlation, now, sleep: options.sleep, onConflict: (f) => audit('hq_attest_call_reused', f) }) : null);
  const policy = options.agentPolicy ?? createAgentPolicy();
  const dlp = createDlp({ canaries: cfg.canaries, customerNames: cfg.customerNames, now });
  let tenantHost = null; try { tenantHost = new URL(env.DAFTRA_BASE_URL).hostname.toLowerCase(); } catch { /* not configured */ }
  const pdfHosts = String(env.DAFTRA_PDF_REDIRECT_HOSTS ?? '').split(',').map((h) => h.trim().toLowerCase()).filter(Boolean);
  const egress = createEgressPolicy({ allowlists: cfg.allowlists, dlp, audit, channels: { daftra: { hosts: [tenantHost, ...pdfHosts].filter(Boolean), domains: ['daftra.com'], dlp: false } } });
  const rawFetch = options.fetcher ?? fetch;

  let cps = options.controlPlane ?? null;
  if (!cps && env.BROKER_HQ_CONTROL_PLANE_URL) {
    try {
      cps = { 'TD-A': createControlPlaneClient({ baseUrl: env.BROKER_HQ_CONTROL_PLANE_URL, gateway: 'TD-A', secretEnv: 'BROKER_HQ_CP_SECRET_TD_A', env, fetcher: rawFetch, now }) };
      if (env.BROKER_HQ_CP_SECRET_TD_B) cps['TD-B'] = createControlPlaneClient({ baseUrl: env.BROKER_HQ_CONTROL_PLANE_URL, gateway: 'TD-B', secretEnv: 'BROKER_HQ_CP_SECRET_TD_B', env, fetcher: rawFetch, now });
    } catch { issues.push('BROKER_HQ_CONTROL_PLANE_URL is invalid'); cps = null; }
  }
  if (cps && !cfg.tenantId) issues.push('BROKER_HQ_TENANT_ID is required with a control plane');
  // one routing client: miyar/haseen are asserted through TD-B, everyone else through TD-A (the control plane's binding rule)
  const pick = (agent) => { const c = cps?.[OVERSIGHT_AGENTS.includes(agent) ? 'TD-B' : 'TD-A']; if (!c) { const e = new Error('no control-plane key for this gateway'); e.code = 'CP_NOT_CONFIGURED'; throw e; } return c; };
  const routed = cps ? {
    preflight: async (agent, body, o) => pick(agent).preflight(agent, body, o),
    getSessionBinding: async (agent, body, o) => pick(agent).getSessionBinding(agent, body, o),
  } : null;
  const preflight = createPreflightCache({ cp: routed, now, log });
  const bindings = createBindingCache({ cp: routed, now });
  const requireBinding = env.BROKER_HQ_REQUIRE_SESSION_BINDING !== '0';
  const ready = issues.length === 0;

  async function verifyIdentity(req, path, rawBody, tool) {
    if (!ready || !correlator) throw new HqRefused(503, 'HQ_NOT_READY', 'HQ broker extension is not fully configured');
    let claims;
    try { claims = verifier.verify({ header: req.headers[ATTEST_HEADER], method: req.method, path, body: rawBody, expectTool: tool }); await correlator.correlate(claims); }
    catch (e) {
      if (e instanceof AttestationRefused) { audit('hq_attest_refused', { code: e.code, tool, agent: claims?.agent ?? null }); throw new HqRefused(e.code === 'AUDIT_UNAVAILABLE' ? 503 : 401, e.code, e.message); }
      throw e;
    }
    return claims;
  }

  /** E-16: returns the task the request is bound to (claims.task may only repeat it). main is the coordinator and is not bound. */
  async function boundTask(claims) {
    if (!requireBinding || claims.agent === 'main') return claims.task;
    let b;
    try { b = await bindings.get(claims.agent, claims.session); }
    catch (e) { throw new HqRefused(503, e?.code === 'CP_NOT_CONFIGURED' ? 'CP_NOT_CONFIGURED' : 'CP_UNAVAILABLE', 'session binding could not be checked (fail closed)'); }
    if (!claims.session || !b) { audit('hq_session_not_bound', { agent: claims.agent }); throw new HqRefused(403, 'SESSION_NOT_BOUND', 'this session is not bound to a control-plane task'); }
    if (b.tenant_id !== cfg.tenantId) { audit('hq_tenant_not_bound', { agent: claims.agent }); throw new HqRefused(403, 'TENANT_NOT_BOUND', 'the bound task belongs to another tenant than this broker'); }
    if (claims.task && claims.task.toLowerCase() !== b.task_id) { audit('hq_task_not_bound', { agent: claims.agent }); throw new HqRefused(403, 'TASK_NOT_BOUND', 'task is not the task bound to this session'); }
    return b.task_id;
  }

  async function checkControls({ agentId, taskId, effectful, operation }) {
    if (!effectful) {
      const st = preflight.agentState(agentId);
      if (st.blockReads) { audit('hq_kill_switch_block', { agent: agentId, code: st.blockReads.code }); throw new HqRefused(423, st.blockReads.code, st.blockReads.reason); }
      return;
    }
    let denial;
    try { denial = await preflight.live({ agentId, tenantId: cfg.tenantId ?? undefined, taskId: taskId && UUID_RE.test(taskId) ? taskId.toLowerCase() : undefined, operation }); }
    catch (e) { audit('hq_preflight_unavailable', { agent: agentId, code: e?.code ?? 'error' }); throw new HqRefused(503, e?.code === 'CP_NOT_CONFIGURED' ? 'CP_NOT_CONFIGURED' : 'CP_UNAVAILABLE', 'control plane preflight failed: effectful action refused (fail closed)'); }
    if (denial) { audit(denial.code === 'OVERSIGHT_HOLD' ? 'hq_oversight_hold_block' : 'hq_preflight_block', { agent: agentId, code: denial.code, reasons: denial.reasons }); throw new HqRefused(423, denial.code, denial.reason); }
  }

  /** Gate for the existing Daftra routes. Returns { actor, claims } (claims null for an accepted unattested legacy request). */
  async function gate({ req, cmd, path, rawBody }) {
    const map = DAFTRA_CMD_TOOLS[cmd];
    if (!map) return { actor: null, claims: null };
    const effectful = EFFECTFUL_RISKS.has(policy.riskOf(map.op));
    if (!req.headers[ATTEST_HEADER]) {
      if (cfg.attestation === 'required') { audit('hq_attest_refused', { code: 'ATTEST_MISSING', tool: map.tool }); throw new HqRefused(401, 'ATTEST_MISSING', 'this broker requires an attested agent identity'); }
      return { actor: 'agent:unattested', claims: null };                       // NOT the free-text body actor; no HQ checks
    }
    const claims = await verifyIdentity(req, path, rawBody, map.tool);
    if (!policy.allows(claims.agent, map.op)) { audit('hq_policy_refused', { agent: claims.agent, op: map.op }); throw new HqRefused(403, 'AGENT_NOT_ALLOWED', `${claims.agent} may not use ${map.op}`); }
    const task = await boundTask(claims);
    // grants are checked for the new agents; main keeps today's grant-free Daftra proposals (operator approval in the console)
    await checkControls({ agentId: claims.agent, taskId: task, effectful, operation: effectful && claims.agent !== 'main' ? map.tool : undefined });
    return { actor: policy.actorFor(claims), claims };
  }

  async function webFetch(claims, body) {
    if (!body || typeof body !== 'object' || typeof body.url !== 'string' || Object.keys(body).some((k) => !['url', 'task_id'].includes(k))) throw new HqRefused(400, 'BAD_REQUEST', 'body must be {url, task_id?}');
    if (body.task_id !== undefined && body.task_id !== claims.task) throw new HqRefused(400, 'TASK_MISMATCH', 'task_id does not match the attested task');
    if (!policy.allows(claims.agent, 'web_fetch')) { audit('hq_policy_refused', { agent: claims.agent, op: 'web_fetch' }); throw new HqRefused(403, 'AGENT_NOT_ALLOWED', `${claims.agent} may not use web_fetch`); }
    const task = await boundTask(claims);
    await checkControls({ agentId: claims.agent, taskId: task, effectful: false });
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

  const ROUTES = new Set(['/v1/hq/web_fetch']);
  return {
    enabled: cfg.enabled, ready, issues, egress, cfg, preflight, bindings,
    start: () => {}, stop: () => {},
    ownsPath: (p) => cfg.enabled && ROUTES.has(p),
    gate,
    wrapFetch: (f) => egress.wrapFetch(f, 'daftra'),
    /** Returns { status, body } for an HQ route; the service writes the JSON reply. */
    async handle({ req, path, rawBody, body }) {
      try {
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
