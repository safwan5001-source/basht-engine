// BASHT HQ — broker extension (review points 2, 3, 4, 7).
//
// OFF BY DEFAULT and OUTSIDE the Daftra skill bundle: lives in broker/hq/lib (/app/hq in the broker image). The broker service
// (skills/basht-daftra/scripts/daftra-broker-service.mjs) loads it ONLY when BROKER_HQ_ENABLED=1, and only from /app/hq.
//
// When enabled:
//   * POST /v1/hq/web_fetch   `broker__web_fetch` (alias `broker__web_fetch_allowlisted`): attested + audit-correlated identity,
//                             per-agent policy, kill switch, unified egress policy + DLP on the URL (per-agent mode: curated
//                             allowlist by default — official or research; open-with-DLP only as a time-boxed owner decision),
//                             every redirect hop re-checked, response size capped while streaming.
//   * gate(...) for the existing Daftra routes:
//       - ATTESTED requests: actor derived from the VERIFIED claims (never from body text), per-agent policy, session binding (E-16),
//         and the control plane's POST /internal/v1/hq/preflight (kill switch, oversight hold, budget, readiness, tenant access,
//         grant) — live for effectful requests (fail closed), cached for reads (only kill switch / paused blocks).
//       - UNATTESTED legacy requests (today's skill path, used by main) — R4 H1: with BROKER_HQ_LEGACY_HOLDS=enforce (the default
//         once HQ is enabled) EFFECTFUL routes (propose / propose_duplicate, and the operator's execute) are still subject to the
//         global kill switch and to oversight holds / kill switches at agent:main and tenant scope; a control-plane failure refuses
//         them (fail closed: writes need the owner's TOTP approval anyway). Legacy READS are unchanged. Grants, budget and
//         readiness are NOT applied to the legacy path (main unchanged). BROKER_HQ_LEGACY_HOLDS=off is an OWNER DECISION that
//         restores the R2.1 behaviour (no HQ checks on the legacy path).
//   * guardExecution(...) around the operator's approve (R4 H4, hq-execution.mjs): effect class rule, holds, and the control-plane
//     effects ledger recorded by the BROKER principal.
//   * wrapFetch(...) puts the broker's own Daftra traffic under the same egress module (`daftra` channel: host allowlist).
//   P2 (track I):
//   * POST /v1/hq/web_search  `broker__web_search` (hq-search.mjs): attested identity, per-agent policy, binding, kill switch, query
//                             length cap + DLP, per-agent rate limits, provider adapter, every result URL annotated with whether this
//                             agent may fetch it (allowlist | temporary domain grant | not allowed).
//   * broker__web_fetch: a host outside the agent's curated allowlist is allowed while the control plane reports an ACTIVE temporary
//                        domain grant for it (POST /egress/grants/check, owner-approved via hq__egress_request); DLP, https, nested-URL
//                        and redirect re-checks are unchanged, and every redirect hop needs the allowlist or a grant of its own.
//   * checkProposal(...) after a proposal is built (attested AND legacy): dry run of the control plane's cross-task duplicate rule
//                        (POST /business/fingerprints/check; the CP computes the fingerprint from the business description,
//                        hq-fingerprint.mjs). A live duplicate refuses the proposal (DUPLICATE_BUSINESS_OPERATION) unless the request
//                        names an owner override (header x-basht-hq-override). At EXECUTE time the rule is authoritative: the business
//                        description rides on /effects/reserve (attested, bound) or /business/fingerprints/reserve + /resolve (legacy,
//                        main), and the CP consumes the single-use owner override in the same transaction (hq-execution.mjs).
//
// Control-plane identity (R1.2, R4 M8): the broker is the BROKER principal (x-hq-gw BROKER, basht-hq-broker-v1) and holds NO gateway
// key. It asserts only the agent it correlated from the attestation + Gateway audit ledger (TD-A agents; miyar/haseen are refused,
// 403 agent_not_in_gateway_domain at the CP). A separate read-only TD-B broker (BROKER_HQ_ROLE=td-b-readonly) is the only holder of
// the TD-B key and serves only miyar/haseen reads.
//
// Environment (all optional; never printed):
//   BROKER_HQ_ENABLED=1                       turn the extension on (default off)
//   BROKER_HQ_ROLE=executor|td-b-readonly     default executor (BROKER principal, TD-A agents, effects)
//   BROKER_HQ_ATTESTATION=optional|required   Daftra routes: verify when present (default) / refuse unattested requests
//   BROKER_HQ_LEGACY_HOLDS=enforce|off        R4 H1 (default enforce; OWNER DECISION to turn off). Invalid values => enforce.
//   BROKER_HQ_GATEWAYS=TD-A[,TD-B]            attesting gateways; key in BROKER_HQ_GATEWAY_SECRET_<ID> (TD_A) (+ _PREVIOUS)
//   BROKER_HQ_AUDIT_CORRELATION=activity|activity+inspect|off   (default activity; needs the Gateway audit ledger below. `off` is an
//                                             OWNER DECISION: it removes the only check that main's exec cannot forge an attestation)
//   BROKER_HQ_LEDGER_URL                      the OpenClaw wrapper's PRIVATE audit-ledger endpoint origin, e.g.
//                                             http://openclaw.railway.internal:8091 (*.railway.internal or loopback only). Required
//                                             unless correlation is off; missing => HQ NOT ready (hq-ledger-client.mjs)
//   BASHT_AUDIT_LEDGER_SECRET (+ _PREVIOUS)   dedicated internal HMAC secret (>= 32 chars) shared with the OpenClaw service (the SAME
//                                             value there). Not a Gateway token: it only reaches the two closed audit reads.
//   BROKER_HQ_TENANT_ID                       control-plane tenant id of this broker's Daftra account (^[a-z][a-z0-9-]{1,47}$)
//   BROKER_HQ_CONTROL_PLANE_URL               safwan-api origin
//   BROKER_HQ_CP_SECRET                       executor: the control plane's HQ_BROKER_SECRET (BROKER principal). The R2.1 variables
//                                             BROKER_HQ_CP_SECRET_TD_A / _TD_B are REFUSED on an executor (HQ stays not ready).
//   BROKER_HQ_CP_SECRET_TD_B                  td-b-readonly only: the control plane's HQ_GATEWAY_TDB_SECRET
//   BROKER_HQ_REQUIRE_SESSION_BINDING=0       opt out of the E-16 rule (default ON)
//   BROKER_HQ_EGRESS_ALLOWLISTS               JSON { agentId: [domain, ...] } (default: hq-egress.mjs DEFAULT_AGENT_ALLOWLISTS). R2.3: ["*"] is
//                                             refused (no end date) and the agent keeps its curated list (startup warning).
//   BROKER_HQ_EGRESS_AGENTS                   JSON { agentId: { mode: "allowlist", list?: "official"|"research", domains?: [...] }
//                                             | { mode: "open-with-dlp", until: "<ISO date>", reason?: "..." } }. open-with-dlp is an
//                                             OWNER DECISION (logged at startup and audited as egress_owner_decision); refused without
//                                             a valid future `until`; reverts to the allowlist once `until` has passed.
//   BROKER_HQ_WEB_FETCH_MAX_BYTES             response cap (default 2 MiB allowlist mode, 1 MiB open mode; at most 8 MiB)
//   BROKER_HQ_DLP_CANARIES                    comma-separated canary tokens
//   BROKER_HQ_DLP_CUSTOMER_NAMES_FILE         JSON array of customer names (file, so names never sit in the environment)
//   BROKER_HQ_SEARCH_PROVIDER=mock|http-json  enables /v1/hq/web_search (unset: route answers SEARCH_NOT_CONFIGURED)
//   BROKER_HQ_SEARCH_URL / BROKER_HQ_SEARCH_KEY_ENV   http-json adapter endpoint / NAME of the env var holding its key
//   BROKER_HQ_SEARCH_PER_MINUTE / _PER_DAY    per-agent search limits (default 10 / 200)
//   BROKER_HQ_EGRESS_GRANTS=on|off            temporary domain grants for broker__web_fetch (default on; needs the control plane)
//   BROKER_HQ_FINGERPRINTS=enforce|off        cross-task duplicate register for proposals (default enforce; `off` is an OWNER DECISION)
import { readFileSync, mkdirSync, lstatSync } from 'node:fs';
import { join } from 'node:path';
import { createDlp } from './hq-dlp.mjs';
import { createEgressPolicy, DEFAULT_AGENT_ALLOWLISTS, EgressRefused, OPEN } from './hq-egress.mjs';
import { ATTEST_HEADER, AttestationRefused, createAttestationVerifier, createAuditCorrelator, createReplayCache, MAX_SKEW_MS } from './hq-attestation.mjs';
import { createPreflightCache, createBindingCache } from './hq-preflight.mjs';
import { createAgentPolicy, DAFTRA_CMD_TOOLS, EFFECTFUL_RISKS, WEB_FETCH_TOOLS, VISUAL_TOOLS, STAGE_TOOLS } from './hq-agent-policy.mjs';
import { gate as visualGate, seal, GateRefused } from './hq-visual-gate.mjs';
import { stageBytes } from './hq-attachments.mjs';
import { setToolRunner } from './hq-tools.mjs';
import { createWorkerRunner } from './hq-parse-client.mjs';
import { createControlPlaneClient, OVERSIGHT_AGENTS, BROKER_PRINCIPAL } from './hq-cp-client.mjs';
import { createExecutionGuard, createProposalContextStore, ExecutionRefused } from './hq-execution.mjs';
import { createSearchService, createRateLimiter, searchProviderFromEnv, SearchRefused, SEARCH_TOOLS } from './hq-search.mjs';
import { businessOf } from './hq-fingerprint.mjs';
import { auditLedgerFromEnv } from './hq-ledger-client.mjs';

export class HqRefused extends Error {
  constructor(status, code, message) { super(message); this.name = 'HqRefused'; this.status = status; this.code = code; }
}

const MAX_FETCH_BYTES = 2 * 1024 * 1024;
const MAX_FETCH_BYTES_OPEN = 1024 * 1024;
const MAX_FETCH_BYTES_CEILING = 8 * 1024 * 1024;
const MAX_REDIRECTS = 3;
const TEXT_TYPES = /^(text\/[a-z0-9.+-]+|application\/(json|xml|xhtml\+xml|rss\+xml|atom\+xml|ld\+json))(\s*;.*)?$/i;
const TENANT_RE = /^[a-z][a-z0-9-]{1,47}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ROLES = ['executor', 'td-b-readonly'];
export const OVERRIDE_HEADER = 'x-basht-hq-override';
const OVERRIDE_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;   // the CP's override id
const posInt = (v, d) => { const n = Number(v); return Number.isSafeInteger(n) && n > 0 ? n : d; };

export function hqConfigFromEnv(env = process.env) {
  const issues = []; const warnings = [];
  const enabled = env.BROKER_HQ_ENABLED === '1';
  const role = env.BROKER_HQ_ROLE === undefined || env.BROKER_HQ_ROLE === '' ? 'executor' : env.BROKER_HQ_ROLE;
  if (!ROLES.includes(role)) issues.push('BROKER_HQ_ROLE must be executor or td-b-readonly');
  const attestation = env.BROKER_HQ_ATTESTATION === 'required' ? 'required' : 'optional';
  const rawLegacy = env.BROKER_HQ_LEGACY_HOLDS;
  const legacyHolds = rawLegacy === 'off' ? 'off' : 'enforce';                        // anything else (incl. typos) => enforce
  if (rawLegacy !== undefined && rawLegacy !== '' && !['enforce', 'off'].includes(rawLegacy)) warnings.push('BROKER_HQ_LEGACY_HOLDS is not enforce|off: using enforce');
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
  // R4 M8 / R1.2: the executor holds ONLY the broker key; the read-only TD-B broker holds ONLY the TD-B key
  if (role === 'executor') for (const n of ['BROKER_HQ_CP_SECRET_TD_A', 'BROKER_HQ_CP_SECRET_TD_B']) if (env[n]) issues.push(n + ' must not be set: the broker is the BROKER principal and holds no gateway key (R4 M8); use BROKER_HQ_CP_SECRET');
  if (role === 'td-b-readonly') for (const n of ['BROKER_HQ_CP_SECRET', 'BROKER_HQ_CP_SECRET_TD_A']) if (env[n]) issues.push(n + ' must not be set on a td-b-readonly broker');
  let allowlists = DEFAULT_AGENT_ALLOWLISTS;
  if (env.BROKER_HQ_EGRESS_ALLOWLISTS) {
    try { const j = JSON.parse(env.BROKER_HQ_EGRESS_ALLOWLISTS); if (!j || typeof j !== 'object' || Array.isArray(j) || !Object.values(j).every((v) => Array.isArray(v) && v.every((d) => typeof d === 'string'))) throw new Error(); allowlists = j; }
    catch { issues.push('BROKER_HQ_EGRESS_ALLOWLISTS must be JSON {agent: [domains]}'); }
  }
  let egressAgents = {};
  if (env.BROKER_HQ_EGRESS_AGENTS) {
    try { const j = JSON.parse(env.BROKER_HQ_EGRESS_AGENTS); if (!j || typeof j !== 'object' || Array.isArray(j)) throw new Error(); egressAgents = j; }
    catch { issues.push('BROKER_HQ_EGRESS_AGENTS must be JSON {agent: {mode, until?, list?, domains?}}'); }
  }
  const capRaw = Number(env.BROKER_HQ_WEB_FETCH_MAX_BYTES);
  const fetchCap = Number.isSafeInteger(capRaw) && capRaw > 0 ? Math.min(capRaw, MAX_FETCH_BYTES_CEILING) : null;
  const canaries = String(env.BROKER_HQ_DLP_CANARIES ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  let customerNames = [];
  if (env.BROKER_HQ_DLP_CUSTOMER_NAMES_FILE) {
    try { const j = JSON.parse(readFileSync(env.BROKER_HQ_DLP_CUSTOMER_NAMES_FILE, 'utf8')); if (!Array.isArray(j)) throw new Error(); customerNames = j.filter((n) => typeof n === 'string'); }
    catch { issues.push('BROKER_HQ_DLP_CUSTOMER_NAMES_FILE is unreadable or not a JSON array'); }
  }
  let tenantId = null;
  if (env.BROKER_HQ_TENANT_ID) { if (TENANT_RE.test(env.BROKER_HQ_TENANT_ID)) tenantId = env.BROKER_HQ_TENANT_ID; else issues.push('BROKER_HQ_TENANT_ID is not a control-plane tenant id'); }
  const grantsRaw = env.BROKER_HQ_EGRESS_GRANTS;
  const egressGrants = grantsRaw !== 'off';
  if (grantsRaw !== undefined && grantsRaw !== '' && !['on', 'off'].includes(grantsRaw)) warnings.push('BROKER_HQ_EGRESS_GRANTS is not on|off: using on');
  const fpRaw = env.BROKER_HQ_FINGERPRINTS;
  const fingerprints = fpRaw === 'off' ? 'off' : 'enforce';
  if (fpRaw !== undefined && fpRaw !== '' && !['enforce', 'off'].includes(fpRaw)) warnings.push('BROKER_HQ_FINGERPRINTS is not enforce|off: using enforce');
  const search = { perMinute: posInt(env.BROKER_HQ_SEARCH_PER_MINUTE, 10), perDay: posInt(env.BROKER_HQ_SEARCH_PER_DAY, 200) };
  // second review, finding 3: file parsers run in a separate uid behind a unix socket (set by broker-entrypoint.sh). REQUIRED=1 (the image default)
  // makes a missing socket a readiness issue and an unreachable worker a refusal; unset = in-process (tests, development only).
  const parseSocket = env.BROKER_HQ_PARSE_SOCKET ? String(env.BROKER_HQ_PARSE_SOCKET) : null;
  const parseRequired = env.BROKER_HQ_PARSE_REQUIRED === '1';
  if (parseSocket && !parseSocket.startsWith('/')) issues.push('BROKER_HQ_PARSE_SOCKET must be an absolute path');
  if (enabled && parseRequired && !parseSocket) issues.push('BROKER_HQ_PARSE_REQUIRED=1 but BROKER_HQ_PARSE_SOCKET is not set (the isolated file parser is mandatory)');
  return { enabled, role, attestation, legacyHolds, correlation, parseSocket, parseRequired, keys, allowlists, egressAgents, fetchCap, canaries, customerNames, tenantId, egressGrants, fingerprints, search, issues, warnings };
}

/**
 * createHqRouter({ env, fetcher, now, log, audit, auditLedger, controlPlane, sleep, stateDir, stateKey })
 *   auditLedger:  { listActivity, inspectRun } (hq-attestation.mjs createRpcAuditLedger over an operator.read Gateway client)
 *   controlPlane: a hq-cp-client.mjs client (BROKER principal; TD-B for td-b-readonly); else built from BROKER_HQ_CONTROL_PLANE_URL
 *   stateDir:     the broker volume; <stateDir>/hq holds the persistent replay / consumed-call caches (R4 L3) and the HMAC'd
 *                 proposal contexts (H4). stateKey: the HMAC key for those contexts (derived from the broker's approval secret).
 */
export function createHqRouter(options = {}) {
  const env = options.env ?? process.env;
  const cfg = hqConfigFromEnv(env);
  const now = options.now ?? Date.now;
  const startedAt = now();
  const log = options.log ?? (() => {});
  const audit = (event, fields) => { try { const r = options.audit?.(event, fields); if (r?.catch) r.catch(() => {}); } catch { /* never break a request */ } };
  const issues = [...cfg.issues];
  const executor = cfg.role === 'executor';
  // The Gateway audit ledger for correlation: injected (tests), else the OpenClaw wrapper's signed private endpoint (hq-ledger-client.mjs,
  // BROKER_HQ_LEDGER_URL + BASHT_AUDIT_LEDGER_SECRET) over the RAW fetcher (not the Daftra egress wrapper). Missing or invalid
  // configuration keeps HQ NOT ready (attested requests answer HQ_NOT_READY): correlation is never silently switched off.
  let auditLedger = options.auditLedger ?? null;
  if (cfg.correlation !== 'off' && !auditLedger) {
    const built = auditLedgerFromEnv(env, { fetcher: options.fetcher ?? fetch, now });
    auditLedger = built.ledger;
    if (!auditLedger) issues.push('audit correlation is enabled but no Gateway audit ledger client is configured: ' + built.issues.join('; '));
  }

  // ---- persistent single-use caches (R4 L3) ----------------------------------------------------------------------------------
  let hqDir = null; let replay; let consumed; let contexts = null;
  if (options.stateDir) {
    try {
      hqDir = join(options.stateDir, 'hq'); mkdirSync(hqDir, { recursive: true, mode: 0o700 });
      if (lstatSync(hqDir).isSymbolicLink()) throw new Error('symlink');
      replay = createReplayCache({ ttlMs: 3 * MAX_SKEW_MS, now, persistFile: join(hqDir, 'attest-replay.tsv') });
      consumed = createReplayCache({ ttlMs: 24 * 3600_000, max: 100_000, now, persistFile: join(hqDir, 'attest-consumed.tsv') });
      contexts = options.stateKey ? createProposalContextStore({ dir: join(hqDir, 'proposals'), key: options.stateKey }) : null;
    } catch (e) { issues.push('HQ state directory is unusable (' + (e?.code ?? e?.message ?? 'error') + ')'); hqDir = null; }
  }
  if (!replay) { replay = createReplayCache({ now }); consumed = undefined; }
  // memory-only caches: refuse anything issued before this process started (a captured header cannot outlive a restart)
  const verifier = createAttestationVerifier({ keys: cfg.keys, now, replay, notBefore: replay.persistent ? null : startedAt });
  const correlator = cfg.correlation === 'off' ? createAuditCorrelator({ mode: 'off' })
    : (auditLedger ? createAuditCorrelator({ ledger: auditLedger, mode: cfg.correlation, now, sleep: options.sleep, consumed, onConflict: (f) => audit('hq_attest_call_reused', f) }) : null);
  const policy = options.agentPolicy ?? createAgentPolicy();
  const dlp = createDlp({ canaries: cfg.canaries, customerNames: cfg.customerNames, now });
  let tenantHost = null; try { tenantHost = new URL(env.DAFTRA_BASE_URL).hostname.toLowerCase(); } catch { /* not configured */ }
  const pdfHosts = String(env.DAFTRA_PDF_REDIRECT_HOSTS ?? '').split(',').map((h) => h.trim().toLowerCase()).filter(Boolean);
  const egress = createEgressPolicy({ allowlists: cfg.allowlists, agents: cfg.egressAgents, dlp, audit, now, channels: { daftra: { hosts: [tenantHost, ...pdfHosts].filter(Boolean), domains: ['daftra.com'], dlp: false } } });
  const rawFetch = options.fetcher ?? fetch;

  // ---- control plane: ONE principal (BROKER for the executor, TD-B for the read-only TD-B broker) --------------------------
  let cp = options.controlPlane ?? null;
  if (!cp && env.BROKER_HQ_CONTROL_PLANE_URL) {
    try {
      cp = executor
        ? createControlPlaneClient({ baseUrl: env.BROKER_HQ_CONTROL_PLANE_URL, gateway: BROKER_PRINCIPAL, secretEnv: 'BROKER_HQ_CP_SECRET', env, fetcher: rawFetch, now })
        : createControlPlaneClient({ baseUrl: env.BROKER_HQ_CONTROL_PLANE_URL, gateway: 'TD-B', secretEnv: 'BROKER_HQ_CP_SECRET_TD_B', env, fetcher: rawFetch, now });
    } catch { issues.push('BROKER_HQ_CONTROL_PLANE_URL is invalid'); cp = null; }
  }
  if (cp && executor && cp.principal !== BROKER_PRINCIPAL) issues.push('the executor broker must use the BROKER control-plane principal (R4 M8)');
  if (cp && !cfg.tenantId) issues.push('BROKER_HQ_TENANT_ID is required with a control plane');
  const inDomain = (agent) => (executor ? !OVERSIGHT_AGENTS.includes(agent) : OVERSIGHT_AGENTS.includes(agent));
  const preflight = createPreflightCache({ cp, now, log, tenantFor: () => cfg.tenantId ?? undefined });
  const bindings = createBindingCache({ cp, now });
  const requireBinding = env.BROKER_HQ_REQUIRE_SESSION_BINDING !== '0';
  if (cfg.enabled && cfg.parseSocket) setToolRunner(createWorkerRunner({ socketPath: cfg.parseSocket }));   // finding 3: parsers run in the isolated worker
  const ready = issues.length === 0;
  const guard = executor ? createExecutionGuard({ cp, tenantId: cfg.tenantId, contexts, preflight, legacyHolds: cfg.legacyHolds, fingerprints: cfg.fingerprints, audit }) : null;

  // ---- P2: temporary egress domain grants (cached: positive <= 30 s and never past valid_until; negative 5 s) -----------------
  const grantCache = new Map();
  async function grantFor(agentId, host, scope) {
    if (!cfg.egressGrants || !cp) return null;
    const k = agentId + '\n' + (scope?.session ?? '') + '\n' + host; const t = now(); const c = grantCache.get(k);
    if (c && t < c.until) return c.grant;
    const r = await cp.checkEgressGrant(agentId, { domain: host, session_key: agentId === 'main' ? undefined : scope?.session });
    const exp = r?.valid_until ? Date.parse(r.valid_until) : NaN;
    // CP egress.py: allowed via an owner-managed category or a live approved grant; the reply's domain is the normalised HOST asked about
    const grant = r?.allowed === true && r.domain === host && (!r.valid_until || exp > t) ? { active: true, via: r.via ?? 'grant', grant_id: r.grant_id ?? null, domain: host, valid_until: r.valid_until ?? null } : null;
    if (grantCache.size > 5000) grantCache.delete(grantCache.keys().next().value);
    grantCache.set(k, { grant, until: grant ? Math.min(t + 30_000, Number.isFinite(exp) ? exp : t + 30_000) : t + 5_000 });
    return grant;
  }
  /** assertUrl + (allowlist mode, host not allowed) an active temporary grant for that host. Throws EgressRefused / HqRefused. */
  async function assertFetchUrl(agentId, raw, scope) {
    try { return { url: egress.assertUrl(agentId, raw), via: egress.modeOf(agentId) === 'open' ? 'open' : 'allowlist' }; }
    catch (e) {
      if (!(e instanceof EgressRefused) || e.code !== 'HOST_NOT_ALLOWED' || !cfg.egressGrants || !cp) throw e;
      let host; try { host = new URL(String(raw)).hostname.toLowerCase().replace(/\.$/, ''); } catch { throw e; }
      let g;
      try { g = await grantFor(agentId, host, scope); }
      catch (err) { audit('hq_egress_grant_unavailable', { agent: agentId, host, code: err?.code ?? 'error' }); throw new HqRefused(503, 'CP_UNAVAILABLE', `${host} is not on ${agentId}'s allowlist and the control plane could not be asked for a temporary grant (fail closed)`); }
      if (!g) throw e;
      const u = egress.assertUrl(agentId, raw, { extraDomains: [g.domain] });   // DLP, nested URLs etc. still apply
      audit('hq_egress_grant_used', { agent: agentId, host, grant: g.grant_id, until: g.valid_until });
      return { url: u, via: 'grant' };
    }
  }
  const search = createSearchService({ provider: options.searchProvider !== undefined ? options.searchProvider : safeProvider(), egress, grants: cfg.egressGrants && cp ? (a, h, s) => grantFor(a, h, s) : null,
    limiter: createRateLimiter({ perMinute: cfg.search.perMinute, perDay: cfg.search.perDay, now }), audit,
    // P2-R M7: the CP's persistent daily meter (HQ 0009) whenever the control plane is configured; the in-memory limiter stays as a burst guard
    meter: cp ? (agent, chars) => cp.searchConsume(agent, { query_chars: chars }) : null });
  function safeProvider() { try { return searchProviderFromEnv(env, { fetcher: rawFetch }); } catch (e) { cfg.warnings.push('search provider is not usable (' + e.message + '): /v1/hq/web_search is off'); return null; } }

  async function verifyIdentity(req, path, rawBody, tools) {
    if (!ready || !correlator) throw new HqRefused(503, 'HQ_NOT_READY', 'HQ broker extension is not fully configured');
    let claims;
    try {
      claims = verifier.verify({ header: req.headers[ATTEST_HEADER], method: req.method, path, body: rawBody });
      if (!tools.includes(claims.tool)) throw new AttestationRefused('ATTEST_TOOL_MISMATCH', 'attestation is for another tool');
      await correlator.correlate(claims);
    } catch (e) {
      if (e instanceof AttestationRefused) { audit('hq_attest_refused', { code: e.code, tool: tools[0], agent: claims?.agent ?? null }); throw new HqRefused(e.code === 'AUDIT_UNAVAILABLE' ? 503 : 401, e.code, e.message); }
      throw e;
    }
    if (!inDomain(claims.agent)) { audit('hq_policy_refused', { agent: claims.agent, code: 'AGENT_NOT_IN_BROKER_DOMAIN' }); throw new HqRefused(403, 'AGENT_NOT_IN_BROKER_DOMAIN', executor ? `${claims.agent} is a TD-B agent: it is served by the read-only TD-B broker, never by the executor (R4 M8)` : `${claims.agent} is not served by the read-only TD-B broker`); }
    return claims;
  }

  /** E-16: returns { task, tenant, session } the request is bound to (claims.task may only repeat it). main is not bound. */
  async function boundScope(claims) {
    if (!requireBinding || claims.agent === 'main') return { task: claims.task || null, tenant: cfg.tenantId, session: claims.agent === 'main' ? undefined : claims.session };
    let b;
    try { b = await bindings.get(claims.agent, claims.session); }
    catch (e) { throw new HqRefused(503, e?.code === 'CP_NOT_CONFIGURED' ? 'CP_NOT_CONFIGURED' : 'CP_UNAVAILABLE', 'session binding could not be checked (fail closed)'); }
    if (!claims.session || !b) { audit('hq_session_not_bound', { agent: claims.agent }); throw new HqRefused(403, 'SESSION_NOT_BOUND', 'this session is not bound to a control-plane task'); }
    if (b.tenant_id !== cfg.tenantId) { audit('hq_tenant_not_bound', { agent: claims.agent }); throw new HqRefused(403, 'TENANT_NOT_BOUND', 'the bound task belongs to another tenant than this broker'); }
    if (claims.task && claims.task.toLowerCase() !== b.task_id) { audit('hq_task_not_bound', { agent: claims.agent }); throw new HqRefused(403, 'TASK_NOT_BOUND', 'task is not the task bound to this session'); }
    return { task: b.task_id, tenant: b.tenant_id, session: claims.session };
  }

  async function checkControls({ agentId, scope, effectful, operation }) {
    const sessionKey = agentId === 'main' ? undefined : scope.session;
    if (!effectful) {
      const st = preflight.agentState(agentId, sessionKey);
      if (st.blockReads) { audit('hq_kill_switch_block', { agent: agentId, code: st.blockReads.code }); throw new HqRefused(423, st.blockReads.code, st.blockReads.reason); }
      return;
    }
    let denial;
    try { denial = await preflight.live({ agentId, sessionKey, tenantId: cfg.tenantId ?? undefined, taskId: scope.task && UUID_RE.test(scope.task) ? scope.task.toLowerCase() : undefined, operation }); }
    catch (e) { audit('hq_preflight_unavailable', { agent: agentId, code: e?.code ?? 'error' }); throw new HqRefused(503, e?.code === 'CP_NOT_CONFIGURED' ? 'CP_NOT_CONFIGURED' : 'CP_UNAVAILABLE', 'control plane preflight failed: effectful action refused (fail closed)'); }
    if (denial) { audit(denial.code === 'OVERSIGHT_HOLD' ? 'hq_oversight_hold_block' : 'hq_preflight_block', { agent: agentId, code: denial.code, reasons: denial.reasons }); throw new HqRefused(423, denial.code, denial.reason); }
  }

  /** R4 H1: legacy (unattested) EFFECTFUL request — kill switch + holds at agent:main and tenant scope, fail closed. */
  async function legacyControls(tool) {
    if (cfg.legacyHolds === 'off') return;
    let denial;
    try { denial = await preflight.legacyControls({ agentId: 'main', tenantId: cfg.tenantId ?? undefined }); }
    catch (e) {
      audit('hq_preflight_unavailable', { agent: 'main', legacy: true, code: e?.code ?? 'error' });
      const refused = e?.status >= 400 && e?.status < 500;
      throw new HqRefused(503, e?.code === 'CP_NOT_CONFIGURED' ? 'CP_NOT_CONFIGURED' : refused ? 'CP_REFUSED' : 'CP_UNAVAILABLE',
        refused ? 'BASHT HQ: the control plane refused the kill-switch / oversight-hold check (' + e.code + '), so this Daftra proposal is refused (fail closed; BROKER_HQ_LEGACY_HOLDS=enforce). Reads still work.'
          : 'BASHT HQ: the control plane could not be reached to check the kill switch and oversight holds, so this Daftra proposal is refused (fail closed; BROKER_HQ_LEGACY_HOLDS=enforce). Reads still work; retry later.');
    }
    if (denial) { audit(denial.code === 'OVERSIGHT_HOLD' ? 'hq_oversight_hold_block' : 'hq_kill_switch_block', { agent: 'main', legacy: true, tool, reasons: denial.reasons }); throw new HqRefused(423, denial.code, 'BASHT HQ: ' + denial.reason); }
  }

  /** Gate for the existing Daftra routes. Returns { actor, claims, context } (claims/context null for an accepted legacy request). */
  async function gate({ req, cmd, path, rawBody }) {
    const map = DAFTRA_CMD_TOOLS[cmd];
    if (!map) return { actor: null, claims: null, context: null };
    const effectful = EFFECTFUL_RISKS.has(policy.riskOf(map.op));
    if (!req.headers[ATTEST_HEADER]) {
      if (cfg.attestation === 'required') { audit('hq_attest_refused', { code: 'ATTEST_MISSING', tool: map.tool }); throw new HqRefused(401, 'ATTEST_MISSING', 'this broker requires an attested agent identity'); }
      if (effectful) await legacyControls(map.tool);                            // legacy READS are unchanged
      return { actor: 'agent:unattested', claims: null, context: null };       // NOT the free-text body actor
    }
    const claims = await verifyIdentity(req, path, rawBody, [map.tool]);
    if (!policy.allows(claims.agent, map.op) || (!executor && effectful)) { audit('hq_policy_refused', { agent: claims.agent, op: map.op }); throw new HqRefused(403, 'AGENT_NOT_ALLOWED', `${claims.agent} may not use ${map.op}`); }
    const scope = await boundScope(claims);
    // grants are checked for the new agents; main keeps today's grant-free Daftra proposals (operator approval in the console)
    await checkControls({ agentId: claims.agent, scope, effectful, operation: effectful && claims.agent !== 'main' ? map.tool : undefined });
    const context = effectful ? { agent: claims.agent, gw: claims.gw, session: claims.session || null, tenant: scope.tenant ?? cfg.tenantId, task: scope.task && UUID_RE.test(scope.task) ? scope.task.toLowerCase() : null, run: claims.run, call: claims.call } : null;
    return { actor: policy.actorFor(claims), claims, context };
  }

  async function readCapped(res, cap) {
    const declared = Number(res.headers.get('content-length'));
    if (Number.isFinite(declared) && declared > cap * 4) { try { await res.body?.cancel(); } catch { /* ignore */ } return { buf: Buffer.alloc(0), truncated: true, refused: true }; }
    const chunks = []; let size = 0; let truncated = false;
    if (!res.body) return { buf: Buffer.from(await res.arrayBuffer()).subarray(0, cap), truncated: false };
    const reader = res.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      const room = cap - size;
      if (value.length > room) { chunks.push(Buffer.from(value.subarray(0, Math.max(0, room)))); size = cap; truncated = true; try { await reader.cancel(); } catch { /* ignore */ } break; }
      chunks.push(Buffer.from(value)); size += value.length;
    }
    return { buf: Buffer.concat(chunks), truncated };
  }

  async function webFetch(claims, body) {
    if (!body || typeof body !== 'object' || typeof body.url !== 'string' || Object.keys(body).some((k) => !['url', 'task_id'].includes(k))) throw new HqRefused(400, 'BAD_REQUEST', 'body must be {url, task_id?}');
    if (body.task_id !== undefined && body.task_id !== claims.task) throw new HqRefused(400, 'TASK_MISMATCH', 'task_id does not match the attested task');
    if (!policy.allows(claims.agent, 'web_fetch')) { audit('hq_policy_refused', { agent: claims.agent, op: 'web_fetch' }); throw new HqRefused(403, 'AGENT_NOT_ALLOWED', `${claims.agent} may not use web_fetch`); }
    const scope = await boundScope(claims);
    await checkControls({ agentId: claims.agent, scope, effectful: false });
    const mode = egress.modeOf(claims.agent);
    const cap = Math.min(cfg.fetchCap ?? MAX_FETCH_BYTES, mode === 'open' ? (cfg.fetchCap ?? MAX_FETCH_BYTES_OPEN) : MAX_FETCH_BYTES_CEILING);
    let url; let via;
    try { ({ url, via } = await assertFetchUrl(claims.agent, body.url, scope)); } catch (e) { if (e instanceof EgressRefused) throw new HqRefused(403, e.code, e.message); throw e; }
    let res; let hops = 0;
    for (;;) {
      try { res = await rawFetch(url, { method: 'GET', redirect: 'manual', headers: { Accept: 'text/html,application/json,text/plain;q=0.9,*/*;q=0.1', 'User-Agent': 'basht-broker/1' }, signal: AbortSignal.timeout(15_000) }); }
      catch { return { status: 502, error: 'upstream unreachable' }; }
      if (![301, 302, 303, 307, 308].includes(res.status)) break;
      if (++hops > MAX_REDIRECTS) throw new HqRefused(502, 'TOO_MANY_REDIRECTS', 'too many redirects');
      const loc = res.headers.get('location');
      try { let next; try { next = new URL(loc ?? '', url).href; } catch { throw new EgressRefused('BAD_URL', 'redirect target is not a valid URL'); } ({ url, via } = await assertFetchUrl(claims.agent, next, scope)); } catch (e) { if (e instanceof EgressRefused) { audit('hq_web_fetch_redirect_refused', { agent: claims.agent, code: e.code, hop: hops }); throw new HqRefused(403, 'REDIRECT_' + e.code, 'redirect refused: ' + e.message); } throw e; }
    }
    const type = res.headers.get('content-type') ?? '';
    if (!TEXT_TYPES.test(type)) { try { await res.body?.cancel(); } catch { /* ignore */ } return { status: res.status, content_type: type.slice(0, 100), error: 'unsupported content type (text, HTML, JSON and XML only)' }; }
    const { buf, truncated, refused } = await readCapped(res, cap);
    if (refused) return { status: 502, error: 'response too large (declared length over the cap)', content_type: type.slice(0, 100) };
    audit('hq_web_fetch', { agent: claims.agent, run: claims.run, call: claims.call, host: url.hostname, status: res.status, bytes: buf.length, mode, via, truncated });
    return { status: res.status, url: url.origin + url.pathname, content_type: type.slice(0, 100), truncated, max_bytes: cap, via, text: buf.toString('utf8') };
  }

  async function webSearch(claims, body) {
    if (!policy.allows(claims.agent, 'web_search')) { audit('hq_policy_refused', { agent: claims.agent, op: 'web_search' }); throw new HqRefused(403, 'AGENT_NOT_ALLOWED', `${claims.agent} may not use web_search`); }
    if (body && typeof body === 'object' && body.task_id !== undefined && body.task_id !== claims.task) throw new HqRefused(400, 'TASK_MISMATCH', 'task_id does not match the attested task');
    const scope = await boundScope(claims);
    await checkControls({ agentId: claims.agent, scope, effectful: false });
    try { return await search.search(claims, scope, body); }
    catch (e) { if (e instanceof SearchRefused) throw new HqRefused(e.status, e.code, e.message); throw e; }
  }

  /**
   * P2 item 6 — propose time: a DRY RUN of the control plane's cross-task duplicate rule (POST /business/fingerprints/check; the CP
   * computes the fingerprint from the business description built from this proposal, hq-fingerprint.mjs). A live duplicate refuses
   * the proposal early (nothing is stored) unless the request names an owner override (header x-basht-hq-override: <override id>):
   * the override itself is verified and consumed by the CP, atomically, when the approved proposal is executed (guardExecution).
   * Attested proposals: a duplicate is refused here. Legacy proposals (main): advisory — kept with a warning, refused at approve.
   * Returns { kind, fingerprint, duplicate, override, advisory?, warning? } or null; throws HqRefused.
   */
  async function checkProposal({ proposal, gate: g, req }) {
    if (!executor || cfg.fingerprints === 'off' || !proposal || proposal.status !== 'READY_FOR_APPROVAL') return null;
    const ctx = g?.context ?? null;
    const legacy = !g?.claims;
    if (legacy && cfg.legacyHolds === 'off') return null;                       // owner decision (DEC-15): no control-plane dependency on the legacy path
    const business = businessOf(proposal);
    if (!business) return null;
    const agent = legacy ? 'main' : ctx?.agent ?? g.claims.agent;
    const rawOverride = req?.headers?.[OVERRIDE_HEADER];
    const override = typeof rawOverride === 'string' && OVERRIDE_RE.test(rawOverride) ? rawOverride.toLowerCase() : undefined;
    if (rawOverride !== undefined && !override) throw new HqRefused(400, 'BAD_OVERRIDE_REF', 'the override reference is malformed (an owner override id, UUID)');
    if (!cp) throw new HqRefused(503, 'CP_NOT_CONFIGURED', 'BASHT HQ: the cross-task duplicate check needs the control plane; this proposal is refused (fail closed; the owner may set BROKER_HQ_FINGERPRINTS=off).');
    const sessionKey = agent === 'main' ? undefined : ctx?.session ?? undefined;
    let r;
    try { r = await cp.businessCheck(agent, { session_key: sessionKey, tenant_id: sessionKey ? undefined : (ctx?.tenant ?? cfg.tenantId) ?? undefined, business }); }
    catch (e) {
      audit('hq_fingerprint_unavailable', { agent, legacy, code: e?.code ?? 'error' });
      const refused = e?.status >= 400 && e?.status < 500;
      throw new HqRefused(refused && e.status === 422 ? 422 : 503, e?.code === 'CP_NOT_CONFIGURED' ? 'CP_NOT_CONFIGURED' : refused ? 'CP_REFUSED' : 'CP_UNAVAILABLE', 'BASHT HQ: the cross-task duplicate check could not be completed (' + (e?.code ?? 'error') + '), so this proposal is refused (fail closed). Reads still work; retry later.');
    }
    if (r?.duplicate === true) {
      audit(override ? 'hq_duplicate_override_named' : 'hq_duplicate_business_operation', { agent, legacy, id: proposal.id, kind: r.kind, fingerprint: String(r.fingerprint ?? '').slice(0, 16), blocking_state: r.blocking_state ?? null, blocking_source: r.blocking_source ?? null });
      // main's legacy path (daftra-cli -> console): ADVISORY here — the proposal is kept with a warning, because only the owner can
      // approve it anyway and the rule is enforced authoritatively at approve time (the owner authorises a real second copy in the
      // app and approves again); the CLI has no way to name an override.
      if (legacy && !override) return { kind: r.kind, fingerprint: r.fingerprint ?? null, duplicate: true, advisory: true,
        warning: `BASHT HQ: this ${proposal.type} looks like a DUPLICATE of an operation already ${r.blocking_state ?? 'registered'} (same counterparty, date and amounts). It will be refused at approval unless the owner authorises exactly this request in the BASHT app (business fingerprint ${r.fingerprint}).` };
      if (!override) throw new HqRefused(409, 'DUPLICATE_BUSINESS_OPERATION', `BASHT HQ: the same ${proposal.type} (same counterparty, date and amounts) is already ${r.blocking_state ?? 'registered'} in the control plane (${r.blocking_source ?? 'another task'}). Nothing was created. If it really is a second, separate document, the owner can authorise exactly this request in the BASHT app (business fingerprint ${r.fingerprint}, payload ${proposal.request_hash}); then propose it again naming that override.`);
    }
    return { kind: r?.kind ?? business.kind, fingerprint: r?.fingerprint ?? null, duplicate: r?.duplicate === true, override: override ?? null };
  }

  // ---- P4 V1 / V3: deterministic visual gate + attachment staging (sealed store under the broker's own state dir) -------------
  // second review (finding 1): a byte quota on the sealed store (default 1 GiB) so a looping agent cannot fill the volume; stale temp files are swept
  const SEALED_QUOTA = Math.max(64, Number(cfg.sealedQuotaMb ?? process.env.HQ_SEALED_QUOTA_MB ?? 1024) || 1024) * 1024 * 1024;
  const sealedDir = hqDir ? join(hqDir, 'sealed') : null; const stageTmp = hqDir ? join(hqDir, 'stage-tmp') : null;
  const b64 = (v, what, cap) => {
    if (typeof v !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(v)) throw new HqRefused(400, 'BAD_CONTENT', `${what} must be base64`);
    const buf = Buffer.from(v, 'base64'); if (buf.length === 0 || buf.length > cap) throw new HqRefused(413, 'TOO_LARGE', `${what} is empty or over ${cap} bytes`);
    return buf;
  };
  async function visualCheck(claims, body) {
    if (!policy.allows(claims.agent, 'visual_check')) { audit('hq_policy_refused', { agent: claims.agent, op: 'visual_check' }); throw new HqRefused(403, 'AGENT_NOT_ALLOWED', `${claims.agent} may not use the visual gate`); }
    if (!sealedDir) throw new HqRefused(503, 'HQ_NOT_READY', 'the broker has no state directory for sealed outputs');
    if (!cp) throw new HqRefused(503, 'CP_NOT_CONFIGURED', 'the visual gate needs the approved asset registry (control plane)');
    const scope = await boundScope(claims);
    await checkControls({ agentId: claims.agent, scope, effectful: false });
    const name = String(body?.asset_name ?? '');
    if (!/^[a-z0-9][a-z0-9_.-]{1,63}$/.test(name)) throw new HqRefused(400, 'BAD_ASSET_NAME', 'asset_name is required');
    let assets;
    try { assets = (await cp.visualAssetsGate(claims.agent, { session_key: claims.agent === 'main' ? undefined : scope.session }))?.assets ?? []; }
    catch (e) { audit('hq_visual_registry_unavailable', { agent: claims.agent, code: e?.code ?? 'error' }); throw new HqRefused(503, 'CP_UNAVAILABLE', 'the approved asset registry could not be read (fail closed)'); }
    const asset = assets.find((a) => a.name === name);
    if (!asset) throw new HqRefused(404, 'NO_APPROVED_ASSET', `no approved version of ${name} in this company's brand registry`);
    const cap = 25 * 1024 * 1024;
    let report;
    try { report = await visualGate({ original: b64(body.original_b64, 'original', cap), candidate: b64(body.candidate_b64, 'candidate', cap), masks: body.masks, asset,
      minChangedPixels: Number.isInteger(body.min_changed_pixels) && body.min_changed_pixels > 0 ? body.min_changed_pixels : 1 }); }
    catch (e) { if (e instanceof GateRefused) throw new HqRefused(e.code === 'PARSER_UNAVAILABLE' ? 503 : 422, e.code, e.message); throw e; }
    // review H1: the sealed (= delivered) bytes are the canonical PNG of exactly the checked pixels, never the producer's file
    let sealed = null;
    if (report.pass) {
      try { sealed = seal(sealedDir, report.canonical, '.png', { quotaBytes: SEALED_QUOTA }); }
      catch (e) { if (e instanceof GateRefused) throw new HqRefused(507, e.code, e.message); throw e; }
    }
    audit('hq_visual_gate', { agent: claims.agent, task: scope.task ?? null, asset: name, asset_version: asset.version, pass: report.pass,
      failed: report.checks.filter((c) => !c.ok).map((c) => c.id), candidate: report.candidate_sha256 });
    return { ...report, asset: { name, version: asset.version }, sealed: sealed ? { sha256: sealed.sha256, bytes: sealed.bytes } : null,
      next: report.pass ? 'independent review by miyar, then the owner\'s approval before any external delivery' : 'fix the failed checks; nothing was sealed' };
  }
  async function attachmentStage(claims, body) {
    if (!policy.allows(claims.agent, 'attachment_stage')) { audit('hq_policy_refused', { agent: claims.agent, op: 'attachment_stage' }); throw new HqRefused(403, 'AGENT_NOT_ALLOWED', `${claims.agent} may not stage attachments`); }
    if (!sealedDir) throw new HqRefused(503, 'HQ_NOT_READY', 'the broker has no state directory for sealed attachments');
    const scope = await boundScope(claims);
    // live holds / kill switches / budget for the bound task, but no extra grant: staging the task's own deliverable into the broker's
    // store is part of the task (the external SEND stays an effect with its own approval, DEC-42)
    await checkControls({ agentId: claims.agent, scope, effectful: true });
    let m;
    try { m = await stageBytes({ buf: b64(body?.content_b64, 'content', 25 * 1024 * 1024), name: String(body?.name ?? ''), store: sealedDir, tmpDir: stageTmp, quotaBytes: SEALED_QUOTA }); }
    catch (e) { if (e instanceof GateRefused) throw new HqRefused(e.code === 'PARSER_UNAVAILABLE' ? 503 : 422, e.code, e.message); throw e; }
    audit('hq_attachment_staged', { agent: claims.agent, task: scope.task ?? null, sha256: m.sha256, kind: m.kind, bytes: m.bytes });
    return m;
  }

  // review M5 + second review (finding 2): at most two file jobs at a time per broker, and at most one per service token, and the
  // slot is taken BEFORE the up-to-70 MiB request body is read (admit()), so an over-limit upload costs no memory. fileJob() keeps
  // the same limit for direct callers (tests) that do not go through the service's admit().
  let fileJobs = 0; const MAX_FILE_JOBS = 2; const perKey = new Map();
  function admit(key) {
    const k = String(key ?? '');
    if (fileJobs >= MAX_FILE_JOBS || (perKey.get(k) ?? 0) >= 1) throw new HqRefused(429, 'HQ_BUSY', 'the broker is processing other files; retry shortly');
    fileJobs++; perKey.set(k, (perKey.get(k) ?? 0) + 1);
    let done = false;
    return () => { if (done) return; done = true; fileJobs--; const n = (perKey.get(k) ?? 1) - 1; if (n <= 0) perKey.delete(k); else perKey.set(k, n); };
  }
  async function fileJob(fn, admitted) {
    if (admitted) return fn();                       // the slot is already held by admit() and released by the service
    const release = admit('direct');
    try { return await fn(); } finally { release(); }
  }

  const ROUTES = new Set(['/v1/hq/web_fetch', '/v1/hq/web_search', '/v1/hq/visual/check', '/v1/hq/attachments/stage']);
  const BIG_BODY = new Set(['/v1/hq/visual/check', '/v1/hq/attachments/stage']);
  return {
    enabled: cfg.enabled, ready, issues, warnings: [...cfg.warnings, ...egress.configWarnings], egress, cfg, preflight, bindings, contexts, role: cfg.role,
    start: () => {}, stop: () => {},
    ownsPath: (p) => cfg.enabled && ROUTES.has(p),
    /** Second review, finding 2: called by the service BEFORE it reads the body of a BIG_BODY route; returns a release() or throws HqRefused 429. */
    admit: (p, key) => (cfg.enabled && BIG_BODY.has(p) ? admit(key) : null),
    /** P4: the visual / attachment routes carry base64 files (two 25 MiB images at most); every other route keeps the service cap. */
    maxBodyFor: (p) => (cfg.enabled && BIG_BODY.has(p) ? 70 * 1024 * 1024 : null),
    gate, checkProposal, search, grantFor,
    /** H4: after createProposal, the broker stores the HQ context of an attested proposal (never for legacy ones). */
    async recordProposal(id, context) { if (!context) return; if (!contexts) throw new HqRefused(503, 'HQ_NOT_READY', 'HQ proposal context store is not configured'); await contexts.write(id, context); },
    /** H4: wraps the operator's executeProposal(). Throws HqRefused (nothing sent) or returns its result. */
    async guardExecution({ proposal, execute, siblings }) {
      if (!guard) return execute();
      if (!ready) throw new HqRefused(503, 'HQ_NOT_READY', 'BASHT HQ is enabled but not fully configured: financial writes are refused (fail closed).');
      try { return await guard.guard({ proposal, execute, siblings }); }
      catch (e) { if (e instanceof ExecutionRefused) throw new HqRefused(e.status, e.code, e.message); throw e; }
    },
    async contextOf(id) { try { return contexts ? await contexts.read(id) : null; } catch { return null; } },
    wrapFetch: (f) => egress.wrapFetch(f, 'daftra'),
    /** Returns { status, body } for an HQ route; the service writes the JSON reply. */
    async handle({ req, path, rawBody, body, admitted }) {
      try {
        if (path === '/v1/hq/visual/check') {
          const claims = await verifyIdentity(req, path, rawBody, VISUAL_TOOLS);
          return { status: 200, body: { ok: true, result: await fileJob(() => visualCheck(claims, body), admitted) } };
        }
        if (path === '/v1/hq/attachments/stage') {
          const claims = await verifyIdentity(req, path, rawBody, STAGE_TOOLS);
          return { status: 200, body: { ok: true, result: await fileJob(() => attachmentStage(claims, body), admitted) } };
        }
        if (path === '/v1/hq/web_search') {
          const claims = await verifyIdentity(req, path, rawBody, SEARCH_TOOLS);
          return { status: 200, body: { ok: true, result: await webSearch(claims, body) } };
        }
        const claims = await verifyIdentity(req, path, rawBody, WEB_FETCH_TOOLS);
        return { status: 200, body: { ok: true, result: await webFetch(claims, body) } };
      } catch (e) {
        if (e instanceof HqRefused) return { status: e.status, body: { ok: false, error: e.message, refused: e.code } };
        log({ level: 'error', evt: 'hq_route_error', code: e?.code ?? e?.name ?? 'error' });
        return { status: 500, body: { ok: false, error: 'internal error', refused: 'HQ_ERROR' } };
      }
    },
  };
}
export { OPEN };
