// Contract mock of the REAL BASHT HQ control plane (safwan-api; R1 + R1.1 + R1.2 — docs/hq/HQ-CONTROL-PLANE-COORDINATION.md §7).
// Built from services/api/app/hq/router.py (routes + pydantic models, extra="forbid"), auth.py (gateway principals basht-hq-gw-v1,
// BROKER principal basht-hq-broker-v1, BROKER_ROUTES) and store.py (resolve_scope, the R1.2 effect protocol, status codes).
// Independent of the client under test: its own HMAC verifier.
// Errors use FastAPI's shapes: HTTPException -> {"detail": {"code": ...}}; validation -> 422 {"detail": [...]}; unknown route ->
// 404 {"detail": "Not Found"}.
import http from 'node:http';
import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';

export const PREFIX = '/internal/v1/hq';
// router.py (R1.2): all 50 routes (method path)
export const R1_ROUTES = Object.freeze([
  'GET /agents', 'POST /agents/readiness', 'GET /tenants', 'POST /tenants', 'POST /tenants/access',
  'POST /tasks', 'POST /tasks/get', 'POST /tasks/list', 'POST /tasks/transition',
  'POST /grants', 'POST /grants/revoke', 'POST /grants/check',
  'POST /approvals/request', 'POST /approvals/decide', 'POST /approvals/consume',
  'POST /effects/reserve', 'POST /effects/get', 'POST /effects/in_flight', 'POST /effects/confirm', 'POST /effects/unknown', 'POST /effects/fail', 'POST /effects/reconcile', 'POST /effects/retry', 'POST /effects/sweep',
  'POST /budgets', 'POST /usage', 'POST /budget/check', 'POST /kill-switch', 'POST /preflight',
  'POST /oversight/holds', 'POST /oversight/holds/list', 'POST /oversight/holds/lift', 'POST /oversight/holds/sweep',
  'POST /oversight/alerts', 'POST /oversight/alerts/list', 'POST /oversight/alerts/ack', 'GET /oversight/verify',
  'POST /audit/list', 'GET /audit/verify', 'POST /knowledge/propose', 'POST /knowledge/approve', 'POST /knowledge/search',
  'POST /sessions/bind', 'POST /sessions/binding', 'POST /sessions/unbind', 'POST /gateway/tool-events', 'POST /audit/gateway-events',
  'POST /broker/events', 'POST /oversight/scope', 'POST /audit/heads',
]);
// P2 (engine track I) — the engine's view of the CP track's new routes (business fingerprints, usage ingestion, egress domain grants).
// Marked PROPOSED until the control plane's coordination doc lists them; hq-p2-integration.test.mjs exercises them.
// They mirror the CP's P2 Track C router.py / business.py / usage.py / egress.py (uncommitted in the CP worktree at the time of writing).
export const PROPOSED_ROUTES = Object.freeze(['POST /business/fingerprints/check', 'POST /business/fingerprints/reserve', 'POST /business/fingerprints/resolve',
  'POST /egress/grants/check', 'POST /egress/grants/request', 'POST /usage/model-events', 'POST /budget/precheck', 'POST /budget/release',
  'POST /egress/search/consume', 'POST /visual-assets/gate']);
const ALL_ROUTES = [...R1_ROUTES, ...PROPOSED_ROUTES];
const OVERSIGHT_ROUTES = R1_ROUTES.filter((r) => / \/(oversight|audit)\//.test(r));
const OWNER_ONLY = new Set(['POST /sessions/bind', 'POST /sessions/unbind', 'POST /effects/reconcile', 'POST /effects/sweep', 'POST /kill-switch', 'POST /budgets', 'POST /agents/readiness', 'POST /tenants',
  'POST /tenants/access', 'POST /approvals/decide', 'POST /knowledge/approve', 'POST /oversight/scope', 'POST /audit/heads']);
// auth.py BROKER_ROUTES (§7.3)
export const BROKER_ROUTES = Object.freeze(['POST /sessions/binding', 'POST /preflight', 'POST /effects/reserve', 'POST /effects/in_flight', 'POST /effects/confirm', 'POST /effects/unknown',
  'POST /effects/fail', 'POST /effects/retry', 'POST /effects/get', 'POST /approvals/consume', 'POST /usage', 'POST /broker/events',
  'POST /business/fingerprints/check', 'POST /business/fingerprints/reserve', 'POST /business/fingerprints/resolve', 'POST /egress/grants/check',
  'POST /egress/search/consume', 'POST /visual-assets/gate']);

const HOST_SESSION_KEY = /^[A-Za-z0-9:_.-]{1,200}$/;
const RUN_ID = /^[A-Za-z0-9][A-Za-z0-9_.:|-]{0,127}$/;
const P = { TENANT: /^[a-z][a-z0-9-]{1,47}$/, AGENT: /^[a-z][a-z0-9_-]{1,31}$/, HEX64: /^[0-9a-f]{64}$/, STEP: /^[A-Za-z0-9_.:-]{1,80}$/, ACTION: /^[a-z][a-z0-9_.:-]{1,79}$/,
  REF: /^[A-Za-z0-9_.:/#@+=-]{1,200}$/, UUID: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i };
const str = (re, req = true) => ({ re, req }); const opt = (re) => str(re, false);
const SK = { session_key: opt(HOST_SESSION_KEY) };                                   // _Bound
const ERR = { re: /^[\s\S]{1,200}$/, req: true };
// pydantic models of the routes a gateway / the broker calls (field -> rule); extra fields are refused (extra="forbid")
const MODELS = {
  'POST /tasks/get': { ...SK, tenant_id: opt(P.TENANT), task_id: opt(P.UUID) },
  'POST /grants/check': { ...SK, agent_id: str(P.AGENT), tenant_id: opt(P.TENANT), operation: str(P.ACTION), task_id: opt(P.UUID) },
  'POST /preflight': { ...SK, agent_id: str(P.AGENT), tenant_id: opt(P.TENANT), task_id: opt(P.UUID), operation: opt(P.ACTION) },
  'POST /budget/check': { agent_id: str(P.AGENT) },
  'POST /usage': { ...SK, tenant_id: opt(P.TENANT), agent_id: str(P.AGENT), task_id: opt(P.UUID), cost_usd: { num: true, req: true }, tokens_in: { num: true }, tokens_out: { num: true }, tokens_cached: { num: true }, tokens_cache_write: { num: true } },
  'POST /effects/reserve': { ...SK, tenant_id: opt(P.TENANT), task_id: opt(P.UUID), step: str(P.STEP), payload_digest: str(P.HEX64), approval_request_id: opt(P.UUID), action: opt(P.ACTION), lease_seconds: { num: true, min: 30, max: 3600 }, business: { obj: true } },
  'POST /effects/get': { ...SK, tenant_id: opt(P.TENANT), effect_id: str(P.UUID) },
  'POST /effects/in_flight': { ...SK, tenant_id: opt(P.TENANT), effect_id: str(P.UUID), lease_seconds: { num: true, min: 30, max: 3600 } },
  'POST /effects/confirm': { ...SK, tenant_id: opt(P.TENANT), effect_id: str(P.UUID), effect_ref: str(P.REF) },
  'POST /effects/unknown': { ...SK, tenant_id: opt(P.TENANT), effect_id: str(P.UUID), error: ERR },
  'POST /effects/fail': { ...SK, tenant_id: opt(P.TENANT), effect_id: str(P.UUID), error: ERR },
  'POST /effects/retry': { ...SK, tenant_id: opt(P.TENANT), effect_id: str(P.UUID) },
  'POST /effects/reconcile': { tenant_id: str(P.TENANT), effect_id: str(P.UUID), result: str(/^(found|not_found)$/), found_ref: opt(P.REF) },
  'POST /approvals/request': { ...SK, tenant_id: opt(P.TENANT), task_id: opt(P.UUID), action: str(P.ACTION), payload_digest: str(P.HEX64), summary: { obj: true, req: true }, ttl_seconds: { num: true } },
  'POST /approvals/consume': { ...SK, tenant_id: opt(P.TENANT), task_id: opt(P.UUID), request_id: str(P.UUID), action: str(P.ACTION), payload_digest: str(P.HEX64) },
  'POST /knowledge/search': { ...SK, query: str(/^[\s\S]{1,200}$/), tenant_id: opt(P.TENANT), domain: opt(/^[a-z][a-z0-9_.-]{1,40}$/) },
  'POST /sessions/binding': { agent_id: str(P.AGENT), session_key: str(HOST_SESSION_KEY) },
  'POST /gateway/tool-events': { tool: str(/^[A-Za-z][A-Za-z0-9_.:-]{0,99}$/), risk: str(/^[a-z][a-z0-9_()-]{0,39}$/), params_digest: str(P.HEX64), outcome: str(/^(ok|error|unknown)$/),
    agent_id: opt(P.AGENT), gateway: opt(/^(TD-A|TD-B)$/), run_id: opt(RUN_ID), tool_call_id: opt(RUN_ID), session_key: opt(HOST_SESSION_KEY), session_key_digest: opt(/^[0-9a-f]{32}$/),
    tenant_id: opt(P.TENANT), task_id: opt(P.UUID), duration_ms: { num: true, min: 0, max: 86_400_000 }, at: opt(/^\d{4}-\d{2}-\d{2}T[\d:.]+(Z|[+-]\d{2}:\d{2})$/) },
  'POST /egress/grants/check': { ...SK, agent_id: str(P.AGENT), domain: str(/^[^:/@?#*\\ ]{4,253}$/) },
  'POST /egress/search/consume': { agent_id: str(P.AGENT), query_chars: { num: true, min: 1, max: 2000 } },
  'POST /visual-assets/gate': { ...SK, tenant_id: opt(P.TENANT) },
  'POST /egress/grants/request': { ...SK, agent_id: str(P.AGENT), domain: str(/^[^:/@?#*\\ ]{4,253}$/), include_subdomains: { bool: true }, reason: str(/^[\s\S]{1,300}$/), ttl_seconds: { num: true, min: 60, max: 604800 }, tenant_id: opt(P.TENANT), task_id: opt(P.UUID) },
  'POST /budget/precheck': { agent_id: str(P.AGENT), provider: str(/^[a-z][a-z0-9_.-]{1,31}$/), model: str(/^[A-Za-z0-9][A-Za-z0-9_.:\/@-]{0,99}$/), est_input_tokens: { num: true, min: 0 }, est_output_tokens: { num: true, min: 0 }, est_cache_read_tokens: { num: true, min: 0 }, est_cache_write_tokens: { num: true, min: 0 } },
  'POST /budget/release': { reservation_id: str(P.UUID) },
  'POST /business/fingerprints/check': { ...SK, tenant_id: opt(P.TENANT), business: { obj: true, req: true } },
  'POST /business/fingerprints/reserve': { ...SK, tenant_id: opt(P.TENANT), business: { obj: true, req: true }, proposal_ref: str(P.REF), action: str(P.ACTION), payload_digest: str(P.HEX64) },
  'POST /business/fingerprints/resolve': { ...SK, tenant_id: opt(P.TENANT), fingerprint_id: str(P.UUID), outcome: str(/^(confirmed|failed|unknown)$/), effect_ref: opt(P.REF) },
  'POST /usage/model-events': { ...SK, agent_id: str(P.AGENT), provider: str(/^[a-z][a-z0-9_.-]{1,31}$/), model: str(/^[A-Za-z0-9][A-Za-z0-9_.:\/@-]{0,99}$/),
    input_tokens: { num: true, min: 0 }, output_tokens: { num: true, min: 0 }, cache_read_tokens: { num: true, min: 0 }, cache_write_tokens: { num: true, min: 0 },
    request_id: str(/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/), ts: str(/^\d{4}-\d{2}-\d{2}T[\d:.]+(Z|[+-]\d{2}:\d{2})$/), reservation_id: opt(P.UUID) },
  'POST /broker/events': { ...SK, event: str(/^[a-z][a-z0-9_.]{1,40}$/), outcome: str(/^[a-z][a-z0-9_:-]{0,59}$/), effect_id: opt(P.UUID), params_digest: opt(P.HEX64), risk: opt(/^[a-z][a-z0-9_()-]{0,39}$/), tenant_id: opt(P.TENANT) },
};
function validate(route, body) {
  const m = MODELS[route]; if (!m) return null;
  if (!body || typeof body !== 'object' || Array.isArray(body)) return [{ type: 'model_type', loc: ['body'] }];
  const errs = [];
  for (const k of Object.keys(body)) if (!Object.hasOwn(m, k)) errs.push({ type: 'extra_forbidden', loc: ['body', k] });
  for (const [k, r] of Object.entries(m)) {
    const v = body[k];
    if (v === undefined || v === null) { if (r.req) errs.push({ type: 'missing', loc: ['body', k] }); continue; }
    if (r.re && (typeof v !== 'string' || !r.re.test(v))) errs.push({ type: 'string_pattern_mismatch', loc: ['body', k] });
    if (r.num && (typeof v !== 'number' || (r.min !== undefined && v < r.min) || (r.max !== undefined && v > r.max))) errs.push({ type: 'number_type', loc: ['body', k] });
    if (r.obj && (typeof v !== 'object' || Array.isArray(v))) errs.push({ type: 'dict_type', loc: ['body', k] });
    if (r.bool && typeof v !== 'boolean') errs.push({ type: 'bool_type', loc: ['body', k] });
  }
  return errs.length ? errs : null;
}

// independent mirror of app/hq/auth.py (gateway + broker principals)
const sha = (b) => createHash('sha256').update(b).digest('hex');
function verifyGw({ keys, method, target, headers, body, seen, nowS }) {
  const g = (n) => headers[n];
  const gw = g('x-hq-gw'), agent = g('x-hq-agent'), ts = g('x-hq-ts'), nonce = g('x-hq-nonce'), sig = g('x-hq-sig');
  if (!gw || !agent || !ts || !nonce || !sig) return [401, 'service_auth_failed'];
  if (!['TD-A', 'TD-B', 'BROKER'].includes(gw) || !/^[a-z][a-z0-9_-]{1,31}$/.test(agent) || !/^[0-9]{1,12}$/.test(ts) || !/^[A-Za-z0-9_-]{22,64}$/.test(nonce) || !/^[0-9a-f]{64}$/.test(sig)) return [401, 'service_auth_failed'];
  const mode = keys.tdaKeyMode ?? 'domain';                                        // CP auth.py HQ_TDA_KEY_MODE
  const agentKs = gw === 'TD-A' && mode !== 'domain' ? (keys.agentKeys?.[agent] ?? []) : [];
  const ks = gw === 'TD-A' && mode === 'required' ? [] : (keys[gw] ?? []);
  if (!ks.length && !agentKs.length) return [503, gw === 'BROKER' ? 'hq_broker_unconfigured' : 'hq_gateway_unconfigured'];
  if (Math.abs(nowS() - Number(ts)) > 60) return [401, 'service_auth_failed'];
  const spec = gw === 'BROKER' ? 'basht-hq-broker-v1' : 'basht-hq-gw-v1';
  const msg = [spec, gw, method.toUpperCase(), target, ts, nonce, sha(body), agent].join('\n');
  const agentMsg = ['basht-hq-gw-agent-v1', 'TD-A', method.toUpperCase(), target, ts, nonce, sha(body), agent].join('\n');
  const got = Buffer.from(sig);
  const match = (k, m) => { const w = Buffer.from(createHmac('sha256', k).update(m).digest('hex')); return w.length === got.length && timingSafeEqual(w, got); };
  if (!ks.some((k) => match(k, msg)) && !agentKs.some((k) => match(k, agentMsg))) return [401, 'service_auth_failed'];
  const nk = (gw === 'BROKER' ? 'hq-broker:' : 'hq-gw:') + nonce;
  if (seen.has(nk)) return [401, 'service_auth_failed'];
  seen.add(nk);
  const oversight = agent === 'miyar' || agent === 'haseen';
  if (agent === 'owner' || (oversight ? gw !== 'TD-B' : gw === 'TD-B')) return [403, 'agent_not_in_gateway_domain'];
  return [200, { gw, agent, broker: gw === 'BROKER' }];
}

// ---- JS port of the CP's app/hq/business.py compute() (P2 Track C), for the contract mock only ----
class FpInvalid extends Error { constructor(r) { super(r); this.reason = r; } }
const AR_DIAC = /[\u0610-\u061a\u064b-\u065f\u0670\u06d6-\u06ed\u0640]/g;
const AR_FOLD = { 'أ': 'ا', 'إ': 'ا', 'آ': 'ا', 'ٱ': 'ا', 'ى': 'ي', 'ة': 'ه', 'ؤ': 'و', 'ئ': 'ي' };
const normText = (v) => { if (typeof v !== 'string') throw new FpInvalid('text_expected'); return v.normalize('NFKC').toLowerCase().replace(AR_DIAC, '').replace(/[أإآٱىةؤئ]/g, (c) => AR_FOLD[c]).replace(/\p{Cf}/gu, '').split(/\s+/).filter(Boolean).join(' '); };
function normAmount(v) {
  if (typeof v === 'boolean' || !['number', 'string'].includes(typeof v)) throw new FpInvalid('amount_expected');
  const t = String(v).trim().replace(/,/g, ''); const m = /^([+-]?)(\d*)(?:\.(\d*))?$/.exec(t);
  if (!m || (m[2] === '' && !m[3])) throw new FpInvalid('amount_expected');
  const int = m[2].replace(/^0+(?=\d)/, '') || '0'; const frac = (m[3] ?? '').replace(/0+$/, '');
  const out = frac ? int + '.' + frac : int; return out === '0' ? '0' : (m[1] === '-' ? '-' : '') + out;
}
const normDate = (v) => { const m = typeof v === 'string' ? /^(\d{4})-(\d{2})-(\d{2})(?:[T ].*)?$/.exec(v.trim()) : null; if (!m) throw new FpInvalid('date_expected'); return `${m[1]}-${m[2]}-${m[3]}`; };
const fpRef = (v, what) => { if (v && typeof v === 'object') { if (v.id !== undefined && v.id !== null && v.id !== '') return 'id:' + normText(String(v.id)); if (v.name) return 'name:' + normText(v.name); throw new FpInvalid(what + '_required'); } if ((typeof v === 'string' || typeof v === 'number') && String(v).trim()) return 'ref:' + normText(String(v)); throw new FpInvalid(what + '_required'); };
const fpCurrency = (v) => { if (v === undefined || v === null || v === '') return ''; if (typeof v !== 'string' || !/^[A-Za-z]{3}$/.test(v.trim())) throw new FpInvalid('currency_invalid'); return v.trim().toUpperCase(); };
const pyJson = (o) => (o === null ? 'null' : Array.isArray(o) ? '[' + o.map(pyJson).join(',') + ']' : typeof o === 'object' ? '{' + Object.keys(o).sort().map((k) => JSON.stringify(k) + ':' + pyJson(o[k])).join(',') + '}' : JSON.stringify(o));
const fpSha = (o) => createHash('sha256').update(pyJson(o)).digest('hex');
const IGN = new Set(['id', 'ids', 'uuid', 'notes', 'note', 'comment', 'comments', 'memo', 'remarks', 'idempotency_key', 'request_id', 'client_msg_id', 'nonce', 'ts', 'timestamp', 'created_at', 'updated_at', 'effect_id', 'task_id', 'trace_id', 'run_id']);
const canonGeneric = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? Object.fromEntries(Object.keys(v).filter((k) => !IGN.has(k) && !/(?:_ids?|Ids?)$/.test(k)).sort().map((k) => [k, canonGeneric(v[k])]))
  : Array.isArray(v) ? v.map(canonGeneric) : typeof v === 'boolean' || v === null ? v : typeof v === 'number' ? 'n:' + normAmount(v) : normText(v));
function fpLines(v, kind) {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v)) throw new FpInvalid('lines_invalid');
  return v.map((l) => (kind === 'journal' ? [fpRef(l.account, 'account'), normAmount(l.debit ?? 0), normAmount(l.credit ?? 0)]
    : [l.item_id !== undefined && l.item_id !== null && l.item_id !== '' ? 'id:' + normText(String(l.item_id)) : 'text:' + normText(l.description ?? l.name ?? ''), normAmount(l.quantity ?? 1), normAmount(l.unit_price ?? l.price ?? 0), normAmount(l.discount ?? 0), normAmount(l.tax ?? l.tax_rate ?? 0)]))
    .sort((a, b) => (pyJson(a) < pyJson(b) ? -1 : 1));
}
export function cpBusinessCompute(b) {
  if (!b || typeof b !== 'object') throw new FpInvalid('business_expected');
  const kind = b.kind; let body;
  if (['invoice', 'estimate', 'credit_note'].includes(kind)) body = { counterparty: fpRef(b.counterparty, 'counterparty'), date: normDate(b.date), currency: fpCurrency(b.currency), total: normAmount(b.total), lines: fpSha(fpLines(b.lines, kind)) };
  else if (kind === 'payment') body = { target: fpRef(b.target, 'target'), target_type: normText(String(b.target_type ?? '')), amount: normAmount(b.amount), date: normDate(b.date), currency: fpCurrency(b.currency) };
  else if (kind === 'journal') body = { date: normDate(b.date), currency: fpCurrency(b.currency), lines: fpSha(fpLines(b.lines, kind)) };
  else if (kind === 'generic') { if (!b.payload || typeof b.payload !== 'object' || !Object.keys(b.payload).length) throw new FpInvalid('payload_required'); body = { payload: canonGeneric(b.payload) }; }
  else throw new FpInvalid('kind_invalid');
  return [kind, fpSha({ v: 1, kind, ...body })];
}

const EXECUTING = new Set(['assigned', 'in_progress', 'awaiting_approval', 'effect_pending']);
const UNRESOLVED = new Set(['pending', 'in_flight', 'unknown']);
class HQError extends Error { constructor(status, code, extra = {}) { super(code); this.status = status; this.code = code; this.extra = extra; } }
const logicalHookKey = (agent, key) => (key.startsWith('agent:' + agent + ':') ? key.slice(('agent:' + agent + ':').length) : key);
const actionClassOf = (step, action) => action || step.replace(/(?:[_.:-][0-9]+)+$/, '') || step;

export async function startMockControlPlane({ keys, nowS = () => Math.floor(Date.now() / 1000), agents, access, tasks = [], grants = [], leaseSeconds = 600, toolEventLimitPerMinute = 1500 } = {}) {
  const st = {
    agents: new Map(Object.entries(agents ?? { main: 'active', mizan: 'lab', miyar: 'lab', haseen: 'lab', mimar: 'target', rawaj: 'lab', ibdaa: 'lab' })),
    access: new Map(Object.entries(access ?? {}).map(([a, ts]) => [a, new Set(ts)])),
    tasks: new Map(tasks.map((t) => [t.tenant_id + '|' + t.task_id.toLowerCase(), { effect_status: null, delegation_depth: 1, created_by: 'agent:main', ...t, task_id: t.task_id.toLowerCase() }])),
    grants: grants.map((g) => ({ grant_id: randomUUID(), status: 'active', task_ids: [], ...g })),
    kill: new Set(), holds: [], bindings: new Map(), budgetDeny: new Set(), effects: new Map(), approvals: new Map(), requests: [], refused: [],
    toolEvents: [], brokerEvents: [], down: 0, toolEventMinute: new Map(),
    egressGrants: [], egressRequests: [], fingerprints: [], overrides: [], modelEvents: new Map(), usageTotals: new Map(), reservations: new Map(),
  };
  const seen = new Set();
  const canRead = (agent, tenant) => agent === 'owner' || Boolean(st.access.get(agent)?.has(tenant));
  const opMatch = (ops, op) => ops.some((o) => o === op || (o.endsWith('*') && op.startsWith(o.slice(0, -1))));
  function grantFor(agent, tenant, op, task) {
    return st.grants.find((g) => g.status === 'active' && g.grantee === agent && g.tenant_id === tenant && opMatch(g.operations, op) && (g.task_ids.length === 0 || (task && g.task_ids.includes(task))));
  }
  function liveBinding(agent, sessionKey) {
    const x = st.bindings.get(agent + '\n' + logicalHookKey(agent, sessionKey));
    if (!x || x.revoked || x.expires_at <= nowS()) return null;
    const t = st.tasks.get(x.tenant_id + '|' + x.task_id);
    if (!t || ['done', 'failed', 'cancelled'].includes(t.state) || t.assignee !== agent || !canRead(agent, x.tenant_id)) return null;
    return x;
  }
  /** store.resolve_scope: the live binding decides tenant/task; only main may omit the session (then it names the tenant). */
  function scope(p, b, { needTenant = true, needTask = false } = {}) {
    const tenant = b.tenant_id ?? null; const task = b.task_id ? b.task_id.toLowerCase() : null;
    if (!b.session_key) {
      if (p.agent !== 'main') throw new HQError(403, 'session_binding_required');
      if (needTenant && !tenant) throw new HQError(422, 'tenant_required');
      if (needTask && !task) throw new HQError(422, 'task_required');
      return { tenant, task, bound: false };
    }
    const x = liveBinding(p.agent, b.session_key); if (!x) throw new HQError(404, 'session_not_bound');
    if (tenant && tenant !== x.tenant_id) throw new HQError(409, 'tenant_not_bound');
    if (task && task !== x.task_id) throw new HQError(409, 'task_not_bound');
    return { tenant: x.tenant_id, task: x.task_id, bound: true, binding: x };
  }
  function preflightReasons(agent, tenant, task) {
    const ready = st.agents.get(agent); if (!ready) return ['unknown_agent'];
    const r = [];
    if (ready === 'target' || ready === 'paused') r.push('agent_' + ready);
    if (tenant && !canRead(agent, tenant)) r.push('tenant_forbidden');
    if (st.kill.has('*')) r.push('kill_switch_global');
    if (st.kill.has('agent:' + agent)) r.push('kill_switch_agent');
    if (tenant && st.kill.has('tenant:' + tenant)) r.push('kill_switch_tenant');
    if (st.holds.some((h) => h.active && ((h.scope_kind === 'agent' && h.agent_id === agent) || (h.scope_kind === 'tenant' && h.tenant_id === tenant) || (h.scope_kind === 'task' && h.tenant_id === tenant && h.task_id === task)))) r.push('oversight_hold');
    if (st.budgetDeny.has(agent)) r.push('budget_exhausted');
    return r;
  }
  const effectKey = (agent, task, step, pd) => sha(`${agent}|${task.toLowerCase()}|${step}|${pd}`);
  const leaseCheck = (e) => { if ((e.state === 'pending' || e.state === 'in_flight') && e.lease_until < nowS()) { e.state = 'unknown'; e.last_error = 'lease_expired'; } return e; };
  const pub = (e) => ({ ...e, lease_until: new Date(e.lease_until * 1000).toISOString(), updated_at: new Date(e.updated_at * 1000).toISOString(), created_at: new Date(e.created_at * 1000).toISOString() });
  const touch = (e, patch) => Object.assign(e, patch, { updated_at: nowS() });
  const effectOf = (p, b, s) => {
    const e = [...st.effects.values()].find((x) => x.effect_id === b.effect_id && x.tenant_id === s.tenant && x.agent_id === p.agent);
    if (!e) throw new HQError(404, 'effect_not_found');
    if (s.bound && e.task_id !== s.task) throw new HQError(409, 'effect_not_bound');
    return leaseCheck(e);
  };
  const fpBlocking = (tenant, kind, fp, excludeEffect) => st.fingerprints.find((f) => f.tenant_id === tenant && f.kind === kind && f.fingerprint === fp && (excludeEffect === undefined || f.effect_id !== excludeEffect)
    && (f.source === 'effect' ? ['pending', 'in_flight', 'confirmed', 'unknown'].includes([...st.effects.values()].find((e) => e.effect_id === f.effect_id)?.state ?? f.state) : ['reserved', 'confirmed', 'unknown'].includes(f.state)));
  const fpCompute = (b, tenant) => { try { return cpBusinessCompute(b); } catch (e) { if (e instanceof FpInvalid) throw new HQError(422, 'business_fingerprint_invalid', { reason: e.reason }); throw e; } };
  function fpGuard(tenant, kind, fp, digest, task, excludeEffect) {
    const block = fpBlocking(tenant, kind, fp, excludeEffect); if (!block) return null;
    const ov = st.overrides.find((o) => !o.used && o.tenant_id === tenant && o.kind === kind && o.fingerprint === fp && o.payload_digest === digest && (!o.task_id || o.task_id === task) && o.expires_at > nowS());
    if (ov) { ov.used = true; return ov.override_id; }
    throw new HQError(409, 'duplicate_business_operation', { kind, fingerprint: fp, blocking_fingerprint_id: block.fingerprint_id, blocking_state: block.source === 'effect' ? ([...st.effects.values()].find((e) => e.effect_id === block.effect_id)?.state ?? block.state) : block.state, blocking_source: block.source, blocking_task_id: block.task_id ?? undefined });
  }
  const executor = (p) => { if (p.agent === 'miyar' || p.agent === 'haseen') throw new HQError(403, 'oversight_has_no_execution_powers'); };
  const brokerOnly = (p) => { if (!p.broker) throw new HQError(403, 'effect_outcome_broker_only'); };
  const open = (e) => e.state === 'pending' || e.state === 'in_flight';

  const H = {
    'GET /agents': () => ({ agents: [...st.agents].map(([agent_id, readiness]) => ({ agent_id, readiness })) }),
    'POST /tasks/get': (p, b) => {
      const s = scope(p, b, { needTask: true });
      if (!canRead(p.agent, s.tenant)) throw new HQError(403, 'tenant_forbidden');
      const t = st.tasks.get(s.tenant + '|' + s.task); if (!t) throw new HQError(404, 'task_not_found'); return t;
    },
    'POST /grants/check': (p, b) => {
      if (p.agent !== b.agent_id) throw new HQError(403, 'grant_check_of_another_agent');
      const s = scope(p, b);
      if (!canRead(b.agent_id, s.tenant)) return { active: false, reason: 'tenant_forbidden' };
      const g = grantFor(b.agent_id, s.tenant, b.operation, s.task ?? undefined);
      return { active: Boolean(g), grant_id: g?.grant_id ?? null, valid_until: g ? '2099-01-01T00:00:00+00:00' : null };
    },
    'POST /preflight': (p, b) => {
      if (p.agent !== b.agent_id) throw new HQError(403, 'preflight_of_another_agent');
      const s = scope(p, b);
      const reasons = preflightReasons(b.agent_id, s.tenant, s.task ?? undefined);
      if (b.operation && s.tenant && !reasons.includes('tenant_forbidden') && !grantFor(b.agent_id, s.tenant, b.operation, s.task ?? undefined)) reasons.push('no_active_grant');
      return { decision: reasons.length ? 'deny' : 'allow', reasons, tenant_id: s.tenant, task_id: s.task };
    },
    'POST /budget/check': (p, b) => { if (p.agent !== b.agent_id) throw new HQError(403, 'budget_of_another_agent'); const deny = st.budgetDeny.has(b.agent_id); return { agent_id: b.agent_id, decision: deny ? 'deny' : 'allow', alert_level: deny ? 100 : 0, budgets: [] }; },
    'POST /usage': (p, b) => { if (p.agent !== b.agent_id) throw new HQError(403, 'usage_of_another_agent'); scope(p, b); return { agent_id: b.agent_id, decision: 'allow', alert_level: 0, budgets: [], crossed: [], advisory: !p.broker }; },
    'POST /effects/reserve': (p, b) => {
      executor(p); const s = scope(p, b, { needTask: true });
      if (!canRead(p.agent, s.tenant)) throw new HQError(403, 'tenant_forbidden');
      const key = effectKey(p.agent, s.task, b.step, b.payload_digest); const k = s.tenant + '|' + key;
      if (st.effects.has(k)) return { execute: false, effect: pub(leaseCheck(st.effects.get(k))) };
      const task = st.tasks.get(s.tenant + '|' + s.task); if (!task) throw new HQError(404, 'task_not_found');
      if (task.assignee !== p.agent || !EXECUTING.has(task.state)) throw new HQError(409, 'task_not_executable_by_agent');
      const cls = actionClassOf(b.step, b.action);
      const blocking = [...st.effects.values()].map(leaseCheck).find((e) => e.tenant_id === s.tenant && e.task_id === s.task && e.action_class === cls && UNRESOLVED.has(e.state));
      if (blocking) throw new HQError(409, 'effect_unresolved', { blocking_effect_id: blocking.effect_id, blocking_state: blocking.state, action_class: cls });
      const reasons = preflightReasons(p.agent, s.tenant, s.task); if (reasons.length) throw new HQError(423, 'effect_paused', { reasons });
      let fpNew = null;
      if (b.business) { const [kind, fp] = fpCompute(b.business, s.tenant); const ov = fpGuard(s.tenant, kind, fp, b.payload_digest, s.task); fpNew = { kind, fp, ov }; }
      const e = { tenant_id: s.tenant, effect_id: randomUUID(), idempotency_key: key, agent_id: p.agent, task_id: s.task, step: b.step, action_class: cls, payload_digest: b.payload_digest, approval_request_id: b.approval_request_id ?? null,
        state: 'pending', attempt: 1, effect_ref: null, last_error: null, reconcile_result: null, reconciled_by: null, reconciled_at: null, lease_until: nowS() + (b.lease_seconds ?? leaseSeconds), created_at: nowS(), updated_at: nowS(), reserved_by: p.broker ? 'broker' : 'agent:' + p.agent };
      if (b.approval_request_id) H['POST /approvals/consume'](p, { session_key: b.session_key, tenant_id: s.tenant, task_id: s.task, request_id: b.approval_request_id, action: b.action ?? b.step, payload_digest: b.payload_digest });
      st.effects.set(k, e);
      if (fpNew) st.fingerprints.push({ fingerprint_id: randomUUID(), tenant_id: s.tenant, kind: fpNew.kind, fingerprint: fpNew.fp, action_class: cls, source: 'effect', effect_id: e.effect_id, task_id: s.task, agent_id: p.agent, payload_digest: b.payload_digest, state: 'pending', override_id: fpNew.ov });
      return { execute: true, effect: pub(e) };
    },
    'POST /effects/get': (p, b) => pub(effectOf(p, b, scope(p, b))),
    'POST /effects/in_flight': (p, b) => {
      brokerOnly(p); executor(p); const s = scope(p, b); const e = effectOf(p, b, s);
      if (e.state !== 'pending') throw new HQError(409, 'effect_not_pending', { state: e.state });
      const reasons = preflightReasons(p.agent, s.tenant, e.task_id); if (reasons.length) throw new HQError(423, 'effect_paused', { reasons });
      touch(e, { state: 'in_flight', lease_until: nowS() + (b.lease_seconds ?? 300) }); return pub(e);
    },
    'POST /effects/confirm': (p, b) => {
      brokerOnly(p); const e = effectOf(p, b, scope(p, b));
      if (e.state === 'confirmed' && e.effect_ref === b.effect_ref) return pub(e);
      if (!open(e)) throw new HQError(409, 'effect_not_pending', { state: e.state });
      touch(e, { state: 'confirmed', effect_ref: b.effect_ref }); return pub(e);
    },
    'POST /effects/unknown': (p, b) => { executor(p); const e = effectOf(p, b, scope(p, b)); if (!open(e)) throw new HQError(409, 'effect_not_pending', { state: e.state }); touch(e, { state: 'unknown', last_error: b.error }); return pub(e); },
    'POST /effects/fail': (p, b) => { brokerOnly(p); const e = effectOf(p, b, scope(p, b)); if (!open(e)) throw new HQError(409, 'effect_not_pending', { state: e.state }); touch(e, { state: 'failed', last_error: b.error }); return pub(e); },
    'POST /effects/retry': (p, b) => {
      brokerOnly(p); executor(p); const s = scope(p, b); const e = effectOf(p, b, s);
      if (e.state === 'failed' || e.state === 'unknown') throw new HQError(409, 'effect_requires_owner_reconcile');
      if (e.state !== 'not_found') throw new HQError(409, 'effect_not_retryable', { state: e.state });
      if (e.attempt >= 3) throw new HQError(409, 'effect_max_attempts');
      const reasons = preflightReasons(p.agent, s.tenant, e.task_id); if (reasons.length) throw new HQError(423, 'effect_paused', { reasons });
      touch(e, { state: 'pending', attempt: e.attempt + 1, effect_ref: null, last_error: null, lease_until: nowS() + leaseSeconds }); return { execute: true, effect: pub(e) };
    },
    'POST /sessions/binding': (p, b) => {
      if (p.agent !== b.agent_id) throw new HQError(403, 'binding_of_another_agent');
      const x = liveBinding(b.agent_id, b.session_key); if (!x) throw new HQError(404, 'session_not_bound');
      return { agent_id: b.agent_id, session_key: b.session_key, tenant_id: x.tenant_id, task_id: x.task_id, bound_at: new Date(x.bound_at * 1000).toISOString(), expires_at: new Date(x.expires_at * 1000).toISOString(), binding_id: x.binding_id, gateway: p.broker ? 'TD-A' : p.gw };
    },
    'POST /approvals/request': (p, b) => {
      executor(p); const s = scope(p, b, { needTask: true });
      const t = st.tasks.get(s.tenant + '|' + s.task); if (!t) throw new HQError(404, 'task_not_found'); if (t.assignee !== p.agent) throw new HQError(403, 'not_assignee');
      const a = { request_id: randomUUID(), tenant_id: s.tenant, task_id: s.task, agent_id: p.agent, action: b.action, payload_digest: b.payload_digest, status: 'pending', expires_at: nowS() + (b.ttl_seconds ?? 900), used_at: null };
      st.approvals.set(a.request_id, a); return { created: true, approval: a };
    },
    'POST /approvals/consume': (p, b) => {
      executor(p); const s = scope(p, b, { needTask: true }); const a = st.approvals.get(b.request_id);
      const ok = a && a.tenant_id === s.tenant && a.agent_id === p.agent && a.task_id === s.task && a.action === b.action && a.status === 'approved' && a.payload_digest === b.payload_digest && a.expires_at > nowS() && !a.used_at && grantFor(p.agent, s.tenant, a.action, a.task_id);
      if (ok) { a.status = 'used'; a.used_at = nowS(); return a; }
      const code = !a || a.agent_id !== p.agent ? 'approval_not_found' : a.status === 'used' ? 'approval_already_used' : (a.expires_at <= nowS() || a.status === 'expired') ? 'approval_expired'
        : a.status !== 'approved' ? 'approval_not_approved' : (a.payload_digest !== b.payload_digest || a.task_id !== s.task || a.action !== b.action) ? 'approval_digest_mismatch' : 'grant_inactive';
      throw new HQError(409, code);
    },
    'POST /knowledge/search': (p, b) => { const s = scope(p, b); if (!canRead(p.agent, s.tenant)) throw new HQError(403, 'tenant_forbidden'); return { records: [], tenant_id: s.tenant }; },
    'POST /gateway/tool-events': (p, b) => {
      if (p.broker) throw new HQError(403, 'broker_route_forbidden');
      if (b.agent_id !== undefined && b.agent_id !== p.agent) throw new HQError(403, 'event_of_another_agent');
      if (b.gateway !== undefined && b.gateway !== p.gw) throw new HQError(403, 'event_of_another_gateway');
      if (p.agent === 'main' && !/^(hq|broker)__/.test(b.tool)) throw new HQError(403, 'main_exports_governed_tools_only');
      const skd = b.session_key ? sha(b.session_key).slice(0, 32) : b.session_key_digest;
      if (b.session_key && b.session_key_digest && b.session_key_digest !== skd) throw new HQError(422, 'session_key_digest_mismatch');
      let binding = null;
      if (skd) for (const [k, x] of st.bindings) if (k.startsWith(p.agent + '\n') && [sha(x.session_key).slice(0, 32), sha('agent:' + p.agent + ':' + x.session_key).slice(0, 32)].includes(skd) && liveBinding(p.agent, x.session_key)) { binding = x; break; }
      if (!binding && p.gw === 'TD-A' && p.agent !== 'main') throw new HQError(403, 'session_binding_required');
      const minute = Math.floor(nowS() / 60) + '|' + p.agent; const n = (st.toolEventMinute.get(minute) ?? 0) + 1; st.toolEventMinute.set(minute, n);
      if (n > toolEventLimitPerMinute) throw new HQError(429, 'gateway_audit_rate_limited');
      const ev = { seq: st.toolEvents.length + 1, gateway: p.gw, agent_id: p.agent, ...b, tenant_id: binding?.tenant_id ?? b.tenant_id ?? null, task_id: binding?.task_id ?? null };
      delete ev.session_key; st.toolEvents.push(ev); return { seq: ev.seq };
    },
    // ---- P2 ----
    'POST /egress/grants/check': (p, b) => {                         // CP egress.py check()
      if (p.agent !== b.agent_id) throw new HQError(403, 'egress_check_of_another_agent');
      const host = b.domain.toLowerCase().replace(/\.$/, '');
      if (b.agent_id === 'main') return { agent_id: b.agent_id, domain: host, allowed: false, via: null, reason: 'main_outside_policy' };
      const s = b.session_key ? scope(p, b, { needTenant: false }) : { tenant: null, task: null };
      const g = st.egressGrants.find((x) => x.active && x.agent_id === b.agent_id && x.valid_until > nowS() && (host === x.domain || (x.include_subdomains && host.endsWith('.' + x.domain)))
        && (!x.task_id || (x.tenant_id === s.tenant && x.task_id === s.task)));
      return g ? { agent_id: b.agent_id, domain: host, allowed: true, via: 'grant', grant_id: g.grant_id, valid_until: new Date(g.valid_until * 1000).toISOString(), task_id: g.task_id }
        : { agent_id: b.agent_id, domain: host, allowed: false, via: null, reason: 'no_category_or_live_grant' };
    },
    'POST /visual-assets/gate': (p, b) => {                         // CP visual_assets.gate_set() (HQ 0011): approved rows of the bound tenant
      const s = scope(p, b);
      return { assets: (st.visualAssets ?? []).filter((a) => a.tenant_id === s.tenant && a.status === 'approved') };
    },
    'POST /egress/search/consume': (p, b) => {                      // CP egress.py search_consume() (HQ 0009)
      if (!p.broker) throw new HQError(403, 'broker_only');
      if (p.agent !== b.agent_id) throw new HQError(403, 'search_of_another_agent');
      st.searchUsage ??= new Map(); const u = st.searchUsage.get(b.agent_id) ?? { queries: 0, query_chars: 0, refused: 0 };
      const mq = st.searchLimits?.queries ?? 150; const mc = st.searchLimits?.chars ?? 12000;
      const allowed = u.queries + 1 <= mq && u.query_chars + b.query_chars <= mc;
      if (allowed) { u.queries += 1; u.query_chars += b.query_chars; } else u.refused += 1;
      st.searchUsage.set(b.agent_id, u); return { allowed, queries: u.queries, query_chars: u.query_chars, max_queries: mq, max_chars: mc, day: new Date(nowS() * 1000).toISOString().slice(0, 10) };
    },
    'POST /egress/grants/request': (p, b) => {
      if (p.broker) throw new HQError(403, 'broker_route_forbidden');
      if (p.agent !== b.agent_id) throw new HQError(403, 'egress_request_of_another_agent');
      if (b.agent_id === 'main') throw new HQError(422, 'main_is_outside_the_egress_policy');
      const s = b.session_key ? scope(p, b, { needTenant: false }) : { tenant: null, task: null };
      const r = { grant_id: randomUUID(), agent_id: b.agent_id, tenant_id: s.tenant, task_id: s.task, domain: b.domain.toLowerCase(), include_subdomains: b.include_subdomains === true, reason: b.reason, ttl_seconds: b.ttl_seconds ?? 86400, status: 'requested' };
      st.egressRequests.push(r); return { grant: r, pre_approved: false };
    },
    'POST /budget/precheck': (p, b) => {                              // CP usage.py precheck(): reserve the estimate
      if (p.broker) throw new HQError(403, 'gateway_principals_only');
      if (p.agent !== b.agent_id) throw new HQError(403, 'precheck_of_another_agent');
      if (st.budgetDeny.has(b.agent_id)) return { decision: 'deny', reasons: ['budget_exhausted:agent:day'], reservation_id: null, agent_id: b.agent_id };
      if (st.kill.has('*') || st.kill.has('agent:' + b.agent_id)) return { decision: 'deny', reasons: [st.kill.has('*') ? 'kill_switch_global' : 'kill_switch_agent'], reservation_id: null, agent_id: b.agent_id };
      const r = { reservation_id: randomUUID(), agent_id: b.agent_id, provider: b.provider, model: b.model, est_input_tokens: b.est_input_tokens ?? 0, est_output_tokens: b.est_output_tokens ?? 0, state: 'active' };
      st.reservations.set(r.reservation_id, r); return { decision: 'allow', reasons: [], reservation_id: r.reservation_id, alert_level: 0, agent_id: b.agent_id };
    },
    'POST /budget/release': (p, b) => { const r = st.reservations.get(b.reservation_id); if (r && r.agent_id === p.agent && r.state === 'active') r.state = 'released'; return { reservation_id: b.reservation_id, state: 'released' }; },
    'POST /business/fingerprints/check': (p, b) => {
      const s = scope(p, b); const [kind, fp] = fpCompute(b.business, s.tenant); const block = fpBlocking(s.tenant, kind, fp);
      const state = block?.source === 'effect' ? ([...st.effects.values()].find((e) => e.effect_id === block.effect_id)?.state ?? block.state) : block?.state;
      return { kind, fingerprint: fp, duplicate: Boolean(block), ...(block ? { blocking_state: state, blocking_source: block.source, blocking_fingerprint_id: block.fingerprint_id } : {}) };
    },
    'POST /business/fingerprints/reserve': (p, b) => {
      brokerOnly(p); const s = scope(p, b); const [kind, fp] = fpCompute(b.business, s.tenant);
      const ex = st.fingerprints.find((f) => f.tenant_id === s.tenant && f.proposal_ref === b.proposal_ref);
      if (ex) { if (ex.kind !== kind || ex.fingerprint !== fp || ex.payload_digest !== b.payload_digest || ex.action_class !== b.action) throw new HQError(409, 'proposal_ref_reused_with_different_operation'); return { reserved: false, replay: true, fingerprint: ex }; }
      const ov = fpGuard(s.tenant, kind, fp, b.payload_digest, null);
      const row = { fingerprint_id: randomUUID(), tenant_id: s.tenant, kind, fingerprint: fp, action_class: b.action, source: 'legacy', agent_id: p.agent, proposal_ref: b.proposal_ref, payload_digest: b.payload_digest, state: 'reserved', override_id: ov, task_id: null };
      st.fingerprints.push(row); return { reserved: true, replay: false, fingerprint: row };
    },
    'POST /business/fingerprints/resolve': (p, b) => {
      brokerOnly(p); const s = scope(p, b);
      const row = st.fingerprints.find((f) => f.tenant_id === s.tenant && f.fingerprint_id === b.fingerprint_id && f.source === 'legacy'); if (!row) throw new HQError(404, 'fingerprint_not_found');
      const state = { confirmed: 'confirmed', failed: 'released', unknown: 'unknown' }[b.outcome];
      if (state === 'confirmed' && !b.effect_ref) throw new HQError(422, 'effect_ref_required');
      if (row.state === 'unknown') throw new HQError(409, 'fingerprint_requires_owner_reconcile');
      if (row.state !== 'reserved') throw new HQError(409, 'illegal_fingerprint_transition', { state: row.state });
      row.state = state; if (state === 'confirmed') row.effect_ref = b.effect_ref; return row;
    },
    'POST /usage/model-events': (p, b) => {                          // CP usage.py record_model_event(): idempotent by (provider, request_id)
      if (p.broker) throw new HQError(403, 'gateway_principals_only');
      if (p.agent !== b.agent_id) throw new HQError(403, 'usage_of_another_agent');
      let s = { tenant: null, task: null };
      if (b.session_key) s = scope(p, b, { needTenant: false });
      else if (p.agent !== 'main' && p.gw === 'TD-A') throw new HQError(403, 'session_binding_required');
      const k = b.provider + '|' + b.request_id;
      if (st.modelEvents.has(k)) return { duplicate: true, event_id: st.modelEvents.get(k).event_id };
      const ev = { event_id: randomUUID(), ...b, tenant_id: s.tenant, task_id: s.task, gateway: p.gw };
      if (b.reservation_id) { const r = st.reservations.get(b.reservation_id); if (r && r.agent_id === p.agent) r.state = 'settled'; }
      st.modelEvents.set(k, ev);
      st.usageTotals.set(b.agent_id, (st.usageTotals.get(b.agent_id) ?? 0) + (b.input_tokens ?? 0) + (b.output_tokens ?? 0));
      return { duplicate: false, event_id: ev.event_id, cost_usd: '0.0', settled_reservation: b.reservation_id ?? null };
    },
    'POST /broker/events': (p, b) => {
      if (!p.broker) throw new HQError(403, 'broker_principal_only');
      const s = b.session_key ? scope(p, b) : { tenant: b.tenant_id ?? null };
      const ev = { seq: st.brokerEvents.length + 1, agent_id: p.agent, ...b, tenant_id: s.tenant }; delete ev.session_key; st.brokerEvents.push(ev); return { seq: ev.seq };
    },
  };

  const server = http.createServer((req, res) => {
    const chunks = []; req.on('data', (d) => chunks.push(d));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      const reply = (status, obj) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
      const url = new URL(req.url, 'http://x');
      const route = req.method + ' ' + url.pathname.slice(PREFIX.length);
      st.requests.push({ route, headers: { ...req.headers }, raw });
      if (st.down > 0) { st.down--; return reply(503, { detail: { code: 'service_unavailable' } }); }
      if (!url.pathname.startsWith(PREFIX) || !ALL_ROUTES.includes(route)) return reply(404, { detail: 'Not Found' });
      const [s, who] = verifyGw({ keys, method: req.method, target: url.pathname + url.search, headers: req.headers, body: raw, seen, nowS });
      if (s !== 200) { st.refused.push(who); return reply(s, { detail: { code: who } }); }
      if (who.broker && !BROKER_ROUTES.includes(route)) { st.refused.push('broker_route_forbidden'); return reply(403, { detail: { code: 'broker_route_forbidden' } }); }
      if (OVERSIGHT_ROUTES.includes(route) && who.gw === 'TD-A') return reply(403, { detail: { code: 'oversight_endpoint_forbidden' } });
      if (OWNER_ONLY.has(route)) return reply(403, { detail: { code: 'owner_only' } });
      let body = {};
      if (raw) { try { body = JSON.parse(raw); } catch { return reply(422, { detail: [{ type: 'json_invalid', loc: ['body'] }] }); } }
      const errs = validate(route, body); if (errs) return reply(422, { detail: errs });
      const h = H[route]; if (!h) return reply(501, { detail: { code: 'not_mocked' } });
      try { return reply(200, h(who, body)); }
      catch (e) { if (e instanceof HQError) { st.refused.push(e.code); return reply(e.status, { detail: { code: e.code, ...e.extra } }); } return reply(500, { detail: { code: 'mock_error', message: String(e?.message) } }); }
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return {
    state: st, url: 'http://127.0.0.1:' + server.address().port,
    /** the next n requests answer 503 (control plane down / restarting) */
    failNext: (n = 1) => { st.down = n; },
    // owner-principal actions (the app / BFF), outside the gateway API
    owner: {
      approve: (id) => { st.approvals.get(id).status = 'approved'; },
      bind: (agent_id, session_key, tenant_id, task_id, ttl = 3600) => { const logical = logicalHookKey(agent_id, session_key); const x = { binding_id: randomUUID(), session_key: logical, tenant_id, task_id: task_id.toLowerCase(), bound_at: nowS(), expires_at: nowS() + ttl }; st.bindings.set(agent_id + '\n' + logical, x); return x; },
      unbind: (agent_id, session_key) => { const x = st.bindings.get(agent_id + '\n' + logicalHookKey(agent_id, session_key)); if (x) x.revoked = true; },
      setTaskState: (tenant, task, state) => { st.tasks.get(tenant + '|' + task.toLowerCase()).state = state; },
      reconcile: (effect_id, result, found_ref) => { const e = [...st.effects.values()].find((x) => x.effect_id === effect_id); if (e.state !== 'unknown' && e.state !== 'failed') throw new Error('effect_not_reconcilable'); touch(e, { state: result === 'found' ? 'confirmed' : 'not_found', reconcile_result: result }); if (found_ref) e.effect_ref = found_ref; return pub(e); },
      kill: (scope, on = true) => { if (on) st.kill.add(scope); else st.kill.delete(scope); },
      hold: (h) => st.holds.push({ active: true, ...h }),
      lift: () => { for (const h of st.holds) h.active = false; },
      budgetDeny: (agent) => st.budgetDeny.add(agent),
      budgetAllow: (agent) => st.budgetDeny.delete(agent),
      /** POST /egress/grants/request + /decide approve (owner) */
      setSearchLimits: (queries, chars) => { st.searchLimits = { queries, chars }; },
      addVisualAsset: (a) => { (st.visualAssets ??= []).push(a); },
      searchUsage: (agent) => st.searchUsage?.get(agent) ?? null,
      grantEgress: ({ agent_id, domain, include_subdomains = true, tenant_id = null, task_id = null, ttl = 3600 }) => { const g = { grant_id: randomUUID(), agent_id, domain, include_subdomains, tenant_id, task_id: task_id?.toLowerCase() ?? null, valid_until: nowS() + ttl, active: true }; st.egressGrants.push(g); return g; },
      revokeEgress: (grant_id) => { for (const g of st.egressGrants) if (!grant_id || g.grant_id === grant_id) g.active = false; },
      /** POST /business/overrides (owner): single use, bound to (tenant, kind, fingerprint, payload_digest[, task]) */
      override: ({ tenant_id, kind, fingerprint, payload_digest, task_id = null, ttl = 3600 }) => { const o = { override_id: randomUUID(), tenant_id, kind, fingerprint, payload_digest, task_id, used: false, expires_at: nowS() + ttl }; st.overrides.push(o); return o; },
      readiness: (agent, r) => st.agents.set(agent, r),
      expireLeases: () => { for (const e of st.effects.values()) if (open(e)) e.lease_until = nowS() - 1; },
    },
    close: () => new Promise((r) => { server.close(() => r()); server.closeAllConnections?.(); }),
  };
}
