// basht-hq — the before_tool_call policy (C7 §3.1 revised; C10 #2/#3/#6/#16; review point 7; lab findings E-07, E-16; R4 H3, M2, M9),
// aligned with the REAL control plane (safwan-api /internal/v1/hq/*: POST /sessions/binding, /tasks/get, /preflight; R1.2 §7.4: every
// non-main gateway call on tenant data carries the host session key, and the CP derives tenant/task from the live binding).
//
// Verified in the OpenClaw lab (R2.1): this hook ALSO runs for operator direct invocation (WS `tools.invoke`, HTTP `POST
// /tools/invoke`), with ctx.agentId set and no runId. So every rule below holds whatever the invocation path.
//
// Order of checks:
//   1. main + native tool            -> ALLOW synchronously (no network, no cache, no control-plane dependency)
//   2. missing agentId               -> native tool: main's fast path (configurable); governed tool: BLOCK
//   3. per-agent allowlist (E-07)    -> an hq__/broker__ tool must match THAT agent's own list (config.agentAllowlists); a new agent
//                                       without a list gets no governed tool; main without a list keeps the risk-table rules
//   4. classification                -> unclassified: BLOCK (deny by default; also for main's hq__/broker__ tools)
//   5. allow / deny lists per tool   -> e.g. hq__oversight_alert only miyar/haseen; broker__github_*/media_* never main
//   6. egress -> native `web_fetch` is DENIED to new agents (R4 M2: OpenClaw follows its redirects unchecked) — they use
//      broker__web_fetch, whose every hop the broker re-checks; native web_search keeps the DLP check on the query; the broker web
//      fetch URL is checked here too (per-agent mode, R2.3: curated allowlist by default, open-with-DLP only as a time-boxed owner
//      decision; DLP; nested URLs)
//   7. session binding (E-16, R4 H3, new agents, READS INCLUDED, EVERY governed tool incl. hq__knowledge_search) -> the session must
//      be bound by the control plane to one task; a task_id / tenant_id in the call must equal the binding (else BLOCK); the bound
//      ones are injected into the params of every governed tool (enforce mode), so a read can never name another tenant/task or
//      omit them and fall back to a merged multi-tenant read
//   8. read                          -> cached agent preflight (<= 5 s): kill switch / paused agent BLOCK; stale never blocks a read
//   (Tool Search) tool_search / tool_describe pass (the host's catalog is already policy-filtered); dispatch_action is decided on
//      its INNER tool `{id, args}` with every rule above and blocked when the inner call would be — the host then runs this hook again
//      for the final call (verified in the lab, R2.2 M6), which applies the binding injection there
//   9. effectful: task (UUID) required where the table says so; POST /tasks/get (exists, assigned to the agent, executing state);
//      POST /preflight {agent, tenant, task, operation when a grant is needed}: any reason BLOCKS; control-plane error -> BLOCK
// Modes (R4 M9): ENFORCE is the default, and any missing or invalid mode is enforce (fail closed). OBSERVE-ONLY (decision computed
// and logged, nothing blocked or rewritten) must be chosen explicitly: globally (`mode: "observe"`, which expires at `observeUntil`
// when one is set) or per principal (`observeAgents: ["main"]`, e.g. main's governed tools during a canary).
import { classify, isGoverned, EFFECTFUL } from './risk.mjs';


export const EXECUTING_STATES = new Set(['assigned', 'in_progress', 'awaiting_approval', 'effect_pending']);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TENANT_RE = /^[a-z][a-z0-9-]{1,47}$/;
const matchesAny = (tool, patterns) => patterns.some((p) => (p.endsWith('*') ? tool.startsWith(p.slice(0, -1)) : tool === p));

export function createPolicy({ mode = 'enforce', observeAgents = [], observeUntil = null, mainAgentId = 'main', missingAgentId = 'main-fast-path', defaultTenantId = null, agentAllowlists = {}, requireSessionBinding = true, denyNativeWebSearch = false,
  injectParams = (tool) => isGoverned(tool), cp = null, preflight = null, bindings = null, egress, log = () => {}, now = Date.now } = {}) {
  if (!['observe', 'enforce'].includes(mode)) throw new Error('mode must be observe or enforce');
  const observers = new Set((Array.isArray(observeAgents) ? observeAgents : []).filter((a) => typeof a === 'string'));
  const observeEnd = observeUntil ? Date.parse(observeUntil) : NaN;
  if (observeUntil && !Number.isFinite(observeEnd)) throw new Error('observeUntil must be an ISO date');
  const observing = (agent) => (mode === 'observe' && !(Number.isFinite(observeEnd) && now() >= observeEnd)) || (agent !== null && observers.has(agent));
  const lists = new Map(Object.entries(agentAllowlists ?? {}).map(([a, l]) => [a, (Array.isArray(l) ? l : []).filter((x) => typeof x === 'string').map((x) => x.toLowerCase())]));
  const allow = (risk, extra = {}) => ({ action: 'allow', risk, ...extra });
  const block = (code, reason, risk = null) => ({ action: 'block', code, reason, risk });

  /** Synchronous part. Returns a decision, { fast: true }, or { pending } when control-plane checks are needed. */
  function decideSync(event, ctx = {}) {
    const tool = String(event?.toolName ?? '').toLowerCase();
    const governed = isGoverned(tool);
    const agent = typeof ctx?.agentId === 'string' && ctx.agentId ? ctx.agentId : null;
    if (!agent) {
      if (!governed && missingAgentId === 'main-fast-path') return { fast: true };
      return block('NO_AGENT', 'no host-supplied agent identity for a governed tool');
    }
    const isMain = agent === mainAgentId;
    if (isMain && !governed) return { fast: true };
    if (governed) {
      const own = lists.get(agent);
      if (own ? !matchesAny(tool, own) : !isMain) return block('NOT_IN_AGENT_ALLOWLIST', `${tool} is not in ${agent}'s own allowlist`);
    }
    const entry = classify(tool);
    if (!entry) return block('UNCLASSIFIED', `tool ${tool} is not in the BASHT HQ risk table`);
    if (!isMain && tool === 'web_fetch') return block('NATIVE_WEB_FETCH_DENIED', 'native web_fetch cannot re-check redirects: use broker__web_fetch', entry.risk);
    // P2 item 8: once the broker's search is available the new agents search through it (query DLP + rate limits + annotated results)
    if (!isMain && tool === 'web_search' && denyNativeWebSearch) return block('NATIVE_WEB_SEARCH_DENIED', 'native web_search is replaced by broker__web_search for this agent', entry.risk);
    if (entry.allow && !entry.allow.includes(agent)) return block('AGENT_NOT_ALLOWED', `${agent} may not use ${tool}`, entry.risk);
    if (entry.deny && entry.deny.includes(agent)) return block('AGENT_NOT_ALLOWED', `${agent} may not use ${tool}`, entry.risk);
    const params = event.params ?? {};
    if (entry.egress) {
      const value = params[entry.egress];
      if (typeof value !== 'string' || !value) return block('EGRESS_PARAM_MISSING', `missing ${entry.egress}`, entry.risk);
      if (!egress) return block('EGRESS_NOT_CONFIGURED', 'egress policy is not configured', entry.risk);
      const r = entry.egress === 'url' ? egress.checkUrl(agent, value) : egress.checkText(agent, value, 'query');
      // P2: a broker fetch outside the curated list may be covered by a TEMPORARY owner grant — asked of the CP below (async)
      if (!r.ok && r.code === 'HOST_NOT_ALLOWED' && entry.egress === 'url' && tool.startsWith('broker__web_fetch') && cp) {
        let host = null; try { host = new URL(value).hostname.toLowerCase().replace(/\.$/, ''); } catch { /* invalid: checkUrl would have said so */ }
        if (host) {
          const rest = syncRest(event, ctx, entry, agent, isMain, tool, params);
          if (rest.action === 'block') return rest;
          return { ...rest, grantHost: host, grantUrl: value, grantReason: r.reason, agent, isMain, sessionKey: ctx.sessionKey, risk: entry.risk };
        }
      }
      if (!r.ok) return block(r.code, r.reason, entry.risk);
    }
    return syncRest(event, ctx, entry, agent, isMain, tool, params);
  }

  function syncRest(event, ctx, entry, agent, isMain, tool, params) {
    const governed = isGoverned(tool);
    const effectful = !(entry.risk === 'read' || entry.risk === 'egress');
    if (!effectful) {
      const st = preflight?.agentState(agent, isMain ? undefined : (typeof ctx.sessionKey === 'string' && ctx.sessionKey ? ctx.sessionKey : undefined));
      if (st?.blockReads) return block(st.blockReads.code, st.blockReads.reason, entry.risk);
    }
    const taskId = params.task_id;
    if (taskId !== undefined && (typeof taskId !== 'string' || !UUID_RE.test(taskId))) return block('BAD_TASK_ID', 'task_id must be a control-plane task UUID', entry.risk);
    const tenantParam = params.tenant_id;
    if (tenantParam !== undefined && (typeof tenantParam !== 'string' || !TENANT_RE.test(tenantParam))) return block('BAD_TENANT_ID', 'tenant_id is malformed', entry.risk);
    const bind = governed && !isMain && requireSessionBinding;
    if (bind && (typeof ctx.sessionKey !== 'string' || !ctx.sessionKey)) return block('NO_SESSION', 'no host session for a governed tool', entry.risk);
    if (!effectful && !bind) return allow(entry.risk);
    const p = { pending: entry, effectful, bind, agent, isMain, tool, params, sessionKey: ctx.sessionKey, taskId: taskId?.toLowerCase(), tenantId: tenantParam ?? (bind ? undefined : defaultTenantId ?? undefined) };
    if (!bind && effectful) {
      if (entry.task === 'required' && !p.taskId) return block('TASK_REQUIRED', `${tool} needs a task_id`, entry.risk);
      // R1.2 §7.4 / R4 M3: an unbound effectful preflight must name its tenant (tenant holds / kill switch are evaluated for it)
      if (!p.tenantId) return block('TENANT_REQUIRED', `${tool} needs a tenant_id (or config.defaultTenantId)`, entry.risk);
    }
    return p;
  }

  async function decideAsync(p, signal) {
    if (p.grantHost) {                                                              // P2: temporary domain grant (owner-approved)
      const risk = p.pending?.risk ?? p.risk ?? 'read';
      try {
        const sk = p.isMain ? undefined : (typeof p.sessionKey === 'string' && p.sessionKey ? p.sessionKey : undefined);
        const g = await cp.checkEgressGrant(p.agent, { host: p.grantHost, session_key: sk, tenant_id: sk ? undefined : p.tenantId ?? defaultTenantId ?? undefined }, { signal });
        if (!g?.active) return block('HOST_NOT_ALLOWED', p.grantReason + ' (no active temporary grant: ask the owner with hq__egress_request)', risk);
        const again = egress.checkUrl(p.agent, p.grantUrl, { extraDomains: [typeof g.domain === 'string' ? g.domain : p.grantHost] });   // nested URLs etc.
        if (!again.ok) return block(again.code, again.reason, risk);
      } catch (e) { return block('CP_UNAVAILABLE', 'temporary egress grant check failed (' + (e?.code ?? e?.name ?? 'error') + ')', risk); }
      const { grantHost, grantReason, grantUrl, ...rest } = p;
      if (!rest.pending) return rest.action === 'allow' ? rest : allow(risk);
      return decideAsync(rest, signal);
    }
    const risk = p.pending.risk;
    if (!cp || !preflight) return block('CP_NOT_CONFIGURED', 'control plane is not configured', risk);
    try {
      let inject;
      if (p.bind) {
        if (!bindings) return block('CP_NOT_CONFIGURED', 'session binding is not configured', risk);
        const b = await bindings.get(p.agent, p.sessionKey, { signal });
        if (!b) return block('SESSION_NOT_BOUND', 'this session is not bound to a control-plane task', risk);
        if (p.taskId && p.taskId !== b.task_id) return block('TASK_NOT_BOUND', 'task_id is not the task bound to this session', risk);
        if (p.tenantId && p.tenantId !== b.tenant_id) return block('TENANT_NOT_BOUND', 'tenant_id is not the tenant bound to this session', risk);
        // R4 H3: EVERY governed tool of a bound agent carries the bound task/tenant (reads included), never an omitted or other one
        if ((p.params.task_id !== b.task_id || p.params.tenant_id !== b.tenant_id) && injectParams(p.tool)) inject = { ...p.params, task_id: b.task_id, tenant_id: b.tenant_id };
        p.taskId = b.task_id; p.tenantId = b.tenant_id;
        if (!p.effectful) return allow(risk, inject ? { params: inject } : {});
      }
      if (p.pending.task === 'required' && !p.taskId) return block('TASK_REQUIRED', `${p.tool} needs a task_id`, risk);
      if (p.taskId && !p.tenantId) return block('TENANT_REQUIRED', `${p.tool} needs a tenant_id (or config.defaultTenantId)`, risk);
      const sessionKey = p.bind ? p.sessionKey : undefined;              // R1.2 §7.4: the CP derives the scope from the live binding
      if (p.taskId) {
        let task;
        try { task = await cp.getTask(p.agent, { tenant_id: p.tenantId, task_id: p.taskId, session_key: sessionKey }, { signal }); }
        catch (e) { if (e?.status === 404) return block('TASK_NOT_FOUND', 'task not found', risk); if (e?.status === 403) return block('TENANT_FORBIDDEN', 'control plane: ' + (e.code ?? 'forbidden'), risk); throw e; }
        if (!task || String(task.task_id).toLowerCase() !== p.taskId) return block('TASK_NOT_FOUND', 'task not found', risk);
        if (task.assignee !== p.agent) return block('TASK_MISMATCH', 'task is not assigned to ' + p.agent, risk);
        if (!EXECUTING_STATES.has(task.state)) return block('TASK_NOT_ACTIVE', 'task is ' + task.state, risk);
      }
      const denial = await preflight.live({ agentId: p.agent, sessionKey, tenantId: p.tenantId, taskId: p.taskId, operation: p.pending.grant ? p.tool : undefined, signal });
      if (denial) return block(denial.code, denial.reason, risk);
      return allow(risk, inject ? { params: inject } : {});
    } catch (e) {
      return block('CP_UNAVAILABLE', 'control plane check failed (' + (e?.code ?? e?.name ?? 'error') + ')', risk);
    }
  }

  function record(event, ctx, d, t0) {
    const agent = typeof ctx?.agentId === 'string' && ctx.agentId ? ctx.agentId : null;
    try { log({ evt: 'hq_policy_decision', mode: observing(agent) ? 'observe' : 'enforce', agent, tool: event?.toolName, run: ctx?.runId ?? event?.runId ?? null, call: ctx?.toolCallId ?? event?.toolCallId ?? null, action: d.action, code: d.code ?? null, risk: d.risk ?? null, ms: now() - t0 }); } catch { /* never */ }
  }
  function toResult(d, ctx) {
    if (observing(typeof ctx?.agentId === 'string' && ctx.agentId ? ctx.agentId : null)) return undefined;   // log only, never block or rewrite
    if (d.action === 'block') return { block: true, blockReason: `BASHT HQ: ${d.reason} [${d.code}]` };
    return d.params ? { params: d.params } : undefined;
  }

  /**
   * The before_tool_call handler. NOT async: main's native tools return undefined synchronously.
   * Governed tools may return a promise. It never throws (an exception would block the call by host policy); in enforce mode
   * an internal error becomes an explicit block, in observe mode an allow.
   */
  /** dispatch_action {id, args}: the decision of the INNER call (never rewritten here; the final call's own hook injects). */
  function innerOf(event) {
    const p = event?.params ?? {};
    const id = typeof p.id === 'string' ? p.id : (typeof p.tool === 'string' ? p.tool : '');
    const args = p.args && typeof p.args === 'object' && !Array.isArray(p.args) ? p.args : {};
    return { ...event, toolName: id, params: args };
  }
  function hook(event, ctx) {
    const t0 = now();
    let d;
    try {
      d = decideSync(event, ctx);
      if (!d.fast && d.action === 'allow' && classify(String(event?.toolName ?? '').toLowerCase())?.control && String(event?.toolName ?? '').toLowerCase() === 'dispatch_action') {
        const inner = innerOf(event);
        if (!inner.toolName) d = block('DISPATCH_WITHOUT_TARGET', 'dispatch_action names no tool', 'read');
        else {
          const di = decideSync(inner, ctx);
          if (di.fast) d = allow('read');
          else if (!di.pending && !di.grantHost) d = di.action === 'block' ? { ...di, reason: 'dispatch_action -> ' + inner.toolName + ': ' + di.reason } : allow(di.risk);
          else {
            return decideAsync(di, ctx?.abortSignal).catch((e) => block('HQ_INTERNAL', 'policy error (' + (e?.name ?? 'error') + ')'))
              .then((r) => { const out = r.action === 'block' ? { ...r, reason: 'dispatch_action -> ' + inner.toolName + ': ' + r.reason } : allow(r.risk); record(event, ctx, out, t0); return toResult(out, ctx); });
          }
        }
      }
    } catch (e) { d = block('HQ_INTERNAL', 'policy error (' + (e?.name ?? 'error') + ')'); }
    if (d.fast) return undefined;
    if (!d.pending && !d.grantHost) { record(event, ctx, d, t0); return toResult(d, ctx); }
    return decideAsync(d, ctx?.abortSignal).catch((e) => block('HQ_INTERNAL', 'policy error (' + (e?.name ?? 'error') + ')')).then((r) => { record(event, ctx, r, t0); return toResult(r, ctx); });
  }

  return { hook, decideSync, decideAsync, mode, observing, isEffectful: (risk) => EFFECTFUL.has(risk) };
}
