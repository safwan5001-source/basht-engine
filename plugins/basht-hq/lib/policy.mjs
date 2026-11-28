// basht-hq — the before_tool_call policy (C7 §3.1 revised; C10 #2/#3/#6/#16; review point 7).
//
// Order of checks:
//   1. main + native tool            -> ALLOW synchronously (no network, no cache, no control-plane dependency)
//   2. missing agentId               -> native tool: treated as main's fast path (configurable); governed tool: BLOCK
//   3. kill switch (agent scope)     -> BLOCK (new agents: every tool; main: governed tools only, since natives never get here)
//   4. classification                -> unclassified: BLOCK (deny by default; also for main's hq__/broker__ tools)
//   5. allow / deny lists per tool   -> e.g. hq__oversight_alert only miyar/haseen; broker__github_*/media_* never main
//   6. read                          -> ALLOW (tenant scoping is applied by the control plane / broker on the request)
//      egress (native web_fetch/web_search, broker__web_fetch_allowlisted) -> per-agent allowlist + DLP, else BLOCK
//   7. effectful:
//      stale controls cache (new agents only) -> BLOCK;   oversight hold (task/agent/tenant) -> BLOCK (effectful only)
//      task_id required -> task must exist, be assigned to this agent, and be assigned|in_progress
//      tenant kill / tenant hold (from the task) -> BLOCK;   grant required -> active grant, else BLOCK
//      budget: cost tools over budget pass with params.hq_over_budget=true (the broker turns that into pending_approval);
//              other tools over budget -> BLOCK
//      any control-plane error -> BLOCK (fail closed)
// OBSERVE-ONLY mode (default for the first rollout): the full decision is computed and logged, nothing is ever blocked.
import { classify, isGoverned, EFFECTFUL } from './risk.mjs';

const ACTIVE_TASK_STATES = new Set(['assigned', 'in_progress']);
const TASK_ID = /^[A-Za-z0-9_-]{1,80}$/;

export function createPolicy({ mode = 'observe', mainAgentId = 'main', missingAgentId = 'main-fast-path', cp = null, controls, egress, log = () => {}, now = Date.now, onGovernedUse = () => {} } = {}) {
  if (!['observe', 'enforce'].includes(mode)) throw new Error('mode must be observe or enforce');
  const allow = (risk, extra = {}) => ({ action: 'allow', risk, ...extra });
  const block = (code, reason, risk = null) => ({ action: 'block', code, reason, risk });

  /** Synchronous part. Returns a decision, or { pending: entry, ctx } when control-plane checks are needed. */
  function decideSync(event, ctx = {}) {
    const tool = String(event?.toolName ?? '');
    const governed = isGoverned(tool);
    let agent = typeof ctx.agentId === 'string' && ctx.agentId ? ctx.agentId : null;
    if (!agent) {
      if (!governed && missingAgentId === 'main-fast-path') return { fast: true };
      return block('NO_AGENT', 'no host-supplied agent identity for a governed tool');
    }
    const isMain = agent === mainAgentId;
    if (isMain && !governed) return { fast: true };
    onGovernedUse();
    const kill = controls?.isKilled({ agentId: agent });
    if (kill) return block('KILL_SWITCH', 'stopped by the kill switch (' + kill.scope + ')');
    const entry = classify(tool);
    if (!entry) return block('UNCLASSIFIED', `tool ${tool} is not in the BASHT HQ risk table`);
    if (entry.allow && !entry.allow.includes(agent)) return block('AGENT_NOT_ALLOWED', `${agent} may not use ${tool}`, entry.risk);
    if (entry.deny && entry.deny.includes(agent)) return block('AGENT_NOT_ALLOWED', `${agent} may not use ${tool}`, entry.risk);
    const params = event.params ?? {};
    if (entry.egress) {
      const value = params[entry.egress];
      if (typeof value !== 'string' || !value) return block('EGRESS_PARAM_MISSING', `missing ${entry.egress}`, entry.risk);
      if (!egress) return block('EGRESS_NOT_CONFIGURED', 'egress policy is not configured', entry.risk);
      const r = entry.egress === 'url' ? egress.checkUrl(agent, value) : egress.checkText(agent, value, 'query');
      if (!r.ok) return block(r.code, r.reason, entry.risk);
    }
    if (entry.risk === 'read' || entry.risk === 'egress') return allow(entry.risk);
    // ---- effectful ----
    if (!isMain && !controls?.fresh()) return block('CONTROLS_STALE', 'kill-switch/hold state is stale: effectful tools of new agents are blocked', entry.risk);
    const taskId = params.task_id;
    if (taskId !== undefined && (typeof taskId !== 'string' || !TASK_ID.test(taskId))) return block('BAD_TASK_ID', 'task_id is malformed', entry.risk);
    const hold = controls?.activeHold({ agentId: agent, taskId });
    if (hold) return block('OVERSIGHT_HOLD', 'blocked by oversight hold ' + hold.hold_id + ' (effectful actions only)', entry.risk);
    if (entry.task === 'required' && !taskId) return block('TASK_REQUIRED', `${tool} needs a task_id`, entry.risk);
    if (!taskId && !entry.grant && !entry.budget) return allow(entry.risk);
    return { pending: entry, agent, isMain, taskId, tool, params };
  }

  async function decideAsync(p, signal) {
    if (!cp) return block('CP_NOT_CONFIGURED', 'control plane is not configured', p.pending.risk);
    try {
      let tenantId = null;
      if (p.taskId) {
        const task = await cp.getTask(p.taskId, { signal });
        if (!task || task.task_id !== p.taskId) return block('TASK_NOT_FOUND', 'task not found', p.pending.risk);
        if (task.assignee !== p.agent) return block('TASK_MISMATCH', 'task is not assigned to ' + p.agent, p.pending.risk);
        if (!ACTIVE_TASK_STATES.has(task.state)) return block('TASK_NOT_ACTIVE', 'task is ' + task.state, p.pending.risk);
        tenantId = typeof task.tenant_id === 'string' ? task.tenant_id : null;
        const kill = controls?.isKilled({ agentId: p.agent, tenantId });
        if (kill) return block('KILL_SWITCH', 'stopped by the kill switch (' + kill.scope + ')', p.pending.risk);
        const hold = controls?.activeHold({ agentId: p.agent, tenantId, taskId: p.taskId });
        if (hold) return block('OVERSIGHT_HOLD', 'blocked by oversight hold ' + hold.hold_id + ' (effectful actions only)', p.pending.risk);
      }
      if (p.pending.grant) {
        const g = await cp.checkGrant({ agent_id: p.agent, tenant_id: tenantId, task_id: p.taskId, tool: p.tool }, { signal });
        if (g?.active !== true) return block('NO_GRANT', 'no active grant for ' + p.tool, p.pending.risk);
      }
      if (p.pending.budget) {
        const b = await cp.getBudget(p.agent, { signal });
        if (b?.exceeded === true) {
          if (p.pending.risk === 'cost') return allow(p.pending.risk, { params: { ...p.params, hq_over_budget: true }, note: 'over budget: broker must require approval' });
          return block('BUDGET_EXCEEDED', 'budget cap reached', p.pending.risk);
        }
      }
      return allow(p.pending.risk);
    } catch (e) {
      return block('CP_UNAVAILABLE', 'control plane check failed (' + (e?.code ?? e?.name ?? 'error') + ')', p.pending.risk);
    }
  }

  function record(event, ctx, d, t0) {
    try { log({ evt: 'hq_policy_decision', mode, agent: ctx?.agentId ?? null, tool: event?.toolName, run: ctx?.runId ?? event?.runId ?? null, call: ctx?.toolCallId ?? event?.toolCallId ?? null, action: d.action, code: d.code ?? null, risk: d.risk ?? null, ms: now() - t0 }); } catch { /* never */ }
  }
  function toResult(d) {
    if (mode === 'observe') return undefined;                                  // log only, never block
    if (d.action === 'block') return { block: true, blockReason: `BASHT HQ: ${d.reason} [${d.code}]` };
    return d.params ? { params: d.params } : undefined;
  }

  /**
   * The before_tool_call handler. NOT async: main's native tools return undefined synchronously.
   * Governed tools may return a promise. It never throws (an exception would block the call by host policy); in enforce mode
   * an internal error becomes an explicit block, in observe mode an allow.
   */
  function hook(event, ctx) {
    const t0 = now();
    let d;
    try { d = decideSync(event, ctx); } catch (e) { d = block('HQ_INTERNAL', 'policy error (' + (e?.name ?? 'error') + ')'); }
    if (d.fast) return undefined;
    if (!d.pending) { record(event, ctx, d, t0); return toResult(d); }
    return decideAsync(d, ctx?.abortSignal).catch((e) => block('HQ_INTERNAL', 'policy error (' + (e?.name ?? 'error') + ')')).then((r) => { record(event, ctx, r, t0); return toResult(r); });
  }

  return { hook, decideSync, decideAsync, mode, isEffectful: (risk) => EFFECTFUL.has(risk) };
}
