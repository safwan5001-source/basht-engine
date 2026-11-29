// basht-hq — `before_agent_run` gate for the NEW agents (P2 items 3 and 9). main is never blocked by it.
//
// 1. Session policy (dreaming / tenant separation, item 3). OpenClaw's memory-core dreaming has NO per-agent scope (verified in
//    2026.11.10: resolveMemoryDreamingWorkspaces() enumerates every configured agent; the config schema has no agent filter). What it
//    mines is each agent's INTERACTIVE session transcripts (+ daily notes). New agents work for a control-plane task only, on the hook
//    session the CP woke them on (`agent:<id>:hook:hq:<id>`, bound to one tenant/task, R2.2 M6). With `newAgentSessions: "hook-only"`
//    (default) any other session of a new agent — an operator chat in the CLI / Control UI / a channel, an isolated cron session — is
//    blocked BEFORE the model reads the prompt; per the hook contract the original user text is not persisted, so no tenant text ever
//    lands in a transcript dreaming could ingest. (Hook sessions themselves are kept out of dreaming by the memory admission policy
//    `memoryPolicy.excludeSessions.hookExternalContentSources: ["webhook"]`, see the P2 report; main has no hook sessions.)
// 2. Budget precheck (item 9). Before a new agent's run, POST /budget/check (control plane). `deny` => blocked (category cost_limit);
//    a control-plane failure => blocked (fail closed) for new agents. main: OBSERVE-ONLY by default — the check is fired in the
//    background and only logged; main's run never waits for it (`budget.main: "observe" | "enforce" | "off"`).
//    Allow decisions are cached `budget.cacheMs` (default 5 s) per agent; deny is never cached as allow.
// Returns undefined (pass) synchronously for main, so main's runs keep their no-network path.
export const HOOK_SESSION_RE = (agent) => new RegExp('^agent:' + agent.replace(/[^a-z0-9_-]/g, '') + ':hook:hq:[a-z0-9][a-z0-9:_.-]{0,150}$', 'i');

export function createRunGuard({ cp = null, mainAgentId = 'main', newAgentSessions = 'hook-only', budget = {}, log = () => {}, now = Date.now, observing = () => false } = {}) {
  const bmode = ['enforce', 'observe', 'off'].includes(budget.mode) ? budget.mode : 'enforce';
  const bmain = ['enforce', 'observe', 'off'].includes(budget.main) ? budget.main : 'observe';
  const cacheMs = Number.isFinite(budget.cacheMs) && budget.cacheMs >= 0 && budget.cacheMs <= 60_000 ? budget.cacheMs : 5_000;
  const cache = new Map();                                                      // agent -> until (allow only)
  const block = (category, reason, message) => ({ outcome: 'block', reason, message, category });

  async function budgetDecision(agent, signal) {
    const c = cache.get(agent); if (c && now() < c) return { decision: 'allow', cached: true };
    if (!cp) { const e = new Error('control plane is not configured'); e.code = 'CP_NOT_CONFIGURED'; throw e; }
    const r = await cp.checkBudget(agent, { signal });
    const decision = r?.decision === 'allow' ? 'allow' : r?.decision === 'deny' ? 'deny' : 'malformed';
    if (decision === 'allow') cache.set(agent, now() + cacheMs); else cache.delete(agent);
    return { decision, alert_level: r?.alert_level };
  }

  function mainObserve(agent) {
    if (bmain === 'off' || !cp) return;
    budgetDecision(agent).then((d) => log({ evt: 'hq_budget_precheck', agent, mode: 'observe', decision: d.decision, alert_level: d.alert_level ?? null }))
      .catch((e) => log({ evt: 'hq_budget_precheck', agent, mode: 'observe', decision: 'unavailable', code: e?.code ?? 'error' }));
  }

  /** The before_agent_run handler. */
  function hook(event, ctx = {}) {
    const agent = typeof ctx?.agentId === 'string' && ctx.agentId ? ctx.agentId : null;
    if (!agent) return undefined;                                               // legacy harness without identity: main's path
    if (agent === mainAgentId) {
      if (bmain === 'enforce') return enforceBudget(agent, ctx, true);
      mainObserve(agent); return undefined;                                     // never waits
    }
    const observe = observing(agent);
    if (newAgentSessions === 'hook-only') {
      const sk = typeof ctx.sessionKey === 'string' ? ctx.sessionKey : '';
      if (!HOOK_SESSION_RE(agent).test(sk)) {
        log({ evt: 'hq_run_blocked', agent, code: 'NOT_A_TASK_SESSION', session_kind: sk.split(':')[2] ?? 'none', mode: observe ? 'observe' : 'enforce' });
        if (!observe) return block('session_policy', 'NOT_A_TASK_SESSION', `BASHT HQ: ${agent} works only on control-plane tasks (the session the control plane opens for a task). Create a task for ${agent} in the BASHT app instead of chatting with it directly.`);
      }
    }
    if (bmode === 'off') return undefined;
    return enforceBudget(agent, ctx, false, observe);
  }

  async function enforceBudget(agent, ctx, isMain, observe = false) {
    try {
      const d = await budgetDecision(agent, ctx?.abortSignal);
      if (d.decision === 'allow') return undefined;
      log({ evt: 'hq_run_blocked', agent, code: d.decision === 'deny' ? 'BUDGET_EXCEEDED' : 'CP_BAD_REPLY', mode: observe || bmode === 'observe' ? 'observe' : 'enforce' });
      if (observe || (!isMain && bmode === 'observe')) return undefined;
      return block('cost_limit', d.decision === 'deny' ? 'BUDGET_EXCEEDED' : 'CP_BAD_REPLY', `BASHT HQ: ${agent} has no budget left for this period, so this run was not started. The owner can raise the budget in the BASHT app.`);
    } catch (e) {
      log({ evt: 'hq_run_blocked', agent, code: 'CP_UNAVAILABLE', detail: e?.code ?? 'error', mode: observe ? 'observe' : 'enforce' });
      if (observe || (!isMain && bmode === 'observe')) return undefined;
      return block('cost_limit', 'CP_UNAVAILABLE', `BASHT HQ: the budget of ${agent} could not be checked (control plane unavailable), so this run was not started (fail closed). Try again shortly.`);
    }
  }

  return { hook, budgetDecision, modes: { newAgentSessions, budget: bmode, main: bmain, cacheMs } };
}
