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
// 2. Budget precheck (item 9, CP Track C usage.py). Before a new agent's run, POST /budget/precheck {agent_id, provider, model,
//    est_input_tokens (prompt + history + system prompt, chars/4), est_output_tokens (budget.estOutputTokens, default 4096)}: the CP
//    answers allow/deny from its price table and RESERVES the estimate (concurrent calls cannot overshoot a cap). `deny` => blocked
//    (category cost_limit); a control-plane failure => blocked (fail closed) for new agents. The reservation is handed to the usage meter
//    (the run's first model call settles it) and released at agent_end when no call used it. OpenClaw has no per-MODEL-CALL gate hook
//    (model_call_started only observes), so later calls of the same run are metered but not prechecked (bounded by the run's limits).
//    main: OBSERVE-ONLY by default — a read-only POST /budget/check fired in the background and only logged; main's run never waits
//    (`budget.main: "observe" | "enforce" | "off"`).
// Returns undefined (pass) synchronously for main, so main's runs keep their no-network path.
export const HOOK_SESSION_RE = (agent) => new RegExp('^agent:' + agent.replace(/[^a-z0-9_-]/g, '') + ':hook:hq:[a-z0-9][a-z0-9:_.-]{0,150}$', 'i');

import { createReservations, providerId, modelId } from './usage-meter.mjs';

const estTokens = (event) => { let n = 0; try { n = String(event?.prompt ?? '').length + String(event?.systemPrompt ?? '').length + JSON.stringify(event?.messages ?? []).length; } catch { n = 0; } return Math.min(99_999_999, Math.ceil(n / 4)); };

export function createRunGuard({ cp = null, bindings = null, requireSessionBinding = true, mainAgentId = 'main', newAgentSessions = 'hook-only', budget = {}, reservations = createReservations(), releaseDelayMs = 5_000, log = () => {}, now = Date.now, observing = () => false } = {}) {
  const bmode = ['enforce', 'observe', 'off'].includes(budget.mode) ? budget.mode : 'enforce';
  const bmain = ['enforce', 'observe', 'off'].includes(budget.main) ? budget.main : 'observe';
  const estOut = Number.isSafeInteger(budget.estOutputTokens) && budget.estOutputTokens > 0 ? budget.estOutputTokens : 4096;
  const block = (category, reason, message) => ({ outcome: 'block', reason, message, category });

  /** new agents: a reserving precheck; main (observe): the read-only /budget/check */
  async function budgetDecision(agent, { event, ctx, reserve = true } = {}) {
    if (!cp) { const e = new Error('control plane is not configured'); e.code = 'CP_NOT_CONFIGURED'; throw e; }
    if (!reserve) {
      const r = await cp.checkBudget(agent, { signal: ctx?.abortSignal });
      return { decision: r?.decision === 'allow' ? 'allow' : r?.decision === 'deny' ? 'deny' : 'malformed', alert_level: r?.alert_level };
    }
    const r = await cp.budgetPrecheck(agent, { provider: providerId(ctx?.modelProviderId), model: modelId(ctx?.modelId), est_input_tokens: estTokens(event), est_output_tokens: estOut }, { signal: ctx?.abortSignal });
    const decision = r?.decision === 'allow' ? 'allow' : r?.decision === 'deny' ? 'deny' : 'malformed';
    if (decision === 'allow' && r.reservation_id && ctx?.runId) reservations.set(ctx.runId, r.reservation_id);
    return { decision, alert_level: r?.alert_level, reasons: Array.isArray(r?.reasons) ? r.reasons.slice(0, 5) : [] };
  }

  function mainObserve(agent, ctx) {
    if (bmain === 'off' || !cp) return;
    budgetDecision(agent, { ctx, reserve: false }).then((d) => log({ evt: 'hq_budget_precheck', agent, mode: 'observe', decision: d.decision, alert_level: d.alert_level ?? null }))
      .catch((e) => log({ evt: 'hq_budget_precheck', agent, mode: 'observe', decision: 'unavailable', code: e?.code ?? 'error' }));
  }

  /** agent_end: a reservation no model call of the run settled stops counting (POST /budget/release). Never throws. */
  // Lab-verified ordering (2026.11.10): agent_end can fire BEFORE the run's llm_output, so the release waits `releaseDelayMs` and only
  // releases a reservation no usage event has taken by then (an unreleased one lapses at the CP's TTL and counts at its estimate).
  function onAgentEnd(event, ctx = {}) {
    const runId = event?.runId ?? ctx?.runId; const agent = ctx?.agentId;
    if (!cp || !agent || !reservations.has(runId)) return;
    const t = setTimeout(() => {
      const rid = reservations.take(runId); if (!rid) return;
      cp.budgetRelease(agent, { reservation_id: rid }).then(() => log({ evt: 'hq_budget_released', agent })).catch((e) => log({ evt: 'hq_budget_release_failed', agent, code: e?.code ?? 'error' }));
    }, releaseDelayMs); t?.unref?.();
  }

  /** The before_agent_run handler. */
  function hook(event, ctx = {}) {
    const agent = typeof ctx?.agentId === 'string' && ctx.agentId ? ctx.agentId : null;
    if (!agent) return undefined;                                               // legacy harness without identity: main's path
    if (agent === mainAgentId) {
      if (bmain === 'enforce') return enforceBudget(agent, ctx, true, false, event);
      mainObserve(agent, ctx); return undefined;                                // never waits
    }
    const observe = observing(agent);
    if (newAgentSessions === 'hook-only') {
      const sk = typeof ctx.sessionKey === 'string' ? ctx.sessionKey : '';
      if (!HOOK_SESSION_RE(agent).test(sk)) {
        log({ evt: 'hq_run_blocked', agent, code: 'NOT_A_TASK_SESSION', session_kind: sk.split(':')[2] ?? 'none', mode: observe ? 'observe' : 'enforce' });
        if (!observe) return block('session_policy', 'NOT_A_TASK_SESSION', `BASHT HQ: ${agent} works only on control-plane tasks (the session the control plane opens for a task). Create a task for ${agent} in the BASHT app instead of chatting with it directly.`);
      } else if (requireSessionBinding && bindings) {
        // the hook session must also be BOUND by the control plane to a live task (E-16): an unbound wake never reaches the model
        return checkBinding(agent, sk, ctx, observe).then((r) => r ?? (bmode === 'off' ? undefined : enforceBudget(agent, ctx, false, observe, event)));
      }
    }
    if (bmode === 'off') return undefined;
    return enforceBudget(agent, ctx, false, observe, event);
  }

  async function checkBinding(agent, sk, ctx, observe) {
    try {
      const b = await bindings.get(agent, sk, { signal: ctx?.abortSignal });
      if (b) return null;
      log({ evt: 'hq_run_blocked', agent, code: 'SESSION_NOT_BOUND', mode: observe ? 'observe' : 'enforce' });
      return observe ? undefined : block('session_policy', 'SESSION_NOT_BOUND', `BASHT HQ: this ${agent} session is not bound to a control-plane task, so the run was not started.`);
    } catch (e) {
      log({ evt: 'hq_run_blocked', agent, code: 'CP_UNAVAILABLE', detail: e?.code ?? 'error', mode: observe ? 'observe' : 'enforce' });
      return observe ? undefined : block('session_policy', 'CP_UNAVAILABLE', `BASHT HQ: the task binding of this ${agent} session could not be checked (control plane unavailable), so the run was not started (fail closed).`);
    }
  }

  async function enforceBudget(agent, ctx, isMain, observe = false, event) {
    try {
      const d = await budgetDecision(agent, { event, ctx, reserve: true });
      if (d.decision === 'allow') return undefined;
      log({ evt: 'hq_run_blocked', agent, code: d.decision === 'deny' ? 'BUDGET_EXCEEDED' : 'CP_BAD_REPLY', reasons: d.reasons, mode: observe || bmode === 'observe' ? 'observe' : 'enforce' });
      if (observe || (!isMain && bmode === 'observe')) return undefined;
      return block('cost_limit', d.decision === 'deny' ? 'BUDGET_EXCEEDED' : 'CP_BAD_REPLY', `BASHT HQ: ${agent} has no budget left for this period, so this run was not started. The owner can raise the budget in the BASHT app.`);
    } catch (e) {
      log({ evt: 'hq_run_blocked', agent, code: 'CP_UNAVAILABLE', detail: e?.code ?? 'error', mode: observe ? 'observe' : 'enforce' });
      if (observe || (!isMain && bmode === 'observe')) return undefined;
      return block('cost_limit', 'CP_UNAVAILABLE', `BASHT HQ: the budget of ${agent} could not be checked (control plane unavailable), so this run was not started (fail closed). Try again shortly.`);
    }
  }

  return { hook, onAgentEnd, budgetDecision, reservations, modes: { newAgentSessions, budget: bmode, main: bmain, estOutputTokens: estOut } };
}
