// basht-hq — quota sentinel integration (Phase 3, DEC-29 / DEC-24). Availability control, not security: it never blocks BASHT's
// interactive work and fails OPEN when the control plane is unreachable (the budget precheck in run-guard.mjs stays fail-closed).
//
// 1. Signals (all agents, main included — observation only): at agent_end of a FAILED run, the run's error text is redacted
//    (emails, phone numbers, URLs' query strings, long tokens) and cut to 400 chars, then POST /quota/signal. The control plane
//    classifies it: only a usage-window limit ("hit your 5-hour limit · resets …", "Codex usage limit … try again in 3 days")
//    marks a pool exhausted; context overflows, plain 429s and other errors never do. The provider is the one the run's last
//    llm_output reported (bounded map), else the CP infers it from the text.
// 2. Routing (before_agent_run): run kind = task (hook:hq session) | background (cron, internal-session effects such as
//    skill-workshop reviews, dreaming, heartbeat, subagents) | interactive. POST /quota/route -> allow | throttle | defer | deny.
//    - new agents: mode `enforce` (default) blocks on defer/deny with a clear message; throttle is logged.
//    - main interactive: NO network call at all (class C0 is never deferred) — main's interactive path is unchanged.
//    - main background: `observe` (default: route fired in the background and logged, never waited for) | `enforce` (an OWNER
//      DECISION, DEC-23/24: background runs such as skill-workshop reviews yield when the pool is under pressure) | `off`.
const RE_AGENT = /^[a-z][a-z0-9_-]{1,31}$/;
const BACKGROUND = /:(cron|heartbeat|dreaming|subagent|internal-session|isolated)(:|-|_|$)|skill-workshop|memory-core|dream/i;

export function runKindOf(agent, sessionKey) {
  const sk = typeof sessionKey === 'string' ? sessionKey : '';
  if (new RegExp('^agent:' + agent.replace(/[^a-z0-9_-]/g, '') + ':hook:hq:', 'i').test(sk)) return 'task';
  if (BACKGROUND.test(sk)) return 'background';
  return 'interactive';
}

export function redactExcerpt(text, max = 400) {
  return String(text ?? '')
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '<email>')
    .replace(/https?:\/\/[^\s?#]+[?#][^\s]*/g, (u) => u.split(/[?#]/)[0] + '?<q>')
    .replace(/\+?\d[\d\s().-]{7,}\d/g, (m) => (/[a-z]/i.test(m) ? m : '<num>'))
    .replace(/\b[A-Za-z0-9_\-+/=]{32,}\b/g, '<token>')
    .replace(/\s+/g, ' ').trim().slice(0, max);
}

export function createQuotaGuard({ cp = null, mainAgentId = 'main', mode = {}, log = () => {}, maxRuns = 5_000 } = {}) {
  const ok = (m, d) => (['enforce', 'observe', 'off'].includes(m) ? m : d);
  const modes = { newAgents: ok(mode.newAgents, 'enforce'), mainBackground: ok(mode.mainBackground, 'observe'), signals: mode.signals === false ? false : true };
  const providers = new Map();                                        // runId -> provider of its last model call
  const block = (reason, message) => ({ outcome: 'block', reason, message, category: 'quota' });

  function onLlmOutput(event, ctx = {}) {
    try {
      const run = String(event?.runId ?? ctx?.runId ?? ''); const prov = String(event?.provider ?? '').toLowerCase();
      if (!run || !/^[a-z][a-z0-9_.-]{1,31}$/.test(prov)) return;
      if (providers.size >= maxRuns) providers.delete(providers.keys().next().value);
      providers.set(run, prov);
    } catch { /* never */ }
  }

  function onAgentEnd(event, ctx = {}) {
    try {
      const run = String(event?.runId ?? ctx?.runId ?? ''); const provider = providers.get(run) ?? null; providers.delete(run);
      const agent = ctx?.agentId;
      if (!modes.signals || !cp || event?.success !== false || typeof agent !== 'string' || !RE_AGENT.test(agent)) return;
      const excerpt = redactExcerpt(event?.error);
      if (!excerpt) return;
      cp.quotaSignal(agent, { kind: 'error', provider: provider ?? undefined, run_kind: runKindOf(agent, ctx?.sessionKey), excerpt })
        .then((r) => { if (r?.recorded) log({ evt: 'hq_quota_limit', agent, pool: r.pool_id, state: r.state, until: r.exhausted_until ?? null, window: r.window }); })
        .catch((e) => log({ evt: 'hq_quota_signal_failed', agent, code: e?.code ?? 'error' }));
    } catch { /* never */ }
  }

  function hook(_event, ctx = {}) {
    const agent = typeof ctx?.agentId === 'string' ? ctx.agentId : null;
    if (!agent || !cp) return undefined;
    const kind = runKindOf(agent, ctx.sessionKey);
    if (agent === mainAgentId) {
      if (kind !== 'background' || modes.mainBackground === 'off') return undefined;        // C0 interactive: no call, never blocked
      if (modes.mainBackground === 'observe') {
        cp.quotaRoute(agent, { run_kind: kind }).then((d) => log({ evt: 'hq_quota_route', agent, run_kind: kind, mode: 'observe', action: d?.action, pool: d?.pool ?? null, reason: d?.reason }))
          .catch((e) => log({ evt: 'hq_quota_route', agent, run_kind: kind, mode: 'observe', action: 'unavailable', code: e?.code ?? 'error' }));
        return undefined;
      }
      return decide(agent, kind, ctx, true);
    }
    if (modes.newAgents === 'off') return undefined;
    return decide(agent, kind, ctx, false);
  }

  async function decide(agent, kind, ctx, isMain) {
    const enforce = isMain ? modes.mainBackground === 'enforce' : modes.newAgents === 'enforce';
    try {
      const d = await cp.quotaRoute(agent, { run_kind: kind }, { signal: ctx?.abortSignal });
      const action = ['allow', 'throttle', 'defer', 'deny'].includes(d?.action) ? d.action : 'allow';
      if (action !== 'allow') log({ evt: 'hq_quota_route', agent, run_kind: kind, mode: enforce ? 'enforce' : 'observe', action, pool: d?.pool ?? null, reason: d?.reason });
      if (!enforce || action === 'allow' || action === 'throttle') return undefined;
      return block(action === 'deny' ? 'QUOTA_DENIED' : 'QUOTA_DEFERRED',
        `BASHT HQ: ${agent}'s model quota is under pressure (${d?.reason ?? action}), so this ${kind} run was deferred to protect BASHT's service. It can run again when the pool recovers.`);
    } catch (e) {
      log({ evt: 'hq_quota_route', agent, run_kind: kind, action: 'unavailable', code: e?.code ?? 'error', fail: 'open' });
      return undefined;                                                                        // availability control: fail open
    }
  }

  return { hook, onLlmOutput, onAgentEnd, modes, size: () => providers.size };
}
