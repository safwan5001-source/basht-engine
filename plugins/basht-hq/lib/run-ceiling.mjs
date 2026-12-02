// basht-hq — per-run ceiling for the NEW agents (P2-R H2). main is never limited by default (mode `off`: Basht unchanged).
//
// Why: the budget precheck (run-guard.mjs) gates and reserves only at run START. OpenClaw 2026.11.10 has no plugin hook that can block
// a model call in the middle of a run (llm_input is fire-and-forget), so a long tool loop could overshoot the reservation without
// limit until the NEXT run is prechecked. Every extra model call of a run follows a tool result, so the ceiling is enforced where a
// plugin CAN block: before_tool_call. The counts are what the provider reported (llm_output), not estimates. Once a run reaches
// maxModelCalls, or its cumulative input/output tokens reach the caps, every further tool call of that run is blocked with a reason
// that tells the model to stop and report; the run then ends after at most ONE more model call (the final answer). Bounded overshoot:
// one call. Counters are per runId, in memory, bounded, and dropped at agent_end.
// Modes per side: enforce | observe (log only) | off.  Defaults: new agents enforce, main off.

const RE_AGENT = /^[a-z][a-z0-9_-]{1,31}$/;
const n = (v) => (Number.isFinite(v) && v >= 0 ? v : 0);

export const RUN_CEILING_DEFAULTS = Object.freeze({ mode: 'enforce', main: 'off', maxModelCalls: 30, maxInputTokens: 800_000, maxOutputTokens: 60_000, maxRuns: 5_000 });

export function createRunCeiling(opts = {}, { mainAgentId = 'main', log = () => {} } = {}) {
  const o = { ...RUN_CEILING_DEFAULTS, ...(opts && typeof opts === 'object' ? opts : {}) };
  const warnings = [];
  const modeOk = (m) => ['enforce', 'observe', 'off'].includes(m);
  if (!modeOk(o.mode)) { warnings.push('runCeiling.mode is not enforce|observe|off: ENFORCING'); o.mode = 'enforce'; }
  if (!modeOk(o.main)) { warnings.push('runCeiling.main is not enforce|observe|off: off (main unchanged)'); o.main = 'off'; }
  for (const k of ['maxModelCalls', 'maxInputTokens', 'maxOutputTokens']) {
    if (!Number.isFinite(o[k]) || o[k] <= 0) { warnings.push(`runCeiling.${k} must be > 0: using ${RUN_CEILING_DEFAULTS[k]}`); o[k] = RUN_CEILING_DEFAULTS[k]; }
  }
  const runs = new Map();                                    // runId -> { agent, calls, input, output, tripped, logged }
  const modeFor = (agent) => (agent === mainAgentId ? o.main : o.mode);

  function over(r) {
    if (r.calls >= o.maxModelCalls) return 'model calls';
    if (r.input >= o.maxInputTokens) return 'input tokens';
    if (r.output >= o.maxOutputTokens) return 'output tokens';
    return null;
  }

  /** llm_output: provider-reported usage per model attempt. Never throws, never blocks. */
  function onLlmOutput(event, ctx = {}) {
    try {
      const agent = ctx?.agentId; const runId = String(event?.runId ?? ctx?.runId ?? '');
      if (!runId || typeof agent !== 'string' || !RE_AGENT.test(agent) || modeFor(agent) === 'off') return;
      let r = runs.get(runId);
      if (!r) { if (runs.size >= o.maxRuns) runs.delete(runs.keys().next().value); r = { agent, calls: 0, input: 0, output: 0, tripped: null, logged: false }; runs.set(runId, r); }
      const u = event?.usage ?? {};
      r.calls += 1; r.input += n(u.input) + n(u.cacheRead) + n(u.cacheWrite); r.output += n(u.output);
      const why = over(r);
      if (why && !r.logged) {
        r.tripped = why; r.logged = true;
        log({ evt: 'hq_run_ceiling', agent, run: runId, why, calls: r.calls, input_tokens: r.input, output_tokens: r.output, mode: modeFor(agent),
          limits: { calls: o.maxModelCalls, input: o.maxInputTokens, output: o.maxOutputTokens } });
      }
    } catch { /* never */ }
  }

  /** before_tool_call: blocks every further tool call of a run that reached its ceiling (enforce mode only). */
  function beforeToolCall(_event, ctx = {}) {
    const runId = ctx?.runId; if (!runId) return undefined;   // direct /tools/invoke has no run: governed by policy.mjs
    const r = runs.get(String(runId)); if (!r || !r.tripped) return undefined;
    if (modeFor(r.agent) !== 'enforce') return undefined;
    return { block: true, blockReason: `BASHT HQ: this run reached its per-run ceiling (${r.tripped}: ${r.calls} calls, ${r.input} input / ${r.output} output tokens). Do not call more tools: stop now, summarise what was done and what remains, and let the owner or BASHT continue in a new task. [RUN_CEILING]` };
  }

  function onAgentEnd(event, ctx = {}) { try { runs.delete(String(event?.runId ?? ctx?.runId ?? '')); } catch { /* never */ } }

  return { onLlmOutput, beforeToolCall, onAgentEnd, warnings, limits: { ...o }, size: () => runs.size, peek: (id) => runs.get(String(id)) ?? null };
}
