// basht-hq — provider-reported model usage -> the control plane (P2 item 9, engine side). Observation only.
//
// Hook: `llm_output` (OpenClaw 2026.11.10, PluginHookLlmOutputEvent): fired per model attempt with { runId, sessionId, provider, model,
// resolvedRef, usage: { input, output, cacheRead, cacheWrite, total } } and ctx { agentId, sessionKey, runId }. The usage numbers are
// what the PROVIDER reported (normalised by the runtime), not an estimate. No prompt or response text is read or sent.
// Each record goes to POST /internal/v1/hq/usage/model-events (gateway principal, asserting the HOST agent; new agents carry the host
// session key so the CP attributes it to the bound tenant/task, R1.2 §7.4). `event_id` = digest of (run, session, attempt n): a retried
// delivery is recorded once. Delivery: bounded queue (default 2000), exponential backoff on network errors / 5xx / 429, a definite 4xx
// drops that record (counted), full queue drops the OLDEST (counted). The model call is never blocked, delayed or failed.
// The Gateway log line `hq_model_usage` is always written (token counts only) as the fallback.
import { createHash } from 'node:crypto';

const RETRYABLE = (e) => !e?.status || e.status === 429 || e.status >= 500 || e.code === 'CP_TIMEOUT' || e.code === 'CP_UNREACHABLE';
const RE = { agent: /^[a-z][a-z0-9_-]{1,31}$/, run: /^[A-Za-z0-9][A-Za-z0-9_.:|-]{0,127}$/, session: /^[A-Za-z0-9:_.-]{1,200}$/, provider: /^[A-Za-z0-9_.:-]{1,64}$/, model: /^[A-Za-z0-9_.:/-]{1,128}$/ };
const count = (v) => (Number.isFinite(v) && v >= 0 ? Math.round(v) : 0);

export function createUsageMeter({ cp = null, mainAgentId = 'main', includeMain = true, gateway = 'TD-A', log = () => {}, now = Date.now,
  maxQueue = 2000, baseDelayMs = 250, maxDelayMs = 30_000, setTimer = setTimeout, clearTimer = clearTimeout } = {}) {
  const stats = { seen: 0, sent: 0, retries: 0, rejected: 0, dropped: 0, skipped: 0 };
  const attempts = new Map();                                                     // run|session -> n (bounded)
  const queue = []; let running = false; let timer = null; let delay = baseDelayMs; let stopped = false; let reported = { dropped: 0, rejected: 0 };
  const note = () => {
    if (stats.dropped === reported.dropped && stats.rejected === reported.rejected) return;
    try { log({ evt: 'hq_model_usage_dropped', dropped: stats.dropped - reported.dropped, rejected: stats.rejected - reported.rejected, queued: queue.length }); } catch { /* never */ }
    reported = { dropped: stats.dropped, rejected: stats.rejected };
  };
  function schedule(ms) { if (stopped || timer) return; timer = setTimer(() => { timer = null; pump(); }, ms); timer?.unref?.(); }
  async function pump() {
    if (running || stopped || !cp) return;
    running = true;
    try {
      while (queue.length && !stopped) {
        const ev = queue[0];
        try { await cp.recordModelUsage(ev.agent_id, ev); queue.shift(); stats.sent++; delay = baseDelayMs; }
        catch (e) { if (RETRYABLE(e)) { stats.retries++; schedule(delay); delay = Math.min(maxDelayMs, delay * 2); note(); return; } queue.shift(); stats.rejected++; }
      }
      note();
    } catch { /* never */ } finally { running = false; }
  }

  function handler(event, ctx = {}) {
    try {
      const agent = typeof ctx?.agentId === 'string' ? ctx.agentId : null;
      if (!agent || !RE.agent.test(agent) || (agent === mainAgentId && !includeMain)) { stats.skipped++; return; }
      const u = event?.usage;
      if (!u || typeof u !== 'object') { stats.skipped++; return; }
      stats.seen++;
      const run = String(event.runId ?? ctx.runId ?? ''); const sid = String(event.sessionId ?? '');
      const k = run + '|' + sid; const n = (attempts.get(k) ?? 0) + 1; attempts.set(k, n);
      if (attempts.size > 10_000) attempts.delete(attempts.keys().next().value);
      const ev = {
        agent_id: agent, event_id: 'u_' + createHash('sha256').update(gateway + '|' + agent + '|' + k + '|' + n).digest('hex').slice(0, 40),
        provider: RE.provider.test(String(event.provider)) ? String(event.provider) : 'unknown',
        model: RE.model.test(String(event.model)) ? String(event.model) : 'unknown',
        tokens_in: count(u.input), tokens_out: count(u.output), tokens_cached: count(u.cacheRead), tokens_cache_write: count(u.cacheWrite),
        at: new Date(now()).toISOString(),
      };
      if (RE.run.test(run)) ev.run_id = run;
      const sk = ctx?.sessionKey;
      if (agent !== mainAgentId && typeof sk === 'string' && RE.session.test(sk)) ev.session_key = sk;
      try { log({ evt: 'hq_model_usage', agent, provider: ev.provider, model: ev.model, tokens_in: ev.tokens_in, tokens_out: ev.tokens_out, tokens_cached: ev.tokens_cached, event_id: ev.event_id }); } catch { /* never */ }
      if (!cp || stopped) return;
      if (queue.length >= maxQueue) { queue.shift(); stats.dropped++; }
      queue.push(ev);
      if (!timer) queueMicrotask(() => { pump(); });
    } catch { stats.skipped++; }
  }
  return {
    handler, stats, queued: () => queue.length,
    async flush({ timeoutMs = 2_000 } = {}) {
      if (timer) { clearTimer(timer); timer = null; }
      const until = now() + timeoutMs;
      while (queue.length && now() < until && !stopped) { const before = queue.length; await pump(); if (queue.length >= before) break; }
      note();
    },
    stop() { stopped = true; if (timer) { clearTimer(timer); timer = null; } note(); },
  };
}
