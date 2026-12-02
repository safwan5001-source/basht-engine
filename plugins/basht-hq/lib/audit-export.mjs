// basht-hq — after_tool_call audit export (observation only; C7 §3.1 `on after_tool_call: audit`).
//
// Records metadata only: agent, run, tool call, tool, risk, a digest of the params (never the params), outcome and duration.
// `outcome` is ok | error | unknown — per the hook docs an event with neither `result` nor `error` is NOT evidence of success.
// main's native tools are not exported by default (they keep their no-network fast path); hq__/broker__ calls always are.
//
// Sinks (R2.2, R4 §5 / M5):
//   1. the control plane's append-only, hash-chained route POST /internal/v1/hq/gateway/tool-events (R1.1), signed as the gateway
//      principal and asserting the HOST agent. Metadata only (the route has no free-text field). TD-A non-main events carry the host
//      session key so the CP attributes them to the live binding (R1.2 §7.4). Delivery is asynchronous through a BOUNDED queue:
//      retry with exponential backoff on network errors, 5xx and 429; a definite 4xx refusal drops that one event (counted); when
//      the queue is full the OLDEST event is dropped and counted. The tool call is NEVER blocked, delayed or failed by the export.
//   2. the Gateway's structured log (`hq_tool_audit` lines) — ALWAYS written, the fallback when the control plane is down; drops
//      are reported there as `hq_tool_audit_dropped {dropped, rejected}`.
import { createHash } from 'node:crypto';
import { stableJson } from './vendor/hq-effects.mjs';
import { classify, isGoverned } from './risk.mjs';

const digestParams = (p) => { try { return createHash('sha256').update(stableJson(p ?? {})).digest('hex'); } catch { return createHash('sha256').update(JSON.stringify(p ?? {})).digest('hex'); } };
// router.py ToolEventIn grammars: anything that does not fit is left out (an invalid optional field would 422 the whole event)
const RE = { tool: /^[A-Za-z][A-Za-z0-9_.:-]{0,99}$/, risk: /^[a-z][a-z0-9_()-]{0,39}$/, run: /^[A-Za-z0-9][A-Za-z0-9_.:|-]{0,127}$/, session: /^[A-Za-z0-9:_.-]{1,200}$/,
  agent: /^[a-z][a-z0-9_-]{1,31}$/, uuid: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i };
const RETRYABLE = (e) => !e?.status || e.status === 429 || e.status >= 500 || e.code === 'CP_TIMEOUT' || e.code === 'CP_UNREACHABLE';

export function createAuditExporter({ sink = () => {}, cp = null, gateway, mainAgentId = 'main', exportMainNative = false, now = Date.now, log = () => {},
  maxQueue = 1000, baseDelayMs = 250, maxDelayMs = 30_000, setTimer = setTimeout, clearTimer = clearTimeout } = {}) {
  const stats = { sent: 0, failed: 0, cp_sent: 0, cp_retries: 0, cp_rejected: 0, cp_dropped: 0 };
  const queue = []; let running = false; let timer = null; let delay = baseDelayMs; let stopped = false; let reported = { dropped: 0, rejected: 0 };
  const note = () => {
    if (stats.cp_dropped === reported.dropped && stats.cp_rejected === reported.rejected) return;
    try { log({ evt: 'hq_tool_audit_dropped', dropped: stats.cp_dropped - reported.dropped, rejected: stats.cp_rejected - reported.rejected, queued: queue.length }); } catch { /* never */ }
    reported = { dropped: stats.cp_dropped, rejected: stats.cp_rejected };
  };
  function schedule(ms) {
    if (stopped || timer) return;
    timer = setTimer(() => { timer = null; pump(); }, ms); timer?.unref?.();
  }
  async function pump() {
    if (running || stopped || !cp) return;
    running = true;
    try {
      while (queue.length && !stopped) {
        const ev = queue[0];
        try { await cp.appendToolEvent(ev.agent_id, ev); queue.shift(); stats.cp_sent++; delay = baseDelayMs; }
        catch (e) {
          if (RETRYABLE(e)) { stats.cp_retries++; schedule(delay); delay = Math.min(maxDelayMs, delay * 2); note(); return; }
          queue.shift(); stats.cp_rejected++;                       // a definite refusal of THIS event (e.g. 403 session_binding_required)
        }
      }
      note();
    } catch { /* never */ } finally { running = false; }
  }
  function toControlPlane(record, ctx) {
    const agent = record.agent_id;
    if (!cp || typeof agent !== 'string' || !RE.agent.test(agent) || !RE.tool.test(record.tool)) return null;
    if (agent === mainAgentId && !isGoverned(record.tool)) return null;            // the CP accepts only main's governed tools
    const ev = { tool: record.tool, risk: RE.risk.test(record.risk) ? record.risk : 'unclassified', params_digest: record.params_digest, outcome: record.outcome, agent_id: agent };
    if (gateway === 'TD-A' || gateway === 'TD-B') ev.gateway = gateway;
    if (typeof record.run_id === 'string' && RE.run.test(record.run_id)) ev.run_id = record.run_id;
    if (typeof record.tool_call_id === 'string' && RE.run.test(record.tool_call_id)) ev.tool_call_id = record.tool_call_id;
    const sk = ctx?.sessionKey;
    if (typeof sk === 'string' && RE.session.test(sk) && agent !== mainAgentId) ev.session_key = sk;
    else if (record.session_key_digest) ev.session_key_digest = record.session_key_digest;
    if (typeof record.task_id === 'string' && RE.uuid.test(record.task_id)) ev.task_id = record.task_id.toLowerCase();
    if (Number.isSafeInteger(record.duration_ms) && record.duration_ms >= 0 && record.duration_ms <= 86_400_000) ev.duration_ms = record.duration_ms;
    ev.at = record.at;
    return ev;
  }
  function handler(event, ctx = {}) {
    try {
      const agent = ctx?.agentId ?? null; const tool = String(event?.toolName ?? '');
      if ((agent === mainAgentId || agent === null) && !isGoverned(tool) && !exportMainNative) return;
      const outcome = event.error !== undefined ? 'error' : (event.result !== undefined ? 'ok' : 'unknown');
      const record = {
        gateway, at: new Date(now()).toISOString(), agent_id: agent, run_id: event.runId ?? ctx.runId ?? null, tool_call_id: event.toolCallId ?? ctx.toolCallId ?? null,
        session_key_digest: ctx.sessionKey ? createHash('sha256').update(ctx.sessionKey).digest('hex').slice(0, 32) : null,
        tool, risk: classify(tool)?.risk ?? 'unclassified', task_id: typeof event.params?.task_id === 'string' ? event.params.task_id : null,
        params_digest: digestParams(event.params), outcome, duration_ms: Number.isFinite(event.durationMs) ? Math.round(event.durationMs) : null,
      };
      try { sink(record); stats.sent++; } catch { stats.failed++; }               // the log line: always, the fallback
      const ev = toControlPlane(record, ctx);
      if (ev && !stopped) {
        if (queue.length >= maxQueue) { queue.shift(); stats.cp_dropped++; }     // bounded: drop the OLDEST
        queue.push(ev);
        if (!timer) queueMicrotask(() => { pump(); });
      }
    } catch { stats.failed++; }
  }
  return {
    handler, stats,
    queued: () => queue.length,
    /** Best effort, bounded: try to deliver what is queued (gateway_stop). Never throws. */
    async flush({ timeoutMs = 2_000 } = {}) {
      if (timer) { clearTimer(timer); timer = null; }
      const until = now() + timeoutMs;
      while (queue.length && now() < until && !stopped) { const before = queue.length; await pump(); if (queue.length >= before) break; }
      note();
    },
    stop() { stopped = true; if (timer) { clearTimer(timer); timer = null; } note(); },
  };
}
