// basht-hq — after_tool_call audit export (observation only; C7 §3.1 `on after_tool_call: audit`).
//
// Records metadata only: agent, run, tool call, tool, risk, a digest of the params (never the params), outcome and duration.
// `outcome` is ok | error | unknown — per the hook docs an event with neither `result` nor `error` is NOT evidence of success.
// main's native tools are not exported by default (they keep their no-network fast path); hq__/broker__ calls always are.
// Sink: the real control plane exposes NO gateway-callable audit-append route (R1: its hash-chained audit is written by its own
// operations; /audit/* is owner/TD-B read-only), so the default sink is the Gateway's structured log. Never throws.
import { createHash } from 'node:crypto';
import { stableJson } from './vendor/hq-effects.mjs';
import { classify, isGoverned } from './risk.mjs';

const digestParams = (p) => { try { return createHash('sha256').update(stableJson(p ?? {})).digest('hex'); } catch { return createHash('sha256').update(JSON.stringify(p ?? {})).digest('hex'); } };

export function createAuditExporter({ sink = () => {}, gateway, mainAgentId = 'main', exportMainNative = false, now = Date.now } = {}) {
  const stats = { sent: 0, failed: 0 };
  function handler(event, ctx = {}) {
    try {
      const agent = ctx?.agentId ?? null; const tool = String(event?.toolName ?? '');
      if ((agent === mainAgentId || agent === null) && !isGoverned(tool) && !exportMainNative) return;
      const outcome = event.error !== undefined ? 'error' : (event.result !== undefined ? 'ok' : 'unknown');
      sink({
        gateway, at: new Date(now()).toISOString(), agent_id: agent, run_id: event.runId ?? ctx.runId ?? null, tool_call_id: event.toolCallId ?? ctx.toolCallId ?? null,
        session_key_digest: ctx.sessionKey ? createHash('sha256').update(ctx.sessionKey).digest('hex').slice(0, 32) : null,
        tool, risk: classify(tool)?.risk ?? 'unclassified', task_id: typeof event.params?.task_id === 'string' ? event.params.task_id : null,
        params_digest: digestParams(event.params), outcome, duration_ms: Number.isFinite(event.durationMs) ? event.durationMs : null,
      });
      stats.sent++;
    } catch { stats.failed++; }
  }
  return { handler, stats };
}
