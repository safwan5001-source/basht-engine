// basht-hq — after_tool_call audit export (observation only; C7 §3.1 `on after_tool_call: CP.audit_append`).
//
// Records metadata only: agent, run, tool call, tool, risk, a digest of the params (never the params), outcome and duration.
// `outcome` is ok | error | unknown — per the hook docs an event with neither `result` nor `error` is NOT evidence of success.
// main's native tools are not exported by default (they keep their no-network fast path); hq__/broker__ calls always are.
// Fire-and-forget with a bounded number of in-flight exports; failures are counted, never thrown.
import { createHash } from 'node:crypto';
import { stableJson } from './vendor/hq-controls.mjs';
import { classify, isGoverned } from './risk.mjs';

export function createAuditExporter({ cp, gatewayId, mainAgentId = 'main', exportMainNative = false, maxInflight = 64, log = () => {}, now = Date.now } = {}) {
  let inflight = 0; const stats = { sent: 0, dropped: 0, failed: 0 };
  function handler(event, ctx = {}) {
    try {
      const agent = ctx.agentId ?? null; const tool = String(event?.toolName ?? '');
      if ((agent === mainAgentId || agent === null) && !isGoverned(tool) && !exportMainNative) return;
      if (!cp) return;
      if (inflight >= maxInflight) { stats.dropped++; return; }
      const outcome = event.error !== undefined ? 'error' : (event.result !== undefined ? 'ok' : 'unknown');
      const record = {
        gateway: gatewayId, at: new Date(now()).toISOString(), agent_id: agent, run_id: event.runId ?? ctx.runId ?? null, tool_call_id: event.toolCallId ?? ctx.toolCallId ?? null,
        session_key_digest: ctx.sessionKey ? createHash('sha256').update(ctx.sessionKey).digest('hex').slice(0, 32) : null,
        tool, risk: classify(tool)?.risk ?? 'unclassified', task_id: typeof event.params?.task_id === 'string' ? event.params.task_id : null,
        params_digest: createHash('sha256').update(stableJson(event.params ?? {})).digest('hex'), outcome, duration_ms: Number.isFinite(event.durationMs) ? event.durationMs : null,
      };
      inflight++;
      cp.appendAudit(record).then(() => { stats.sent++; }, (e) => { stats.failed++; log({ evt: 'hq_audit_export_failed', code: e?.code ?? 'error' }); }).finally(() => { inflight--; });
    } catch { stats.failed++; }
  }
  return { handler, stats };
}
