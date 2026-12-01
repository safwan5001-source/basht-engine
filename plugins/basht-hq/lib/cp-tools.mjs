import { createHash } from 'node:crypto';
// basht-hq — hq__* tools executed BY THE PLUGIN against the control plane (gateway principal; P2).
//
// hq__egress_request: a new agent asks the OWNER for a temporary egress grant on one domain (P2 item 8). The control plane records
// a PENDING owner decision; nothing becomes reachable until the owner approves it (then broker__web_fetch / broker__web_search see it
// through POST /egress/grants/check). The identity is the HOST's (toolContext.agentId + sessionKey), never model text; the CP derives
// tenant/task from the session's live binding (R1.2 §7.4). The domain is validated here first: a registrable public host name, no IP
// literal, no private/internal suffix, no scheme/path — so the request itself cannot smuggle data.
// Registered `optional: true` like every plugin tool: an agent sees it only when an operator allowlists it.
const HOST = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const PRIVATE = /(^|\.)(localhost|local|internal|railway\.internal|home\.arpa|lan|intranet|corp|localdomain|invalid|test|example|onion)$/;
const textResult = (obj) => ({ content: [{ type: 'text', text: JSON.stringify(obj) }], details: obj });

export const CP_TOOLS = Object.freeze([
  {
    name: 'hq__egress_request', label: 'Ask the owner for a web domain',
    description: 'Ask the owner to allow broker__web_fetch to open one more domain for this task (time-boxed). Give the bare domain (e.g. example.com) and why the task needs it. Nothing changes until the owner approves.',
    parameters: { type: 'object', additionalProperties: false, required: ['domain', 'reason'], properties: {
      domain: { type: 'string', description: 'bare domain, e.g. example.com (subdomains included)', maxLength: 253 },
      reason: { type: 'string', description: 'why the task needs it (no customer data)', maxLength: 300 },
      include_subdomains: { type: 'boolean', description: 'also its subdomains (default false)' },
      ttl_hours: { type: 'integer', minimum: 1, maximum: 168, description: 'how long (default 24 h; the owner decides)' },
      task_id: { type: 'string', pattern: '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' },
      tenant_id: { type: 'string', pattern: '^[a-z][a-z0-9-]{1,47}$' },
    } },
  },
]);
// Phase 3 organisational operation. The identity and the task always come from the HOST (toolContext), never from model text.
const UUID = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$';
export const ORG_TOOLS = Object.freeze([
  { name: 'hq__task_update', label: 'Update my task status', who: 'assignee',
    description: 'Update the status of the task you are working on (this session\'s task only): in_progress when you start, blocked if you cannot proceed, escalated if the owner must decide. Use hq__task_report to hand in results.',
    parameters: { type: 'object', additionalProperties: false, required: ['status'], properties: {
      status: { type: 'string', enum: ['in_progress', 'blocked', 'escalated'] }, note: { type: 'string', maxLength: 200 } } } },
  { name: 'hq__task_report', label: 'Hand in my result', who: 'assignee',
    description: 'Hand your result for this session\'s task back to BASHT: a clear summary, references to what you produced (no customer secrets), and the outcome. "completed" sends the task to review.',
    parameters: { type: 'object', additionalProperties: false, required: ['summary', 'outcome'], properties: {
      summary: { type: 'string', maxLength: 8000 }, outcome: { type: 'string', enum: ['completed', 'partial', 'blocked', 'needs_owner'] },
      artifacts: { type: 'array', maxItems: 20, items: { type: 'string', maxLength: 300 } } } } },
  { name: 'hq__task_delegate', label: 'Delegate a task to a specialist', who: 'coordinator',
    description: 'Delegate a task to one specialist (mizan, mimar, rawaj, ibdaa) in one company (tenant) with a written brief. The control plane wakes them after its checks (oversight holds, budget, quota); you review their report and close the task. With kind "audit_request" you ASSIGN an audit / inspection to an oversight agent (miyar: quality / audit, haseen: security); its judgment is independent: only that agent (or the owner) moves or closes it, and you read its report. Ordinary work never goes to miyar / haseen.',
    parameters: { type: 'object', additionalProperties: false, required: ['tenant_id', 'assignee', 'title', 'brief'], properties: {
      kind: { type: 'string', enum: ['work', 'audit_request'] },
      tenant_id: { type: 'string', pattern: '^[a-z][a-z0-9-]{1,47}$' }, assignee: { type: 'string', pattern: '^[a-z][a-z0-9_-]{1,31}$' },
      title: { type: 'string', maxLength: 300 }, brief: { type: 'string', maxLength: 4000 },
      parent_task_id: { type: 'string', pattern: UUID }, idempotency_key: { type: 'string', pattern: '^[A-Za-z0-9_.:-]{8,128}$' } } } },
  { name: 'hq__org_status', label: 'Company status board', who: 'coordinator',
    description: 'The live status of every agent: active / escalated / blocked tasks, holds, quota, readiness, and the escalation queue. Read only.',
    parameters: { type: 'object', additionalProperties: false, properties: {} } },
]);

export function makeOrgTool(def, toolContext, { cp, mainAgentId = 'main' } = {}) {
  return {
    name: def.name, label: def.label, description: def.description, parameters: def.parameters,
    async execute(toolCallId, params = {}) {
      const agentId = toolContext?.agentId; const sessionKey = toolContext?.sessionKey;
      if (!agentId || !toolCallId) return textResult({ ok: false, refused: 'NO_HOST_IDENTITY', error: 'the host did not supply agent / tool-call identity' });
      if (!cp) return textResult({ ok: false, refused: 'NOT_CONFIGURED', error: 'the control plane is not configured' });
      if (def.who === 'coordinator' && agentId !== mainAgentId) return textResult({ ok: false, refused: 'AGENT_NOT_ALLOWED', error: 'only BASHT coordinates' });
      if (def.who === 'assignee' && (agentId === mainAgentId || !sessionKey)) return textResult({ ok: false, refused: 'AGENT_NOT_ALLOWED', error: 'only an assignee in its task session' });
      toolContext.assertInvocationCurrent?.();
      try {
        let r;
        if (def.name === 'hq__task_update') r = await cp.taskTransition(agentId, { session_key: sessionKey, to_state: params.status, note: params.note });
        else if (def.name === 'hq__task_report') r = await cp.taskReport(agentId, { session_key: sessionKey, summary: String(params.summary ?? ''), outcome: params.outcome, artifacts: Array.isArray(params.artifacts) ? params.artifacts.map(String) : [] });
        else if (def.name === 'hq__task_delegate') r = await cp.taskDelegate(agentId, { tenant_id: params.tenant_id, assignee: params.assignee, title: params.title, brief: params.brief, parent_task_id: params.parent_task_id, kind: params.kind,
          // P3-R M6: the key covers the call AND its content, so a replay with a changed brief is a different request (the CP
          // also refuses a reused key with a different brief)
          idempotency_key: params.idempotency_key ?? ('dlg-' + createHash('sha256').update([toolCallId, params.tenant_id, params.assignee, params.title, params.brief].join('\u0000')).digest('hex').slice(0, 40)) });   // (kind is part of the CP's own idempotency comparison)
        else r = await cp.orgStatus(agentId);
        return textResult({ ok: true, result: r });
      } catch (e) { return textResult({ ok: false, refused: 'CP_' + String(e?.code ?? 'error').toUpperCase(), error: 'the control plane refused (' + (e?.code ?? e?.status ?? 'error') + ')' }); }
    },
  };
}
export const CP_TOOL_NAMES = Object.freeze([...CP_TOOLS.map((t) => t.name), ...ORG_TOOLS.map((t) => t.name)]);

export function normaliseDomain(raw) {
  const d = String(raw ?? '').trim().toLowerCase().replace(/\.$/, '').replace(/^\*\./, '');
  if (!HOST.test(d) || PRIVATE.test(d) || /^\d+(\.\d+){3}$/.test(d)) return null;
  return d;
}

export function makeCpTool(def, toolContext, { cp, egress, mainAgentId = 'main' } = {}) {
  return {
    name: def.name, label: def.label, description: def.description, parameters: def.parameters,
    async execute(toolCallId, params) {
      const agentId = toolContext?.agentId; const sessionKey = toolContext?.sessionKey;
      if (!agentId || !toolCallId) return textResult({ ok: false, refused: 'NO_HOST_IDENTITY', error: 'the host did not supply agent / tool-call identity' });
      if (!cp) return textResult({ ok: false, refused: 'NOT_CONFIGURED', error: 'the control plane is not configured' });
      if (agentId === mainAgentId) return textResult({ ok: false, refused: 'AGENT_NOT_ALLOWED', error: 'main is outside the egress policy' });
      const domain = normaliseDomain(params?.domain);
      if (!domain) return textResult({ ok: false, refused: 'BAD_DOMAIN', error: 'give a bare public domain such as example.com' });
      const reason = typeof params?.reason === 'string' ? params.reason.trim().slice(0, 300) : '';
      if (!reason) return textResult({ ok: false, refused: 'BAD_REQUEST', error: 'a reason is required' });
      if (egress) {
        const chk = egress.checkText(agentId, domain + ' ' + reason, 'egress_request');        // the request leaves the trust domain too (to the owner)
        if (!chk.ok) return textResult({ ok: false, refused: chk.code, error: 'the request looks like it carries protected data (' + (chk.kinds ?? []).join(', ') + ')' });
        const already = egress.checkUrl(agentId, 'https://' + domain + '/');
        if (already.ok) return textResult({ ok: true, result: { status: 'already_allowed', domain } });
      }
      toolContext.assertInvocationCurrent?.();
      try {
        const r = await cp.requestEgress(agentId, { domain, reason, include_subdomains: params?.include_subdomains === true ? true : undefined, ttl_seconds: Number.isInteger(params?.ttl_hours) ? params.ttl_hours * 3600 : undefined, session_key: sessionKey || undefined });
        const g = r?.grant ?? {};
        return textResult({ ok: true, result: { status: r?.pre_approved ? 'approved' : (g.status ?? 'pending'), grant_id: g.grant_id ?? null, domain, note: r?.pre_approved ? 'Pre-approved by the owner.' : 'The owner decides; retry broker__web_fetch after approval.' } });
      } catch (e) { return textResult({ ok: false, refused: 'CP_' + String(e?.code ?? 'error').toUpperCase(), error: 'the control plane did not accept the request (' + (e?.code ?? e?.status ?? 'error') + ')' }); }
    },
  };
}

export function registerCpTools(api, cfg) {
  for (const def of CP_TOOLS) api.registerTool((toolContext) => makeCpTool(def, toolContext, cfg), { name: def.name, optional: true, workspaceAccess: false });
  for (const def of ORG_TOOLS) api.registerTool((toolContext) => makeOrgTool(def, toolContext, cfg), { name: def.name, optional: true, workspaceAccess: false });
}
