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
export const CP_TOOL_NAMES = Object.freeze(CP_TOOLS.map((t) => t.name));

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
}
