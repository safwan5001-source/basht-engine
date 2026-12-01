// BASHT HQ — per-agent broker policy (review point 2). INERT unless the HQ router is constructed.
//
// The broker decides what an agent may do from the VERIFIED identity (attestation claims), never from free text in the body.
// Unknown agents are denied everything. `main` keeps exactly the Daftra capabilities it has today through the skill (reads and
// operator-approved proposals) and gets nothing new: no web fetch, no GitHub, no media (C10 #3).
// P2: `web_search` (broker__web_search, hq-search.mjs) for every new agent, never main (main keeps its own native search).
// R2.2 (M2): native `web_fetch` is denied to the new agents by the plugin (it cannot re-check redirects); they fetch through
// broker__web_fetch, whose egress mode is per agent (hq-egress.mjs): R2.3 allowlist mode for every new agent — the `official` list
// for mizan/miyar, the `research` list for rawaj/mimar/ibdaa/haseen; open-with-DLP only as a time-boxed owner decision.
// miyar/haseen are TD-B agents: the TD-A executor broker refuses them (R4 M8) and only a TD-B read-only broker
// (BROKER_HQ_ROLE=td-b-readonly) serves them.
export const BROKER_OPS = Object.freeze({
  web_fetch: 'read', web_search: 'read',
  daftra_get: 'read', daftra_invoice_pdf: 'read', daftra_show: 'read', daftra_status: 'read',
  daftra_propose: 'financial', daftra_propose_duplicate: 'financial',
  // P4 V1 / V3: the deterministic visual gate (read: it judges, it changes nothing outside the broker's sealed store) and attachment
  // staging (internal-write: a sealed copy in the broker's store, never an external send)
  visual_check: 'read', attachment_stage: 'internal-write',
});
export const EFFECTFUL_RISKS = new Set(['financial', 'external-effect', 'internal-write', 'cost']);

const DAFTRA_READ = ['daftra_get', 'daftra_invoice_pdf', 'daftra_show', 'daftra_status'];
export const DEFAULT_AGENT_POLICY = Object.freeze({
  main: [...DAFTRA_READ, 'daftra_propose', 'daftra_propose_duplicate'],
  mizan: ['web_fetch', 'web_search', ...DAFTRA_READ, 'daftra_propose', 'daftra_propose_duplicate', 'attachment_stage'],
  miyar: ['web_fetch', 'web_search', ...DAFTRA_READ],
  haseen: ['web_fetch', 'web_search'], mimar: ['web_fetch', 'web_search', 'visual_check', 'attachment_stage'],
  rawaj: ['web_fetch', 'web_search', 'visual_check', 'attachment_stage'], ibdaa: ['web_fetch', 'web_search', 'visual_check', 'attachment_stage'],
});
// (mizan stages its reports — PDF / CSV — too; main keeps its own delivery path until DEC-42 is decided for it)
export const WEB_FETCH_TOOLS = Object.freeze(['broker__web_fetch', 'broker__web_fetch_allowlisted']);
export const VISUAL_TOOLS = Object.freeze(['broker__visual_check']);
export const STAGE_TOOLS = Object.freeze(['broker__attachment_stage']);

// broker command -> (attested tool name, op)
export const DAFTRA_CMD_TOOLS = Object.freeze({
  get: { tool: 'broker__daftra_read', op: 'daftra_get' },
  invoice_pdf: { tool: 'broker__daftra_invoice_pdf', op: 'daftra_invoice_pdf' },
  show: { tool: 'broker__daftra_status', op: 'daftra_show' },
  status: { tool: 'broker__daftra_status', op: 'daftra_status' },
  propose: { tool: 'broker__daftra_propose', op: 'daftra_propose' },
  propose_duplicate: { tool: 'broker__daftra_propose_duplicate', op: 'daftra_propose_duplicate' },
});

export function createAgentPolicy(policy = DEFAULT_AGENT_POLICY) {
  const table = new Map(Object.entries(policy).map(([a, ops]) => [a, new Set(ops.filter((o) => Object.hasOwn(BROKER_OPS, o)))]));
  return {
    allows: (agentId, op) => Boolean(table.get(agentId)?.has(op)),
    riskOf: (op) => BROKER_OPS[op] ?? null,
    /** The audit/proposal actor: derived from the verified claims only. */
    actorFor: (claims) => `agent:${claims.agent}@${claims.gw}`,
  };
}
