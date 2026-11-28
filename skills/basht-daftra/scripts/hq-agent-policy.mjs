// BASHT HQ — per-agent broker policy (review point 2). INERT unless the HQ router is constructed.
//
// The broker decides what an agent may do from the VERIFIED identity (attestation claims), never from free text in the body.
// Unknown agents are denied everything. `main` keeps exactly the Daftra capabilities it has today through the skill (reads and
// operator-approved proposals) and gets nothing new: no web fetch, no GitHub, no media (C10 #3).
export const BROKER_OPS = Object.freeze({
  web_fetch: 'read',
  daftra_get: 'read', daftra_invoice_pdf: 'read', daftra_show: 'read', daftra_status: 'read',
  daftra_propose: 'financial', daftra_propose_duplicate: 'financial',
});
export const EFFECTFUL_RISKS = new Set(['financial', 'external-effect', 'internal-write', 'cost']);

const DAFTRA_READ = ['daftra_get', 'daftra_invoice_pdf', 'daftra_show', 'daftra_status'];
export const DEFAULT_AGENT_POLICY = Object.freeze({
  main: [...DAFTRA_READ, 'daftra_propose', 'daftra_propose_duplicate'],
  mizan: ['web_fetch', ...DAFTRA_READ, 'daftra_propose', 'daftra_propose_duplicate'],
  miyar: ['web_fetch', ...DAFTRA_READ],
  haseen: [], mimar: [], rawaj: [], ibdaa: [],
});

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
