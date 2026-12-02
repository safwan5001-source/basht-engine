// basht-hq — explicit RISK table (C7 §3.1, revised after C10 #3/#6/#16).
//
// Every hq__* / broker__* tool and every native tool a NEW agent may use is listed. Anything else is "unclassified":
//   * new agents: blocked (deny by default);
//   * main: native tools never reach this table (local fast path); an unclassified hq__/broker__ tool is blocked for main too.
// Fields:
//   risk     read | egress | internal-write | financial | external-effect | cost
//   task     'required' | 'optional' | 'none'   — effectful tools must name a control-plane task (params.task_id)
//   grant    true => an active grant for (agent, tenant, task, tool) is required
//   (budget, kill switch, holds, readiness and tenant access are decided by the control plane's preflight for every effectful tool)
//   allow    optional list of the only agents that may use the tool; deny: agents that may never use it
//   egress   'url' | 'query' — the param that leaves the trust domain (checked by the egress policy + DLP in the hook)
export const RISK_CLASSES = Object.freeze(['read', 'egress', 'internal-write', 'financial', 'external-effect', 'cost']);
export const EFFECTFUL = new Set(['internal-write', 'financial', 'external-effect', 'cost']);

const R = (risk, o = {}) => Object.freeze({ risk, task: 'none', grant: false, ...o });
const NEW_ONLY = ['main'];

export const RISK_TABLE = Object.freeze({
  // ---- native tools available to the new agents (C7 §1.2 alsoAllow) ----
  read: R('read'), memory_search: R('read'), memory_get: R('read'), pdf: R('read'), view_image: R('read'), session_status: R('read'),
  // P2 item 7: inherited skills are read through the scoped skill reader (only that agent's ELIGIBLE skills and their companion files,
  // never MEMORY.md / workspace files); new agents keep `read` denied (R3 §6)
  skills_read: R('read'), skills_search: R('read'),
  // Tool Search controls (OpenClaw tools.toolSearch; lab M6: deferred hq__ tools are reached through them). The catalog is
  // policy-filtered; `dispatch_action` is decided in policy.mjs on its INNER tool (and the host runs this hook again for the final call)
  tool_search: R('read', { control: true }), tool_describe: R('read', { control: true }), dispatch_action: R('read', { control: true }),
  // native web_fetch: DENIED to new agents in policy.mjs (R4 M2: redirects not re-checkable) — kept classified for the decision log
  web_fetch: R('egress', { egress: 'url' }), web_search: R('egress', { egress: 'query' }),

  // ---- control-plane tools ----
  hq__task_read: R('read'), hq__knowledge_search: R('read'), hq__compute: R('read'),
  hq__audit_read: R('read', { allow: ['miyar', 'haseen'] }),
  hq__task_create: R('internal-write', { task: 'optional' }),            // creates the task: CP puts non-main tasks in `proposed`
  hq__task_update: R('internal-write', { task: 'required' }),
  hq__grant_request: R('internal-write', { task: 'required', deny: ['main', 'miyar', 'haseen'] }),   // CP: main grants directly; overseers have no execution powers
  hq__artifact_put: R('internal-write', { task: 'required' }),
  hq__note_put: R('internal-write'),
  hq__knowledge_propose: R('internal-write'),
  hq__escalate: R('internal-write', { task: 'optional' }),
  hq__evidence_request: R('internal-write', { task: 'required', allow: ['miyar'] }),
  hq__oversight_alert: R('internal-write', { allow: ['miyar', 'haseen'] }),
  hq__egress_request: R('internal-write', { task: 'optional', deny: NEW_ONLY }),       // P2: asks the OWNER for a domain (CP pending decision)
  // Phase 3 organisational operation (CP HQ 0010): BASHT delegates (the CP dispatcher wakes the agent after its gates) and reads the
  // board; the assignee reports from its bound session
  hq__task_report: R('internal-write', { task: 'required', deny: NEW_ONLY }),
  hq__task_delegate: R('internal-write', { allow: ['main'] }),
  hq__org_status: R('read', { allow: ['main'] }),

  // ---- broker tools (executed by this plugin, identity attested to the broker) ----
  broker__web_fetch: R('read', { egress: 'url' }), broker__web_fetch_allowlisted: R('read', { egress: 'url' }),
  broker__web_search: R('read', { egress: 'query', deny: NEW_ONLY }),
  // P4 V1 / V3: the deterministic visual gate and attachment staging run in the broker under its identity; never main (DEC-42 is
  // a separate decision for main's delivery path). Staging writes only the broker's sealed store: no external effect, no grant.
  broker__visual_check: R('read', { deny: NEW_ONLY }),
  broker__attachment_stage: R('internal-write', { deny: NEW_ONLY }),                  // P2: DLP on the query here AND at the broker; never main
  'broker__daftra_read*': R('read'), 'broker__daftra_report*': R('read'), broker__daftra_invoice_pdf: R('read'), broker__daftra_status: R('read'),
  'broker__daftra_propose*': R('financial', { task: 'required', grant: true }),
  broker__github_branch_create: R('internal-write', { task: 'required', grant: true, deny: NEW_ONLY }),
  broker__github_commit_files: R('internal-write', { task: 'required', grant: true, deny: NEW_ONLY }),
  broker__github_pr_open: R('external-effect', { task: 'required', grant: true, deny: NEW_ONLY }),
  'broker__github_security_read*': R('read'),
  'broker__media_*': R('cost', { task: 'required', grant: true, deny: NEW_ONLY }),
  'broker__railway_read*': R('read'), broker__openclaw_config_redacted_read: R('read'), broker__ledger_read: R('read'), 'broker__awj_read*': R('read'),
});

const exact = new Map(); const prefixes = [];
for (const [k, v] of Object.entries(RISK_TABLE)) {
  if (!RISK_CLASSES.includes(v.risk)) throw new Error('bad risk class for ' + k);
  if (k.endsWith('*')) prefixes.push([k.slice(0, -1), v]); else exact.set(k, v);
}
prefixes.sort((a, b) => b[0].length - a[0].length);

export const isGoverned = (tool) => /^(hq|broker)__/.test(tool);

/** Classification of a tool name, or null when unclassified. */
export function classify(tool) {
  const t = String(tool ?? '').toLowerCase();
  if (exact.has(t)) return exact.get(t);
  for (const [p, v] of prefixes) if (t.startsWith(p)) return v;
  return null;
}
