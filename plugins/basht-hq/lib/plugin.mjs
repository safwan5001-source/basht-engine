// basht-hq — plugin registration. Pure function of (api, env): no I/O at registration time (register must stay synchronous).
//
// INERT BY CONSTRUCTION: nothing in this repository installs, links or enables this plugin. It only runs if an operator adds it
// (e.g. `openclaw plugins install --link ./plugins/basht-hq --force --accept-capabilities` + `plugins.entries.basht-hq.enabled`).
// R4 M9: once enabled it ENFORCES by default; a missing or invalid mode is enforce (fail closed, with a startup warning). Observe-only
// is an explicit choice: `mode: "observe"` (optionally ending at `observeUntil`) or per principal `observeAgents: ["main"]`.
// R4 M7: every tool name it registers (PLUGIN_TOOL_NAMES) must also be in the gateway's `gateway.tools.deny` (exact names).
import { readFileSync } from 'node:fs';
import { createPolicy } from './policy.mjs';
import { createAuditExporter } from './audit-export.mjs';
import { registerBrokerTools, BROKER_TOOL_NAMES } from './broker-tools.mjs';
import { registerCpTools, CP_TOOL_NAMES } from './cp-tools.mjs';
import { createRunGuard } from './run-guard.mjs';
import { createUsageMeter, createReservations } from './usage-meter.mjs';
import { createRunCeiling, RUN_CEILING_DEFAULTS } from './run-ceiling.mjs';
import { createQuotaGuard } from './quota-guard.mjs';
import { createMemoryGuard, newAgentWorkspacesFromConfig } from './memory-guard.mjs';
import { createPreflightCache, createBindingCache } from './vendor/hq-preflight.mjs';
import { createControlPlaneClient } from './vendor/hq-cp-client.mjs';
import { createEgressPolicy, DEFAULT_AGENT_ALLOWLISTS } from './vendor/hq-egress.mjs';

export const PLUGIN_ID = 'basht-hq';
/** Every tool name this plugin registers (exact). R4 M7: each MUST also be listed in `gateway.tools.deny` (globs are ignored there),
 *  so that the operator direct-invoke path stays closed even if the plugin is disabled or only observing. */
export const PLUGIN_TOOL_NAMES = Object.freeze([...BROKER_TOOL_NAMES, ...CP_TOOL_NAMES]);
export const DEFAULTS = Object.freeze({
  mode: 'enforce', observeAgents: [], observeUntil: null, mainAgentId: 'main', missingAgentId: 'main-fast-path',
  gateway: 'TD-A',                                   // the control plane's gateway principal (x-hq-gw) and the attestation gateway id
  controlPlaneUrl: null, cpSecretEnv: 'BASHT_HQ_CP_SECRET',          // value = the control plane's HQ_GATEWAY_TDA_SECRET
  cpAgentSecretEnvPrefix: null,                       // P2-C: e.g. "BASHT_HQ_CP_SECRET_" -> <prefix>MIZAN = the CP's HQ_GATEWAY_TDA_SECRET_MIZAN
  defaultTenantId: null, preflightTtlMs: 5_000, cpTimeoutMs: 3_000,
  bindingCacheTtlMs: 10_000,                          // R4 L1: positive binding cache, capped at 10 s and at the binding's expires_at
  auditToControlPlane: true,                          // after_tool_call -> POST /gateway/tool-events (bounded queue; the log line stays)
  secretEnv: 'BASHT_HQ_GATEWAY_SECRET',             // broker attestation key (BROKER_HQ_GATEWAY_SECRET_TD_A on the broker)
  brokerUrl: null, brokerTokenEnv: 'DAFTRA_BROKER_TOKEN', allowLoopback: false,
  exportMainNative: false,
  agentAllowlists: {},                                // E-07: { agentId: ["hq__task_read", "broker__daftra_read*", ...] } — every path
  requireSessionBinding: true,                        // E-16: new agents' hq__/broker__ calls (reads included) need a bound session
  egress: { allowlists: null, agents: {}, canaries: [], customerNamesFile: null },   // R2.3: agents = per-agent mode (open-with-dlp needs `until`)
  // P2 item 8: native web_search for NEW agents — auto = denied as soon as the broker (and so broker__web_search) is configured
  nativeWebSearch: 'auto',
  // P2 items 3 + 9: before_agent_run for new agents — hook-only sessions (dreaming / tenant separation) and the budget precheck
  runGuard: { newAgentSessions: 'hook-only', budget: { mode: 'enforce', main: 'observe', estOutputTokens: 4096 } },
  // P2 item 9: llm_output -> POST /usage/model-events (provider-reported tokens; main included, advisory, never blocking)
  usageMeter: { enabled: true, includeMain: true },
  // P2-R H2: per-run ceiling (calls / provider-reported tokens) enforced at before_tool_call; main off (Basht unchanged)
  runCeiling: { ...RUN_CEILING_DEFAULTS },
  // Phase 3 DEC-29: quota sentinel signals (all agents, observation) + routing (new agents enforce; main background observe)
  quotaGuard: { enabled: true, newAgents: 'enforce', mainBackground: 'observe', signals: true },
  // P2 item 3: quarantine dreaming / memory artifacts in the NEW agents' workspaces (never main); agents default = config entries
  memoryGuard: { enabled: true, intervalMs: 60_000, agents: null, quarantineDir: null, allowMemoryMd: {} },
});

/** Returns the effective config; `c.warnings` lists every value that was replaced by its fail-closed default. */
export function resolveConfig(raw = {}) {
  const c = { ...DEFAULTS, ...(raw && typeof raw === 'object' ? raw : {}) };
  c.egress = { ...DEFAULTS.egress, ...(raw?.egress ?? {}) };
  c.runGuard = { ...DEFAULTS.runGuard, ...(raw?.runGuard ?? {}), budget: { ...DEFAULTS.runGuard.budget, ...(raw?.runGuard?.budget ?? {}) } };
  c.usageMeter = { ...DEFAULTS.usageMeter, ...(raw?.usageMeter ?? {}) };
  c.runCeiling = { ...DEFAULTS.runCeiling, ...(raw?.runCeiling ?? {}) };
  c.quotaGuard = { ...DEFAULTS.quotaGuard, ...(raw?.quotaGuard ?? {}) };
  c.memoryGuard = { ...DEFAULTS.memoryGuard, ...(raw?.memoryGuard ?? {}) };
  const warnings = [];
  if (!['observe', 'enforce'].includes(c.mode)) { if (raw?.mode !== undefined) warnings.push('mode is not observe|enforce: ENFORCING'); c.mode = 'enforce'; }   // fail closed (R4 M9)
  if (!Array.isArray(c.observeAgents) || !c.observeAgents.every((a) => typeof a === 'string' && /^[a-z][a-z0-9_-]{1,31}$/.test(a))) { warnings.push('observeAgents is invalid: ignored (enforce)'); c.observeAgents = []; }
  if (c.observeUntil !== null && c.observeUntil !== undefined && !Number.isFinite(Date.parse(c.observeUntil))) { warnings.push('observeUntil is not a date: observe mode ignored'); c.observeUntil = null; if (c.mode === 'observe') c.mode = 'enforce'; }
  if (!['main-fast-path', 'block'].includes(c.missingAgentId)) c.missingAgentId = 'main-fast-path';
  if (!['TD-A', 'TD-B'].includes(c.gateway)) c.gateway = 'TD-A';
  if (!['auto', 'deny', 'allow'].includes(c.nativeWebSearch)) { warnings.push('nativeWebSearch is not auto|deny|allow: using auto'); c.nativeWebSearch = 'auto'; }
  if (!['hook-only', 'any'].includes(c.runGuard.newAgentSessions)) { warnings.push('runGuard.newAgentSessions is not hook-only|any: using hook-only'); c.runGuard.newAgentSessions = 'hook-only'; }
  if (c.runGuard.newAgentSessions === 'any') warnings.push('OWNER DECISION runGuard.newAgentSessions=any: new agents accept operator-direct sessions, which dreaming may mine (P2 item 3)');
  if (!Number.isFinite(c.bindingCacheTtlMs) || c.bindingCacheTtlMs < 0 || c.bindingCacheTtlMs > 10_000) { if (raw?.bindingCacheTtlMs !== undefined) warnings.push('bindingCacheTtlMs must be 0..10000: using 10000'); c.bindingCacheTtlMs = 10_000; }
  c.warnings = warnings;
  return c;
}

export function registerBashtHq(api, { env = process.env, fetcher, now = Date.now } = {}) {
  const cfg = resolveConfig(api.pluginConfig ?? {});
  const logLine = (o) => { try { (api.logger?.info ?? console.log).call(api.logger, JSON.stringify({ plugin: PLUGIN_ID, ...o })); } catch { /* never */ } };
  const warn = (o) => { try { (api.logger?.warn ?? console.warn).call(api.logger, JSON.stringify({ plugin: PLUGIN_ID, ...o })); } catch { /* never */ } };

  let cp = null;
  if (cfg.controlPlaneUrl) {
    try { cp = createControlPlaneClient({ baseUrl: cfg.controlPlaneUrl, gateway: cfg.gateway, secretEnv: cfg.cpSecretEnv, agentSecretEnvPrefix: cfg.cpAgentSecretEnvPrefix ?? null, env, fetcher, timeoutMs: cfg.cpTimeoutMs, now }); }
    catch (e) { warn({ evt: 'hq_config_invalid', what: 'control plane', error: e.message }); }
  } else warn({ evt: 'hq_config_incomplete', missing: ['controlPlaneUrl'] });

  let customerNames = [];
  if (cfg.egress.customerNamesFile) { try { customerNames = JSON.parse(readFileSync(cfg.egress.customerNamesFile, 'utf8')).filter((n) => typeof n === 'string'); } catch { warn({ evt: 'hq_config_invalid', what: 'customerNamesFile' }); } }
  const egress = createEgressPolicy({ allowlists: cfg.egress.allowlists ?? DEFAULT_AGENT_ALLOWLISTS, agents: cfg.egress.agents ?? {}, now, dlpOptions: { canaries: cfg.egress.canaries ?? [], customerNames, now }, audit: (event, f) => logLine({ evt: event, ...f }) });
  for (const w of cfg.warnings) warn({ evt: 'hq_config_invalid', what: w });
  for (const w of egress.configWarnings) warn({ evt: 'hq_egress_config', what: w });          // refusals and owner decisions (R2.3)
  if (cfg.mode === 'observe' || cfg.observeAgents.length) warn({ evt: 'hq_observe_only', mode: cfg.mode, observe_agents: cfg.observeAgents, until: cfg.observeUntil ?? 'no end date set' });
  const preflight = createPreflightCache({ cp, ttlMs: cfg.preflightTtlMs, now, log: warn, tenantFor: (agent) => (agent === cfg.mainAgentId ? cfg.defaultTenantId ?? undefined : undefined) });
  const bindings = createBindingCache({ cp, now, ttlMs: cfg.bindingCacheTtlMs });

  const denyNativeWebSearch = cfg.nativeWebSearch === 'deny' || (cfg.nativeWebSearch === 'auto' && Boolean(cfg.brokerUrl));
  const policy = createPolicy({ mode: cfg.mode, observeAgents: cfg.observeAgents, observeUntil: cfg.observeUntil, mainAgentId: cfg.mainAgentId, missingAgentId: cfg.missingAgentId, defaultTenantId: cfg.defaultTenantId,
    agentAllowlists: cfg.agentAllowlists, requireSessionBinding: cfg.requireSessionBinding !== false, denyNativeWebSearch, cp, preflight, bindings, egress, log: logLine, now });
  const reservations = createReservations();
  const runGuard = createRunGuard({ cp, bindings, reservations, requireSessionBinding: cfg.requireSessionBinding !== false, mainAgentId: cfg.mainAgentId, newAgentSessions: cfg.runGuard.newAgentSessions, budget: cfg.runGuard.budget, log: logLine, now, observing: policy.observing });
  const usage = cfg.usageMeter.enabled === false ? null : createUsageMeter({ cp, reservations, mainAgentId: cfg.mainAgentId, includeMain: cfg.usageMeter.includeMain !== false, gateway: cfg.gateway, log: logLine, now });
  const runCeiling = createRunCeiling(cfg.runCeiling, { mainAgentId: cfg.mainAgentId, log: logLine });
  for (const w of runCeiling.warnings) warn({ evt: 'hq_config_invalid', what: w });
  const quotaGuard = cfg.quotaGuard.enabled === false ? null : createQuotaGuard({ cp, mainAgentId: cfg.mainAgentId, mode: cfg.quotaGuard, log: logLine });
  if (cfg.quotaGuard.mainBackground === 'enforce') warn({ evt: 'hq_owner_decision', what: 'quotaGuard.mainBackground=enforce: BASHT background runs (skill-workshop, cron, dreaming) yield under quota pressure (DEC-23/24)' });
  let memoryGuard = null;
  if (cfg.memoryGuard.enabled !== false) {
    const agents = cfg.memoryGuard.agents ?? newAgentWorkspacesFromConfig(api.config, { mainAgentId: cfg.mainAgentId });
    const mainWorkspace = api.config?.agents?.entries?.[cfg.mainAgentId]?.workspace ?? api.config?.agents?.defaults?.workspace ?? null;
    const quarantineDir = cfg.memoryGuard.quarantineDir ?? (env.OPENCLAW_STATE_DIR ? env.OPENCLAW_STATE_DIR.replace(/\/$/, '') + '/basht-hq/memory-quarantine' : null);
    memoryGuard = createMemoryGuard({ agents, mainAgentId: cfg.mainAgentId, mainWorkspace, quarantineDir, intervalMs: cfg.memoryGuard.intervalMs, allowMemoryMd: cfg.memoryGuard.allowMemoryMd ?? {}, log: logLine, now });
    for (const r of memoryGuard.refused) warn({ evt: 'hq_config_invalid', what: 'memoryGuard ' + r.agent + ': ' + r.why });
  }
  // after_tool_call: the control plane's append-only /gateway/tool-events route (R1.1) through a bounded retry queue, and ALWAYS the
  // Gateway log line as the fallback. The export never blocks or fails a tool call.
  const exporter = createAuditExporter({ sink: (record) => logLine({ evt: 'hq_tool_audit', ...record }), cp: cfg.auditToControlPlane === false ? null : cp, log: warn,
    gateway: cfg.gateway, mainAgentId: cfg.mainAgentId, exportMainNative: cfg.exportMainNative, now });

  // No `matcher`: it only accepts standard tool ids (no wildcards), and governance must cover every hq__/broker__ tool.
  // main's native tools leave the handler synchronously on the first branch.
  api.on('before_tool_call', policy.hook, { priority: 100 });
  api.on('before_tool_call', runCeiling.beforeToolCall, { priority: 110 });   // P2-R H2 (runs first: higher priority): runs over their ceiling stop calling tools
  api.on('after_tool_call', exporter.handler);
  api.on('before_agent_run', runGuard.hook, { priority: 100 });
  if (quotaGuard) api.on('before_agent_run', quotaGuard.hook, { priority: 90 });
  if (usage) api.on('llm_output', usage.handler);
  api.on('llm_output', runCeiling.onLlmOutput);
  if (quotaGuard) { api.on('llm_output', quotaGuard.onLlmOutput); api.on('agent_end', quotaGuard.onAgentEnd); }
  api.on('agent_end', runGuard.onAgentEnd);
  api.on('agent_end', runCeiling.onAgentEnd);
  api.on('gateway_start', () => { memoryGuard?.start(); });
  api.on('gateway_stop', () => { memoryGuard?.stop(); usage?.flush().catch(() => {}).finally(() => usage.stop()); exporter.flush().catch(() => {}).finally(() => exporter.stop()); });
  registerBrokerTools(api, { gatewayId: cfg.gateway, secretEnv: cfg.secretEnv, brokerTokenEnv: cfg.brokerTokenEnv, brokerUrl: cfg.brokerUrl, allowLoopback: cfg.allowLoopback, defaultTenantId: cfg.defaultTenantId, env, fetcher, now });
  registerCpTools(api, { cp, egress, mainAgentId: cfg.mainAgentId });
  logLine({ evt: 'hq_registered', mode: cfg.mode, observe_agents: cfg.observeAgents, control_plane: Boolean(cp), broker: Boolean(cfg.brokerUrl), tools: PLUGIN_TOOL_NAMES,
    native_web_search_new_agents: denyNativeWebSearch ? 'denied' : 'allowed-with-dlp', run_guard: runGuard.modes, usage_meter: Boolean(usage), run_ceiling: { mode: runCeiling.limits.mode, main: runCeiling.limits.main }, quota_guard: quotaGuard ? quotaGuard.modes : null, memory_guard: memoryGuard ? memoryGuard.targets.map((t) => t.agent) : null });
  return { cfg, policy, preflight, bindings, exporter, egress, cp, runGuard, usage, runCeiling, quotaGuard, memoryGuard };
}
