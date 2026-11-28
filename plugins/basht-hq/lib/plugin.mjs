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
import { registerBrokerTools, PLUGIN_TOOL_NAMES } from './broker-tools.mjs';
import { createPreflightCache, createBindingCache } from './vendor/hq-preflight.mjs';
import { createControlPlaneClient } from './vendor/hq-cp-client.mjs';
import { createEgressPolicy, DEFAULT_AGENT_ALLOWLISTS } from './vendor/hq-egress.mjs';

export const PLUGIN_ID = 'basht-hq';
export { PLUGIN_TOOL_NAMES };
export const DEFAULTS = Object.freeze({
  mode: 'enforce', observeAgents: [], observeUntil: null, mainAgentId: 'main', missingAgentId: 'main-fast-path',
  gateway: 'TD-A',                                   // the control plane's gateway principal (x-hq-gw) and the attestation gateway id
  controlPlaneUrl: null, cpSecretEnv: 'BASHT_HQ_CP_SECRET',          // value = the control plane's HQ_GATEWAY_TDA_SECRET
  defaultTenantId: null, preflightTtlMs: 5_000, cpTimeoutMs: 3_000,
  bindingCacheTtlMs: 10_000,                          // R4 L1: positive binding cache, capped at 10 s and at the binding's expires_at
  auditToControlPlane: true,                          // after_tool_call -> POST /gateway/tool-events (bounded queue; the log line stays)
  secretEnv: 'BASHT_HQ_GATEWAY_SECRET',             // broker attestation key (BROKER_HQ_GATEWAY_SECRET_TD_A on the broker)
  brokerUrl: null, brokerTokenEnv: 'DAFTRA_BROKER_TOKEN', allowLoopback: false,
  exportMainNative: false,
  agentAllowlists: {},                                // E-07: { agentId: ["hq__task_read", "broker__daftra_read*", ...] } — every path
  requireSessionBinding: true,                        // E-16: new agents' hq__/broker__ calls (reads included) need a bound session
  egress: { allowlists: null, agents: {}, canaries: [], customerNamesFile: null },   // R2.3: agents = per-agent mode (open-with-dlp needs `until`)
});

/** Returns the effective config; `c.warnings` lists every value that was replaced by its fail-closed default. */
export function resolveConfig(raw = {}) {
  const c = { ...DEFAULTS, ...(raw && typeof raw === 'object' ? raw : {}) };
  c.egress = { ...DEFAULTS.egress, ...(raw?.egress ?? {}) };
  const warnings = [];
  if (!['observe', 'enforce'].includes(c.mode)) { if (raw?.mode !== undefined) warnings.push('mode is not observe|enforce: ENFORCING'); c.mode = 'enforce'; }   // fail closed (R4 M9)
  if (!Array.isArray(c.observeAgents) || !c.observeAgents.every((a) => typeof a === 'string' && /^[a-z][a-z0-9_-]{1,31}$/.test(a))) { warnings.push('observeAgents is invalid: ignored (enforce)'); c.observeAgents = []; }
  if (c.observeUntil !== null && c.observeUntil !== undefined && !Number.isFinite(Date.parse(c.observeUntil))) { warnings.push('observeUntil is not a date: observe mode ignored'); c.observeUntil = null; if (c.mode === 'observe') c.mode = 'enforce'; }
  if (!['main-fast-path', 'block'].includes(c.missingAgentId)) c.missingAgentId = 'main-fast-path';
  if (!['TD-A', 'TD-B'].includes(c.gateway)) c.gateway = 'TD-A';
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
    try { cp = createControlPlaneClient({ baseUrl: cfg.controlPlaneUrl, gateway: cfg.gateway, secretEnv: cfg.cpSecretEnv, env, fetcher, timeoutMs: cfg.cpTimeoutMs, now }); }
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

  const policy = createPolicy({ mode: cfg.mode, observeAgents: cfg.observeAgents, observeUntil: cfg.observeUntil, mainAgentId: cfg.mainAgentId, missingAgentId: cfg.missingAgentId, defaultTenantId: cfg.defaultTenantId,
    agentAllowlists: cfg.agentAllowlists, requireSessionBinding: cfg.requireSessionBinding !== false, cp, preflight, bindings, egress, log: logLine, now });
  // after_tool_call: the control plane's append-only /gateway/tool-events route (R1.1) through a bounded retry queue, and ALWAYS the
  // Gateway log line as the fallback. The export never blocks or fails a tool call.
  const exporter = createAuditExporter({ sink: (record) => logLine({ evt: 'hq_tool_audit', ...record }), cp: cfg.auditToControlPlane === false ? null : cp, log: warn,
    gateway: cfg.gateway, mainAgentId: cfg.mainAgentId, exportMainNative: cfg.exportMainNative, now });

  // No `matcher`: it only accepts standard tool ids (no wildcards), and governance must cover every hq__/broker__ tool.
  // main's native tools leave the handler synchronously on the first branch.
  api.on('before_tool_call', policy.hook, { priority: 100 });
  api.on('after_tool_call', exporter.handler);
  api.on('gateway_start', () => {});
  api.on('gateway_stop', () => { exporter.flush().catch(() => {}).finally(() => exporter.stop()); });
  registerBrokerTools(api, { gatewayId: cfg.gateway, secretEnv: cfg.secretEnv, brokerTokenEnv: cfg.brokerTokenEnv, brokerUrl: cfg.brokerUrl, allowLoopback: cfg.allowLoopback, defaultTenantId: cfg.defaultTenantId, env, fetcher, now });
  logLine({ evt: 'hq_registered', mode: cfg.mode, observe_agents: cfg.observeAgents, control_plane: Boolean(cp), broker: Boolean(cfg.brokerUrl), tools: PLUGIN_TOOL_NAMES });
  return { cfg, policy, preflight, bindings, exporter, egress, cp };
}
