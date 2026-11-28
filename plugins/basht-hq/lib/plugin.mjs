// basht-hq — plugin registration. Pure function of (api, env): no I/O at registration time (register must stay synchronous).
//
// INERT BY CONSTRUCTION: nothing in this repository installs, links or enables this plugin. It only runs if an operator adds it
// (e.g. `openclaw plugins install --link ./plugins/basht-hq --force --accept-capabilities` + `plugins.entries.basht-hq.enabled`),
// and even then it starts in OBSERVE-ONLY mode (decisions are logged, nothing is blocked) unless config.mode is "enforce".
import { readFileSync } from 'node:fs';
import { createPolicy } from './policy.mjs';
import { createAuditExporter } from './audit-export.mjs';
import { registerBrokerTools } from './broker-tools.mjs';
import { createPreflightCache, createBindingCache } from './vendor/hq-preflight.mjs';
import { createControlPlaneClient } from './vendor/hq-cp-client.mjs';
import { createEgressPolicy, DEFAULT_AGENT_ALLOWLISTS } from './vendor/hq-egress.mjs';

export const PLUGIN_ID = 'basht-hq';
export const DEFAULTS = Object.freeze({
  mode: 'observe', mainAgentId: 'main', missingAgentId: 'main-fast-path',
  gateway: 'TD-A',                                   // the control plane's gateway principal (x-hq-gw) and the attestation gateway id
  controlPlaneUrl: null, cpSecretEnv: 'BASHT_HQ_CP_SECRET',          // value = the control plane's HQ_GATEWAY_TDA_SECRET
  defaultTenantId: null, preflightTtlMs: 5_000, cpTimeoutMs: 3_000,
  secretEnv: 'BASHT_HQ_GATEWAY_SECRET',             // broker attestation key (BROKER_HQ_GATEWAY_SECRET_TD_A on the broker)
  brokerUrl: null, brokerTokenEnv: 'DAFTRA_BROKER_TOKEN', allowLoopback: false,
  exportMainNative: false,
  agentAllowlists: {},                                // E-07: { agentId: ["hq__task_read", "broker__daftra_read*", ...] } — every path
  requireSessionBinding: true,                        // E-16: new agents' hq__/broker__ calls (reads included) need a bound session
  egress: { allowlists: null, canaries: [], customerNamesFile: null },
});

export function resolveConfig(raw = {}) {
  const c = { ...DEFAULTS, ...(raw && typeof raw === 'object' ? raw : {}) };
  c.egress = { ...DEFAULTS.egress, ...(raw?.egress ?? {}) };
  if (!['observe', 'enforce'].includes(c.mode)) c.mode = 'observe';                    // anything unexpected => the safe default
  if (!['main-fast-path', 'block'].includes(c.missingAgentId)) c.missingAgentId = 'main-fast-path';
  if (!['TD-A', 'TD-B'].includes(c.gateway)) c.gateway = 'TD-A';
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
  const egress = createEgressPolicy({ allowlists: cfg.egress.allowlists ?? DEFAULT_AGENT_ALLOWLISTS, dlpOptions: { canaries: cfg.egress.canaries ?? [], customerNames, now }, audit: (event, f) => logLine({ evt: event, ...f }) });
  const preflight = createPreflightCache({ cp, ttlMs: cfg.preflightTtlMs, now, log: warn });
  const bindings = createBindingCache({ cp, now });

  const policy = createPolicy({ mode: cfg.mode, mainAgentId: cfg.mainAgentId, missingAgentId: cfg.missingAgentId, defaultTenantId: cfg.defaultTenantId,
    agentAllowlists: cfg.agentAllowlists, requireSessionBinding: cfg.requireSessionBinding !== false, cp, preflight, bindings, egress, log: logLine, now });
  // The control plane has no gateway-callable audit-append route (its audit chain is written by its own operations), so the
  // tool-call export goes to the Gateway log as structured `hq_tool_audit` lines. A sink can be injected when a route exists.
  const exporter = createAuditExporter({ sink: (record) => logLine({ evt: 'hq_tool_audit', ...record }), gateway: cfg.gateway, mainAgentId: cfg.mainAgentId, exportMainNative: cfg.exportMainNative, now });

  // No `matcher`: it only accepts standard tool ids (no wildcards), and governance must cover every hq__/broker__ tool.
  // main's native tools leave the handler synchronously on the first branch.
  api.on('before_tool_call', policy.hook, { priority: 100 });
  api.on('after_tool_call', exporter.handler);
  api.on('gateway_start', () => {});
  api.on('gateway_stop', () => {});
  registerBrokerTools(api, { gatewayId: cfg.gateway, secretEnv: cfg.secretEnv, brokerTokenEnv: cfg.brokerTokenEnv, brokerUrl: cfg.brokerUrl, allowLoopback: cfg.allowLoopback, defaultTenantId: cfg.defaultTenantId, env, fetcher, now });
  logLine({ evt: 'hq_registered', mode: cfg.mode, control_plane: Boolean(cp), broker: Boolean(cfg.brokerUrl) });
  return { cfg, policy, preflight, bindings, exporter, egress, cp };
}
