// basht-hq — plugin registration. Pure function of (api, env): no I/O at registration time (register must stay synchronous).
//
// INERT BY CONSTRUCTION: nothing in this repository installs, links or enables this plugin. It only runs if an operator adds it
// (e.g. `openclaw plugins install --link ./plugins/basht-hq --force` + `plugins.entries.basht-hq.enabled: true`), and even then
// it starts in OBSERVE-ONLY mode (decisions are logged, nothing is blocked) unless config.mode is "enforce".
import { readFileSync } from 'node:fs';
import { createPolicy } from './policy.mjs';
import { createAuditExporter } from './audit-export.mjs';
import { registerBrokerTools } from './broker-tools.mjs';
import { createControlsCache } from './vendor/hq-controls.mjs';
import { createControlPlaneClient } from './vendor/hq-cp-client.mjs';
import { createEgressPolicy, DEFAULT_AGENT_ALLOWLISTS } from './vendor/hq-egress.mjs';

export const PLUGIN_ID = 'basht-hq';
export const DEFAULTS = Object.freeze({
  mode: 'observe', mainAgentId: 'main', missingAgentId: 'main-fast-path', gatewayId: null, controlPlaneUrl: null,
  secretEnv: 'BASHT_HQ_GATEWAY_SECRET', controlsPublicKeyEnv: 'BASHT_HQ_CONTROLS_PUBLIC_KEY', controlsSecretEnv: 'BASHT_HQ_CONTROLS_SECRET', brokerUrl: null, brokerTokenEnv: 'DAFTRA_BROKER_TOKEN',
  allowLoopback: false, pollIntervalMs: 5_000, staleAfterMs: 15_000, cpTimeoutMs: 3_000, exportMainNative: false,
  egress: { allowlists: null, canaries: [], customerNamesFile: null },
});

export function resolveConfig(raw = {}) {
  const c = { ...DEFAULTS, ...(raw && typeof raw === 'object' ? raw : {}) };
  c.egress = { ...DEFAULTS.egress, ...(raw?.egress ?? {}) };
  if (!['observe', 'enforce'].includes(c.mode)) c.mode = 'observe';                    // anything unexpected => the safe default
  if (!['main-fast-path', 'block'].includes(c.missingAgentId)) c.missingAgentId = 'main-fast-path';
  return c;
}

export function registerBashtHq(api, { env = process.env, fetcher, now = Date.now } = {}) {
  const cfg = resolveConfig(api.pluginConfig ?? {});
  const logLine = (o) => { try { (api.logger?.info ?? console.log).call(api.logger, JSON.stringify({ plugin: PLUGIN_ID, ...o })); } catch { /* never */ } };
  const warn = (o) => { try { (api.logger?.warn ?? console.warn).call(api.logger, JSON.stringify({ plugin: PLUGIN_ID, ...o })); } catch { /* never */ } };

  let cp = null;
  if (cfg.controlPlaneUrl && cfg.gatewayId) {
    try { cp = createControlPlaneClient({ baseUrl: cfg.controlPlaneUrl, gatewayId: cfg.gatewayId, secretEnv: cfg.secretEnv, env, fetcher, timeoutMs: cfg.cpTimeoutMs, now }); }
    catch (e) { warn({ evt: 'hq_config_invalid', what: 'control plane', error: e.message }); }
  } else warn({ evt: 'hq_config_incomplete', missing: [!cfg.controlPlaneUrl && 'controlPlaneUrl', !cfg.gatewayId && 'gatewayId'].filter(Boolean) });

  let customerNames = [];
  if (cfg.egress.customerNamesFile) { try { customerNames = JSON.parse(readFileSync(cfg.egress.customerNamesFile, 'utf8')).filter((n) => typeof n === 'string'); } catch { warn({ evt: 'hq_config_invalid', what: 'customerNamesFile' }); } }
  const egress = createEgressPolicy({ allowlists: cfg.egress.allowlists ?? DEFAULT_AGENT_ALLOWLISTS, dlpOptions: { canaries: cfg.egress.canaries ?? [], customerNames }, audit: (event, f) => logLine({ evt: event, ...f }) });
  // Preferred: the control plane's Ed25519 PUBLIC key (nothing on this host can then mint a snapshot). HMAC fallback: the key
  // sits on the TD-A host where main's exec can read it, so it can forge what THIS cache believes — acceptable only in the lab.
  const pub = env[cfg.controlsPublicKeyEnv];
  const hmac = typeof env[cfg.controlsSecretEnv] === 'string' && env[cfg.controlsSecretEnv].length >= 32 ? env[cfg.controlsSecretEnv] : undefined;
  const controlsSecret = typeof pub === 'string' && pub.includes('-----BEGIN PUBLIC KEY-----') ? pub : hmac;
  if (controlsSecret && controlsSecret === hmac) warn({ evt: 'hq_controls_hmac_fallback', note: 'controls snapshots verified with a shared secret on the agent host; configure an Ed25519 public key' });
  const controls = createControlsCache({ fetchSnapshot: cp ? () => cp.getControls() : undefined, secret: controlsSecret, pollIntervalMs: cfg.pollIntervalMs, staleAfterMs: cfg.staleAfterMs, now, log: warn });
  let started = false; const startPolling = () => { if (!started) { started = true; controls.start(); } };

  const policy = createPolicy({ mode: cfg.mode, mainAgentId: cfg.mainAgentId, missingAgentId: cfg.missingAgentId, cp, controls, egress, log: logLine, now, onGovernedUse: startPolling });
  const exporter = createAuditExporter({ cp, gatewayId: cfg.gatewayId, mainAgentId: cfg.mainAgentId, exportMainNative: cfg.exportMainNative, log: warn, now });

  // No `matcher`: it only accepts standard tool ids (no wildcards), and governance must cover every hq__/broker__ tool.
  // main's native tools leave the handler synchronously on the first branch.
  api.on('before_tool_call', policy.hook, { priority: 100 });
  api.on('after_tool_call', exporter.handler);
  api.on('gateway_start', () => { startPolling(); });
  api.on('gateway_stop', () => { controls.stop(); });
  registerBrokerTools(api, { gatewayId: cfg.gatewayId, secretEnv: cfg.secretEnv, brokerTokenEnv: cfg.brokerTokenEnv, brokerUrl: cfg.brokerUrl, allowLoopback: cfg.allowLoopback, env, fetcher, now });
  logLine({ evt: 'hq_registered', mode: cfg.mode, control_plane: Boolean(cp), broker: Boolean(cfg.brokerUrl) });
  return { cfg, policy, controls, exporter, egress, cp };
}
