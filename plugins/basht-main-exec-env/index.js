// basht-main-exec-env OpenClaw plugin entry (plain ESM). INERT unless the owner links it (plugins.load.paths) AND enables it in the config; the image ships it under /app/plugins and
// never touches the config. Only meaningful together with BASHT_MAIN_EXEC_SANDBOX=1 (entrypoint.sh -> scripts/main-exec-sandbox.sh). See docs/HQ-MAIN-EXEC-SANDBOX.md.
import { readFileSync } from 'node:fs';
import { definePluginEntry, buildJsonPluginConfigSchema } from 'openclaw/plugin-sdk/plugin-entry';
import { registerMainExecEnv, PLUGIN_ID } from './lib/exec-env.mjs';

const manifest = JSON.parse(readFileSync(new URL('./openclaw.plugin.json', import.meta.url), 'utf8'));

export default definePluginEntry({
  id: PLUGIN_ID,
  name: 'BASHT main exec environment allowlist',
  description: 'resolve_exec_env: forwards only allowlisted, non-gateway variables to the sandboxed exec of main.',
  configSchema: buildJsonPluginConfigSchema(manifest.configSchema),
  register(api) { registerMainExecEnv(api); },
});
