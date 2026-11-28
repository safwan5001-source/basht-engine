// basht-hq OpenClaw plugin entry (plain ESM JavaScript; OpenClaw loads built JS entries — see docs/plugins/building-plugins.md).
// The runtime config schema MUST be supplied: definePluginEntry's default (emptyPluginConfigSchema) rejects any non-empty config.
// It is built from the same JSON schema the manifest declares, so install-time and runtime validation cannot disagree.
import { readFileSync } from 'node:fs';
import { definePluginEntry, buildJsonPluginConfigSchema } from 'openclaw/plugin-sdk/plugin-entry';
import { registerBashtHq, PLUGIN_ID } from './lib/plugin.mjs';

const manifest = JSON.parse(readFileSync(new URL('./openclaw.plugin.json', import.meta.url), 'utf8'));

export default definePluginEntry({
  id: PLUGIN_ID,
  name: 'BASHT HQ governance',
  description: 'Tool-call governance, attested broker tools and audit export for BASHT HQ agents (observe-only by default).',
  configSchema: buildJsonPluginConfigSchema(manifest.configSchema),
  register(api) { registerBashtHq(api); },
});
