// The HQ agents wrapper against the REAL OpenClaw CLI on a throwaway config (no gateway is started, no network, no secrets).
// Gated: it runs only with OPENCLAW_PACKAGE_ROOT=<dir of an installed `openclaw` package that has dist/entry.js> and Node >= 24.16; otherwise it is skipped.
//   OPENCLAW_PACKAGE_ROOT=/path/to/node_modules/openclaw node --test src/hq-agents.realcli.test.mjs
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { parseConfigGet } from "./agent-admin-tools.js";
import { applyHqAgents } from "./hq-agents.js";

const REPO = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const ROOT = process.env.OPENCLAW_PACKAGE_ROOT, ENTRY = ROOT ? join(ROOT, "dist", "entry.js") : "";
const [maj, min] = process.versions.node.split(".").map(Number); const nodeOk = maj > 24 || (maj === 24 && min >= 16);
const skip = !ROOT ? "OPENCLAW_PACKAGE_ROOT is not set" : !existsSync(ENTRY) ? `no ${ENTRY}` : !nodeOk ? `Node ${process.versions.node} < 24.16` : false;
const PROVIDERS = { ccbridge: { baseUrl: "http://127.0.0.1:28998/v1", api: "openai-completions", apiKey: "${LAB_MOCK_API_TOKEN}", models: [{ id: "cc-sonnet-5-5", name: "cc-sonnet-5-5", contextWindow: 128000 }] }, openai: { baseUrl: "http://127.0.0.1:28998/v1", api: "openai-completions", apiKey: "${LAB_MOCK_API_TOKEN}", models: [{ id: "gpt-6-sol", name: "gpt-6-sol", contextWindow: 128000 }] } };
const TOKEN = "Zk3q9Lm2Xv8Rt5Yw1Nb7Hc4Ps6Dj0Ga";

test("real OpenClaw CLI: provision, idempotent rerun, main still the default agent with the same model and entry, validate 0, no token in the file, REMOVE", { skip, timeout: 900_000 }, async () => {
  const root = mkdtempSync(join(tmpdir(), "hqreal-")), state = join(root, "state"), data = join(root, "data"); mkdirSync(state, { recursive: true }); mkdirSync(data, { recursive: true });
  const cfgPath = join(state, "openclaw.json");
  writeFileSync(cfgPath, JSON.stringify({ agents: { defaults: { model: { primary: "openai/gpt-6-sol" } }, entries: { main: { name: "main", tools: { profile: "coding" } } } }, models: { providers: PROVIDERS } }, null, 2));
  const env = { ...process.env, OPENCLAW_CONFIG_PATH: cfgPath, OPENCLAW_STATE_DIR: state, OPENCLAW_HOME: root, HOME: root, CI: "1" };
  const cli = (args) => { const r = spawnSync(process.execPath, [ENTRY, ...args], { env, encoding: "utf8", timeout: 120_000 }); return { code: r.status ?? 1, output: (r.stdout || "") + (r.stderr || "") }; };
  const warns = []; const log = { info() {}, warn: (_, m) => warns.push(m) };
  const agents = () => { const l = cli(["agents", "list", "--json"]); const p = parseConfigGet(l.code, l.output); assert.equal(p.state, "value", l.output); return p.value; };
  const get = (p) => { const g = cli(["config", "get", p, "--json"]); return g.code === 0 ? parseConfigGet(0, g.output).value : undefined; };
  assert.equal(cli(["config", "validate"]).code, 0, "the throwaway config is valid to begin with");
  const mainBefore = agents().find((a) => a.id === "main"); assert.equal(mainBefore.isDefault, true); const mainToolsBefore = get("agents.entries.main.tools");

  const E1 = { BASHT_HQ_AGENTS: "mizan,mimar", BASHT_HQ_GATEWAY: "TD-A", BASHT_HQ_AGENT_MODEL: "ccbridge/cc-sonnet-5-5", BASHT_HQ_AGENT_FALLBACKS: "openai/gpt-6-sol", BASHT_HQ_HOOKS_TOKEN: TOKEN, PATH: process.env.PATH };
  const r1 = await applyHqAgents(async (a) => cli(a), E1, log, { appDir: REPO, dataDir: data });
  assert.equal(r1.error, undefined, `${r1.error} ${warns.join(" | ")}`); assert.equal(r1.changed, true); assert.deepEqual(r1.written, ["agents.entries.mizan", "agents.entries.mimar", "hooks"]);
  assert.equal(cli(["config", "validate"]).code, 0, "validate exits 0 after provisioning");
  const after = agents(); const mainAfter = after.find((a) => a.id === "main");
  assert.equal(mainAfter.isDefault, true, "main is still the default agent"); assert.equal(mainAfter.model, mainBefore.model, "main's model is unchanged"); assert.deepEqual(get("agents.entries.main.tools"), mainToolsBefore, "main's tools are unchanged");
  assert.deepEqual(after.filter((a) => a.id !== "main").map((a) => [a.id, a.isDefault]).sort(), [["mimar", false], ["mizan", false]]);
  const file = readFileSync(cfgPath, "utf8"); assert.equal(file.includes(TOKEN), false, "the hooks token value is not in the config file"); assert.equal(get("hooks.token") === "${BASHT_HQ_HOOKS_TOKEN}" || get("hooks.token") === "__OPENCLAW_REDACTED__", true);
  assert.deepEqual(get("hooks.allowedAgentIds"), ["mizan", "mimar"]); assert.equal(get("agents.entries.mizan.tools.profile"), "minimal");
  assert.ok(existsSync(join(data, "hq-agents", "mizan", "workspace", "AGENTS.md")), "workspace seeded"); assert.ok(!existsSync(join(data, ".basht-wrapper", "hq-agents.journal.json")), "no journal left");

  const r2 = await applyHqAgents(async (a) => cli(a), E1, log, { appDir: REPO, dataDir: data });
  assert.equal(r2.error, undefined, `${r2.error} ${warns.join(" | ")}`); assert.equal(r2.changed, false, "the second run is idempotent: nothing written"); assert.equal(cli(["config", "validate"]).code, 0);

  const E2 = { BASHT_HQ_AGENTS_REMOVE: "mimar", BASHT_HQ_GATEWAY: "TD-A", BASHT_HQ_HOOKS_TOKEN: TOKEN, PATH: process.env.PATH };
  const r3 = await applyHqAgents(async (a) => cli(a), E2, log, { appDir: REPO, dataDir: data });
  assert.equal(r3.error, undefined, `${r3.error} ${warns.join(" | ")}`); assert.equal(r3.changed, true); assert.equal(cli(["config", "validate"]).code, 0, "validate exits 0 after REMOVE");
  assert.deepEqual(agents().map((a) => a.id).sort(), ["main", "mizan"]); assert.deepEqual(get("hooks.allowedAgentIds"), ["mizan"]); assert.equal(agents().find((a) => a.id === "main").isDefault, true);
  assert.equal(readFileSync(cfgPath, "utf8").includes(TOKEN), false);
});
