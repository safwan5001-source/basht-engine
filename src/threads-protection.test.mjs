// The threads readiness gate (owner review #3, item 1): every protection verified on the running gateway, or no threads.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import { test } from "node:test";
import { CHECK_IDS, CODEX_PLUGIN_ID, CODEX_VERIFIED_VERSIONS, GUARD_ID, PROTECTION_RPC, RETRY_CLOSED_MS, THREAD_TOOLS_ID, VERIFY_EVERY_MS, checkCodex, checkPlugin, computerUseEnvName, gatewayEnvNames, isPluginNotFoundAnswer, markPluginNotFound,
  checkToolsDeny, createThreadsProtection, expectedProtection, jsonOf, verifyProtection } from "./threads-protection.js";
import { ALLOWLIST_STAMP, GUARD_PRIORITY, GUARD_RECORD_PRIORITY } from "./plugins/basht-resume-guard.mjs";

const EXP = expectedProtection();
const SECRET = "synthetic-config-token-must-never-show-0123456789";

/** A healthy gateway; each mutate(world) breaks one thing. */
function world() {
  const deny = ["gateway", "openclaw", "plugins"];
  return {
    env: { BASHT_THREADS: "on", BASHT_AGENT_ADMIN_TOOLS: "deny" },
    // the production shape read on 2026-12-01: codex 2026.11.10 installed + enabled, its config without apps / Computer Use
    config: { runtimeConfig: { tools: { deny: [...deny] }, gateway: { auth: { token: SECRET } },
      plugins: { entries: { codex: { enabled: true, config: { sessionCatalog: { enabled: false }, codexDynamicToolsLoading: "searchable", codexDynamicToolsExclude: [] } } } } },
    resolved: { tools: { deny: [...deny] } } },
    live: { [GUARD_ID]: { ok: true, plugin: { id: GUARD_ID, installed: true, enabled: true } }, [THREAD_TOOLS_ID]: { ok: true, plugin: { id: THREAD_TOOLS_ID, installed: true, enabled: true } },
      [CODEX_PLUGIN_ID]: { ok: true, plugin: { id: CODEX_PLUGIN_ID, name: "Codex", version: "2026.11.10", origin: "global", installed: true, enabled: true },
        source: { kind: "npm", spec: "@openclaw/codex@2026.11.10", packageName: "@openclaw/codex" } } },
    runtime: {
      [GUARD_ID]: { plugin: { id: GUARD_ID, enabled: true, status: "loaded", activated: true, source: EXP.guardSource,
        description: `Fresh owner approval … (D-B4-9). allowlist=${EXP.stamp}` },
      typedHooks: [{ name: "before_agent_run", priority: GUARD_PRIORITY }, { name: "before_prompt_build", priority: GUARD_RECORD_PRIORITY }, { name: "before_tool_call", priority: GUARD_PRIORITY }],
      inspectionScope: "cli", gatewayRuntime: { state: "active" } },
      [THREAD_TOOLS_ID]: { plugin: { id: THREAD_TOOLS_ID, enabled: true, status: "loaded", activated: true, source: EXP.threadToolsSource, description: "Narrows…" },
        typedHooks: [{ name: "before_tool_call" }], inspectionScope: "cli", gatewayRuntime: { state: "active" } },
    },
    // `openclaw config get tools.deny --json` (the file, review M1): undefined = unset (exit 1 + the unset message)
    fileDeny: [...deny],
    throws: new Set(), // "config.get" | "inspect:<id>" | "runtime:<id>" | "config-file"
    calls: [],
  };
}
function deps(w) {
  return {
    env: w.env,
    ...(w.dotenvFiles ? { dotenvFiles: w.dotenvFiles } : {}),
    gatewayCall: async (method, params) => {
      w.calls.push(method);
      assert.ok(PROTECTION_RPC.includes(method), `only ${PROTECTION_RPC}`);
      if (method === "config.get") { if (w.throws.has("config.get")) throw new Error("gateway down"); return structuredClone(w.config); }
      if (w.throws.has(`inspect:${params.pluginId}`)) throw new Error("no answer");
      // the wrapper's gateway call rejects a refusal; the gateway's "Plugin \"x\" not found." refusal is marked notFound (server.js)
      if (w.throws.has(`refused:${params.pluginId}`)) throw Object.assign(new Error("gateway call plugins.inspect failed (gateway_request_error)"), { refused: true, notFound: false });
      if (params.pluginId === CODEX_PLUGIN_ID && !w.live[CODEX_PLUGIN_ID]) throw Object.assign(new Error("gateway call plugins.inspect failed (gateway_request_error)"), { refused: true, notFound: true });
      return structuredClone(w.live[params.pluginId] ?? { ok: false, error: { type: "not_found" } });
    },
    runCli: async (args) => {
      w.calls.push(args.join(" "));
      if (args[0] === "config") {
        assert.deepEqual(args, ["config", "get", "tools.deny", "--json"], "the only config read: tools.deny from the file");
        if (w.throws.has("config-file")) throw new Error("spawn failed");
        if (w.fileDeny === "garbage") return { code: 1, output: "Gateway token missing\n" };
        return w.fileDeny === undefined ? { code: 1, output: "Config path is valid but unset: tools.deny. Run …\n" }
          : { code: 0, output: `[warn] x\n${JSON.stringify(w.fileDeny, null, 2)}\n` };
      }
      assert.deepEqual([args[0], args[1], args[3], args[4]], ["plugins", "inspect", "--runtime", "--json"]);
      if (w.throws.has(`runtime:${args[2]}`)) throw new Error("spawn failed");
      const r = w.runtime[args[2]];
      return { code: r ? 0 : 1, output: r ? `[plugins] warning: something\n${JSON.stringify(r, null, 2)}\n` : "not found" };
    },
  };
}
const verdict = (checks) => Object.fromEntries(checks.map((c) => [c.id, c.ok ? "ok" : c.reason]));
const ALL_OK = Object.fromEntries(CHECK_IDS.map((id) => [id, "ok"]));

test("all protections verified: every check ok (and the checks are exactly the five, in order)", async () => {
  const checks = await verifyProtection(deps(world()));
  assert.deepEqual(checks.map((c) => c.id), ["admin_tools_mode", "tools_deny", "resume_guard", "thread_tools", "codex_harness"]);
  assert.deepEqual(verdict(checks), ALL_OK);
  assert.equal(EXP.stamp, ALLOWLIST_STAMP, "the wrapper's expected stamp is the committed allowlist's");
  assert.match(EXP.stamp, /^\d+#[0-9a-f]{12}$/);
});

// Each failure ON ITS OWN closes exactly its check (the others stay ok).
const BREAKS = [
  ["admin_tools_mode", "admin_tools_unset", (w) => { delete w.env.BASHT_AGENT_ADMIN_TOOLS; }],
  ["admin_tools_mode", "admin_tools_allow", (w) => { w.env.BASHT_AGENT_ADMIN_TOOLS = "allow"; }],
  ["admin_tools_mode", "admin_tools_unset", (w) => { w.env.BASHT_AGENT_ADMIN_TOOLS = "Deny"; }],
  ["tools_deny", "deny_missing_runtime", (w) => { w.config.runtimeConfig.tools.deny = ["gateway", "openclaw"]; }],
  ["tools_deny", "deny_missing_runtime", (w) => { delete w.config.runtimeConfig.tools.deny; }],
  ["tools_deny", "deny_missing_file", (w) => { w.config.resolved.tools.deny = ["gateway", "plugins"]; }],
  ["tools_deny", "config_file_unreadable", (w) => { delete w.config.resolved; }],
  ["tools_deny", "config_unreadable", (w) => { delete w.config.runtimeConfig; }, { codex_harness: "codex_config_unreadable" }],
  ["tools_deny", "config_read_failed", (w) => { w.throws.add("config.get"); }, { codex_harness: "config_read_failed" }],
  // review M1: the config FILE read by the CLI (config.get's file view may be cached)
  ["tools_deny", "deny_missing_file", (w) => { w.fileDeny = ["gateway", "openclaw"]; }],
  ["tools_deny", "deny_missing_file", (w) => { w.fileDeny = undefined; }],
  ["tools_deny", "config_file_unreadable", (w) => { w.fileDeny = "garbage"; }],
  ["tools_deny", "config_file_read_failed", (w) => { w.throws.add("config-file"); }],
  ["resume_guard", "guard_live_read_failed", (w) => { w.throws.add(`inspect:${GUARD_ID}`); }],
  ["resume_guard", "guard_live_unreadable", (w) => { delete w.live[GUARD_ID]; }],
  ["resume_guard", "guard_disabled", (w) => { w.live[GUARD_ID].plugin.enabled = false; }],
  ["resume_guard", "guard_not_installed", (w) => { w.live[GUARD_ID].plugin.installed = false; }],
  ["resume_guard", "guard_runtime_read_failed", (w) => { w.throws.add(`runtime:${GUARD_ID}`); }],
  ["resume_guard", "guard_runtime_unreadable", (w) => { delete w.runtime[GUARD_ID]; }],
  ["resume_guard", "guard_disabled", (w) => { w.runtime[GUARD_ID].plugin.enabled = false; }],
  ["resume_guard", "guard_not_loaded", (w) => { w.runtime[GUARD_ID].plugin.status = "error"; }],
  ["resume_guard", "guard_not_loaded", (w) => { w.runtime[GUARD_ID].plugin.activated = false; }],
  ["resume_guard", "guard_source_mismatch", (w) => { w.runtime[GUARD_ID].plugin.source = EXP.threadToolsSource; }],
  ["resume_guard", "guard_hook_missing", (w) => { w.runtime[GUARD_ID].typedHooks = w.runtime[GUARD_ID].typedHooks.filter((h) => h.name !== "before_agent_run"); }],
  ["resume_guard", "guard_hook_missing", (w) => { w.runtime[GUARD_ID].typedHooks = [{ name: "before_agent_run", priority: GUARD_PRIORITY }]; }],
  // D-B4-13: the codex harness only runs before_prompt_build; a guard without it would treat every codex run as unknown
  ["resume_guard", "guard_hook_missing", (w) => { w.runtime[GUARD_ID].typedHooks = w.runtime[GUARD_ID].typedHooks.filter((h) => h.name !== "before_prompt_build"); }],
  ["resume_guard", "guard_hook_priority", (w) => { w.runtime[GUARD_ID].typedHooks.find((h) => h.name === "before_prompt_build").priority = 0; }],
  // PR #63 review M1: each hook's priority, the hook picked by NAME (before_prompt_build at the highest priority: review M4)
  ["resume_guard", "guard_hook_priority", (w) => { w.runtime[GUARD_ID].typedHooks.find((h) => h.name === "before_tool_call").priority = 0; }],
  ["resume_guard", "guard_hook_priority", (w) => { w.runtime[GUARD_ID].typedHooks.find((h) => h.name === "before_agent_run").priority = 0; }],
  ["resume_guard", "guard_hook_priority", (w) => { w.runtime[GUARD_ID].typedHooks.find((h) => h.name === "before_prompt_build").priority = GUARD_PRIORITY; }],
  ["resume_guard", "guard_stamp_missing", (w) => { w.runtime[GUARD_ID].plugin.description = "Fresh owner approval (D-B4-9)."; }],
  ["resume_guard", "guard_stamp_mismatch", (w) => { w.runtime[GUARD_ID].plugin.description = "x allowlist=463#000000000000"; }],
  ["resume_guard", "guard_stamp_mismatch", (w) => { w.runtime[GUARD_ID].plugin.description = "x allowlist=unavailable:malformed"; }],
  ["thread_tools", "thread_tools_live_read_failed", (w) => { w.throws.add(`inspect:${THREAD_TOOLS_ID}`); }],
  ["thread_tools", "thread_tools_disabled", (w) => { w.live[THREAD_TOOLS_ID].plugin.enabled = false; }],
  ["thread_tools", "thread_tools_runtime_read_failed", (w) => { w.throws.add(`runtime:${THREAD_TOOLS_ID}`); }],
  ["thread_tools", "thread_tools_not_loaded", (w) => { w.runtime[THREAD_TOOLS_ID].plugin.status = "disabled"; }],
  ["thread_tools", "thread_tools_hook_missing", (w) => { w.runtime[THREAD_TOOLS_ID].typedHooks = []; }],
  ["thread_tools", "thread_tools_source_mismatch", (w) => { w.runtime[THREAD_TOOLS_ID].plugin.source = "/nonexistent/basht-thread-tools.mjs"; }],
  // review I2: the RUNNING gateway's registry (gatewayRuntime from plugins.list), not only the CLI process's load
  ["resume_guard", "guard_gateway_unavailable", (w) => { w.runtime[GUARD_ID].gatewayRuntime = null; }],
  ["resume_guard", "guard_gateway_unavailable", (w) => { delete w.runtime[GUARD_ID].gatewayRuntime; }],
  ["resume_guard", "guard_gateway_inactive", (w) => { w.runtime[GUARD_ID].gatewayRuntime = { state: "unloaded" }; }],
  ["resume_guard", "guard_gateway_inactive", (w) => { w.runtime[GUARD_ID].gatewayRuntime = { state: "service-failed", error: "x" }; }],
  ["thread_tools", "thread_tools_gateway_inactive", (w) => { w.runtime[THREAD_TOOLS_ID].gatewayRuntime = { state: "disabled" }; }],
  ["thread_tools", "thread_tools_gateway_unavailable", (w) => { w.runtime[THREAD_TOOLS_ID].gatewayRuntime = "active"; }],
  // PR #63 review I1: the codex harness (no tools.deny-proof native surface in a codex version nobody verified)
  ["codex_harness", "codex_version_unverified", (w) => { w.live[CODEX_PLUGIN_ID].plugin.version = "2026.11.12"; }],
  ["codex_harness", "codex_version_unverified", (w) => { delete w.live[CODEX_PLUGIN_ID].plugin.version; }],
  ["codex_harness", "codex_version_unverified", (w) => { w.live[CODEX_PLUGIN_ID].plugin.version = " 2026.11.10"; }],
  // `enabled` missing is not "disabled" (only an explicit false is): the version is still checked
  ["codex_harness", "codex_version_unverified", (w) => { delete w.live[CODEX_PLUGIN_ID].plugin.enabled; w.live[CODEX_PLUGIN_ID].plugin.version = "2026.11.12"; }],
  ["codex_harness", "codex_read_failed", (w) => { w.throws.add(`inspect:${CODEX_PLUGIN_ID}`); }],
  ["codex_harness", "codex_read_failed", (w) => { w.throws.add(`refused:${CODEX_PLUGIN_ID}`); }],
  ["codex_harness", "codex_live_unreadable", (w) => { w.live[CODEX_PLUGIN_ID] = { ok: true }; }],
  ["codex_harness", "codex_live_unreadable", (w) => { w.live[CODEX_PLUGIN_ID] = { ok: false, error: { type: "x" } }; }],
  ["codex_harness", "codex_apps_enabled", (w) => { w.config.runtimeConfig.plugins.entries.codex.config.codexPlugins = { enabled: true }; }],
  ["codex_harness", "codex_computer_use_enabled", (w) => { w.config.runtimeConfig.plugins.entries.codex.config.computerUse = { enabled: true }; }],
  // PR #63 review N3: the answer must be about the codex plugin from the @openclaw/codex package
  ["codex_harness", "codex_identity_mismatch", (w) => { w.live[CODEX_PLUGIN_ID].plugin.id = "something-else"; }],
  ["codex_harness", "codex_identity_mismatch", (w) => { delete w.live[CODEX_PLUGIN_ID].plugin.id; }],
  ["codex_harness", "codex_source_unverified", (w) => { w.live[CODEX_PLUGIN_ID].source.packageName = "@evil/codex"; }],
  ["codex_harness", "codex_source_unverified", (w) => { delete w.live[CODEX_PLUGIN_ID].source; }],
  ["codex_harness", "codex_source_unverified", (w) => { w.live[CODEX_PLUGIN_ID].source = { kind: "path" }; }],
  // PR #63 review N2: Computer Use on as the codex resolver turns it on (implied by its other keys, or by the gateway's env)
  ...["autoInstall", "marketplaceSource", "marketplacePath", "marketplaceName", "pluginName", "mcpServerName"].map((k) =>
    ["codex_harness", "codex_computer_use_enabled", (w) => { w.config.runtimeConfig.plugins.entries.codex.config.computerUse = { [k]: k === "autoInstall" ? true : "x" }; }]),
  ["codex_harness", "codex_computer_use_enabled", (w) => { w.config.runtimeConfig.plugins.entries.codex.config.computerUse = { enabled: "yes" }; }],
  ["codex_harness", "codex_computer_use_enabled", (w) => { w.config.runtimeConfig.plugins.entries.codex.config.computerUse = true; }],
  ["codex_harness", "codex_computer_use_enabled", (w) => { w.env.OPENCLAW_CODEX_COMPUTER_USE = "1"; }],
  ["codex_harness", "codex_computer_use_enabled", (w) => { w.env.OPENCLAW_CODEX_COMPUTER_USE = "false"; }], // any value: fail closed
  ...["autoInstall", "marketplaceSource", "marketplacePath", "marketplaceName", "pluginName", "mcpServerName"].map((k) =>
    ["codex_harness", "codex_computer_use_enabled", (w) => { w.env[computerUseEnvName(k)] = "x"; }]),
  ["codex_harness", "codex_computer_use_enabled", (w) => { w.config.runtimeConfig.env = { vars: { OPENCLAW_CODEX_COMPUTER_USE_PLUGIN_NAME: "x" } }; }],
  ["codex_harness", "codex_computer_use_enabled", (w) => { w.config.runtimeConfig.env = { openclaw_codex_computer_use: "true" }; }],
  ["codex_harness", "codex_computer_use_enabled", (w) => { w.dotenvFiles = [DOTENV("export OPENCLAW_CODEX_COMPUTER_USE_AUTO_INSTALL=1\n")]; }],
  ["codex_harness", "codex_env_unreadable", (w) => { w.dotenvFiles = [os.tmpdir()]; }],
];
// review I4: without the admin-tools deny nothing else is read (closed anyway): the other checks say "not_checked", no CLI ran
const NOT_CHECKED = Object.fromEntries(CHECK_IDS.map((id) => [id, "not_checked"]));
for (const [id, reason, mutate, also = {}] of BREAKS) {
  test(`one failure alone: ${id} -> ${reason}; the gate stays closed, the other checks ok`, async () => {
    const w = world(); mutate(w);
    const checks = await verifyProtection(deps(w));
    if (id === "admin_tools_mode") { assert.deepEqual(verdict(checks), { ...NOT_CHECKED, [id]: reason }); assert.deepEqual(w.calls, [], "no read at all"); }
    else assert.deepEqual(verdict(checks), { ...ALL_OK, ...also, [id]: reason });
    const g = createThreadsProtection({ enabled: true, ...deps(w), setTimer: () => null, clearTimer: () => {} });
    await g.kick();
    assert.equal(g.isOpen(), false);
    assert.equal(g.reason(), `${id}:${reason}`);
    assert.equal(g.status().state, "failed");
  });
}

test("a stamp both sides call 'unavailable' never verifies (a guard without its allowlist is not a protection)", () => {
  const w = world();
  w.runtime[GUARD_ID].plugin.description = "x allowlist=unavailable:malformed";
  const r = checkPlugin("guard", w.live[GUARD_ID], w.runtime[GUARD_ID], { stamp: "unavailable:malformed" });
  assert.deepEqual(r, { ok: false, reason: "guard_stamp_mismatch" });
});

test("tools.deny: '*' or group:automation cover the three (deny wins), case-insensitive; both runtime and file are needed", () => {
  for (const deny of [["*"], ["group:automation"], ["Gateway", "OPENCLAW", "plugins", "exec"]]) {
    assert.deepEqual(checkToolsDeny({ runtimeConfig: { tools: { deny } }, resolved: { tools: { deny } } }), { ok: true, reason: null });
  }
  assert.equal(checkToolsDeny({ runtimeConfig: { tools: { deny: ["*"] } }, resolved: { tools: {} } }).reason, "deny_missing_file");
  assert.equal(checkToolsDeny(null).reason, "config_unreadable");
});

test("jsonOf: the JSON object around warning lines; garbage -> null", () => {
  assert.deepEqual(jsonOf("warn: x\n{\"a\":1}\ntrailer"), { a: 1 });
  assert.equal(jsonOf("no json"), null);
  assert.equal(jsonOf("{ broken"), null);
  assert.equal(jsonOf("[1,2]"), null);
});

test("the verifier throwing (or answering garbage) closes the gate with verify_failed; it never throws itself", async () => {
  for (const verify of [async () => { throw new Error("boom"); }, async () => null, async () => [{ id: "admin_tools_mode", ok: true }],
    async () => CHECK_IDS.map((id) => ({ id: id === "tools_deny" ? "x" : id, ok: true }))]) {
    const g = createThreadsProtection({ enabled: true, env: {}, verify, setTimer: () => null, clearTimer: () => {} });
    await g.kick();
    assert.equal(g.isOpen(), false);
    assert.ok(g.status().checks.every((c) => !c.ok && c.reason === "verify_failed"));
  }
});

test("recovery and drift: closed -> fixed -> open (logged) -> broken -> closed (warn DRIFT); no restart of anything", async () => {
  const w = world(); w.live[GUARD_ID].plugin.enabled = false;
  const logs = [];
  const log = { info: (t, m) => logs.push(["info", m]), warn: (t, m) => logs.push(["warn", m]) };
  const g = createThreadsProtection({ enabled: true, ...deps(w), log, setTimer: () => null, clearTimer: () => {} });
  assert.equal(g.isOpen(), false); assert.equal(g.status().state, "pending"); assert.equal(g.reason(), "not_verified_yet");
  await g.kick("boot");
  assert.equal(g.isOpen(), false);
  w.live[GUARD_ID].plugin.enabled = true;
  await g.kick("restart");
  assert.equal(g.isOpen(), true); assert.equal(g.reason(), null);
  assert.match(logs.at(-1)[1], /verified \(restart\)/);
  w.config.runtimeConfig.tools.deny = [];
  await g.kick("periodic");
  assert.equal(g.isOpen(), false);
  assert.equal(logs.at(-1)[0], "warn"); assert.match(logs.at(-1)[1], /DRIFT \(periodic\): tools_deny:deny_missing_runtime/);
});

test("invalidate (the gateway exited): closed at once; a pass that started before it cannot reopen the gate", async () => {
  const w = world();
  let release;
  const d = deps(w);
  let held = 0;
  const slow = { ...d, gatewayCall: async (m, p) => { if (m === "config.get" && held++ === 0) await new Promise((r) => { release = r; }); return d.gatewayCall(m, p); } };
  const g = createThreadsProtection({ enabled: true, ...d, setTimer: () => null, clearTimer: () => {} });
  await g.kick(); assert.equal(g.isOpen(), true);
  g.invalidate("gateway_exit");
  assert.equal(g.isOpen(), false); assert.equal(g.reason(), "gateway_exit");
  const g2 = createThreadsProtection({ enabled: true, ...slow, setTimer: () => null, clearTimer: () => {} });
  const p = g2.kick();
  await new Promise((r) => setImmediate(r));
  g2.invalidate("gateway_exit");
  release(); await p;
  assert.equal(g2.isOpen(), false, "the stale pass is dropped");
  assert.equal(g2.reason(), "gateway_exit");
  await g2.kick("restart");
  assert.equal(g2.isOpen(), true);
});

test("periodic: every 5 min while open, every minute while closed; start() verifies at once; stop() clears", async () => {
  const w = world();
  const timers = [];
  const g = createThreadsProtection({ enabled: true, ...deps(w), setTimer: (fn, ms) => { const t = { fn, ms }; timers.push(t); return t; }, clearTimer: (t) => { t.cleared = true; } });
  g.start();
  await new Promise((r) => setImmediate(r)); await new Promise((r) => setImmediate(r));
  assert.equal(g.isOpen(), true);
  assert.equal(timers.at(-1).ms, VERIFY_EVERY_MS);
  assert.equal(VERIFY_EVERY_MS, 300_000);
  w.runtime[THREAD_TOOLS_ID].typedHooks = [];
  await timers.at(-1).fn();
  await new Promise((r) => setImmediate(r));
  assert.equal(g.isOpen(), false);
  assert.equal(timers.at(-1).ms, RETRY_CLOSED_MS);
  g.stop();
  assert.equal(timers.at(-1).cleared, true);
});

test("flag off: state off, never verifies, never calls the gateway or the CLI", async () => {
  const w = world();
  const g = createThreadsProtection({ enabled: false, ...deps(w), setTimer: () => { throw new Error("no timer"); } });
  g.start(); await g.kick(); g.invalidate();
  assert.equal(g.isOpen(), false); assert.equal(g.status().state, "off");
  assert.deepEqual(w.calls, []);
});

test("/status view: ids and reason codes only (no config value, no token, no path, no error text)", async () => {
  const w = world(); w.runtime[GUARD_ID].plugin.source = "/secret/path/elsewhere.mjs";
  const g = createThreadsProtection({ enabled: true, ...deps(w), setTimer: () => null, clearTimer: () => {} });
  await g.kick();
  const s = JSON.stringify(g.status());
  for (const bad of [SECRET, "/secret", EXP.guardSource, "gateway down", "allowlist="]) assert.ok(!s.includes(bad), bad);
  assert.deepEqual(Object.keys(g.status()).sort(), ["changedAt", "checkedAt", "checks", "everyMs", "reason", "state", "verified"]);
  for (const c of g.status().checks) assert.match(String(c.reason ?? "ok"), /^[a-z_:]{1,64}$/);
});

test("wiring (server.js): gate created only with the flag on AND the bridge, passed to the bridge, verified after every gateway start, closed on exit/restart", async () => {
  const src = (await import("node:fs")).readFileSync(new URL("./server.js", import.meta.url), "utf8");
  // review I4: the bridge's own token test (MIN_TOKEN_LENGTH), and the gate dropped when the bridge was not created
  assert.match(src, /import \{ MIN_TOKEN_LENGTH as APP_MIN_TOKEN_LENGTH, createAppBridge/);
  assert.match(src, /const appTokenOk = String\(process\.env\.BASHT_APP_TOKEN \?\? ""\)\.trim\(\)\.length >= APP_MIN_TOKEN_LENGTH;/);
  assert.match(src, /const threadsGateCandidate = BASHT_THREADS_ON && appTokenOk \? createThreadsProtection\(\{/);
  assert.match(src, /const threadsGate = appBridge \? threadsGateCandidate : null;/);
  assert.match(src, /gatewayCall: \(method, params\) => \(PROTECTION_RPC\.includes\(method\) \? appBridgeCliCall\(method, params\) : Promise\.reject/);
  assert.match(src, /createAppBridge\(\{[\s\S]{0,400}\n  threadsGate: threadsGateCandidate,\n/);
  const ready = src.indexOf("const ready = await waitForGatewayReady({ timeoutMs: 60_000 });");
  const startAt = src.indexOf('void threadsGate?.start("gateway_start");');
  assert.ok(ready > 0 && startAt > ready && startAt - ready < 700, "start/kick right after the gateway is ready (boot, restart, auto-restart)");
  assert.match(src, /if \(wasCurrentProcess\) threadsGate\?\.invalidate\("gateway_exit"\);/);
  assert.match(src, /async function restartGateway\(\) \{\n  threadsGate\?\.invalidate\("gateway_restart"\);/);
  // review I3: OpenClaw restarting itself, an in-process restart or reload, a config or plugin change: re-verified (or closed) at once
  assert.match(src, /assuming OpenClaw restarted itself`,\n {10}\);\n {10}gatewayRestartCount = 0;\n(?: *\/\/[^\n]*\n)* *void threadsGate\?\.kick\("gateway_self_restart"\);/);
  assert.match(src, /const onGatewayChange = \(what\) => \(what === "down" \? threadsGate\?\.invalidate\("gateway_link_down"\) : threadsGate\?\.nudge\(/);
  assert.match(src, /gatewayLink = pendingLink; if \(threadsGate\) gatewayLink\.watch\(onGatewayChange\); gatewayLink\.start\(\);/);
  assert.match(src, /gatewayWriteLink = pendingWriteLink; if \(threadsGate\) gatewayWriteLink\.watch\(onGatewayChange\); gatewayWriteLink\.start\(\);/);
  assert.deepEqual([...PROTECTION_RPC], ["config.get", "plugins.inspect"], "no new RPC: the gateway's plugins.list view comes inside the CLI inspection");
});

test("BASHT_THREADS_VERIFY_EVERY_MS: integer ms clamped to [30 s, 1 h]; unset/garbage = 5 min", async () => {
  const { verifyEveryFromEnv } = await import("./threads-protection.js");
  assert.equal(verifyEveryFromEnv({}), 300_000);
  assert.equal(verifyEveryFromEnv({ BASHT_THREADS_VERIFY_EVERY_MS: "abc" }), 300_000);
  assert.equal(verifyEveryFromEnv({ BASHT_THREADS_VERIFY_EVERY_MS: "1.5" }), 300_000);
  assert.equal(verifyEveryFromEnv({ BASHT_THREADS_VERIFY_EVERY_MS: "-5" }), 300_000);
  assert.equal(verifyEveryFromEnv({ BASHT_THREADS_VERIFY_EVERY_MS: "1000" }), 30_000);
  assert.equal(verifyEveryFromEnv({ BASHT_THREADS_VERIFY_EVERY_MS: "45000" }), 45_000);
  assert.equal(verifyEveryFromEnv({ BASHT_THREADS_VERIFY_EVERY_MS: "99999999" }), 3_600_000);
});

test("the guard publishes the allowlist stamp in its description (what `plugins inspect --runtime` prints)", async () => {
  const guard = (await import("./plugins/basht-resume-guard.mjs")).default;
  assert.ok(guard.description.endsWith(` allowlist=${EXP.stamp}`), guard.description);
  const w = world(); w.runtime[GUARD_ID].plugin.description = guard.description;
  assert.deepEqual(verdict(await verifyProtection(deps(w))), ALL_OK);
});

test("item 3 detection: a plugin file or the allowlist edited after the wrapper started = drift (*_file_changed); hashes taken ONCE", async () => {
  const nfs = await import("node:fs"), npath = await import("node:path"), nos = await import("node:os");
  const { fileSha } = await import("./threads-protection.js");
  const d = nfs.mkdtempSync(npath.join(nos.tmpdir(), "tp-"));
  const files = { guard: npath.join(d, "basht-resume-guard.mjs"), tt: npath.join(d, "basht-thread-tools.mjs"), al: npath.join(d, "daftra-read-allowlist.json") };
  nfs.copyFileSync(EXP.guardSource, files.guard); nfs.copyFileSync(EXP.threadToolsSource, files.tt); nfs.copyFileSync(EXP.allowlistFile, files.al);
  const expected = { ...EXP, guardSource: files.guard, threadToolsSource: files.tt, allowlistFile: files.al,
    sha: { guard: fileSha(files.guard), threadTools: fileSha(files.tt), allowlist: fileSha(files.al) } };
  const w = world(); w.runtime[GUARD_ID].plugin.source = files.guard; w.runtime[THREAD_TOOLS_ID].plugin.source = files.tt;
  const g = createThreadsProtection({ enabled: true, ...deps(w), expected, setTimer: () => null, clearTimer: () => {} });
  await g.kick(); assert.equal(g.isOpen(), true);
  for (const [file, id, reason] of [[files.guard, "resume_guard", "guard_file_changed"], [files.al, "resume_guard", "guard_file_changed"], [files.tt, "thread_tools", "thread_tools_file_changed"]]) {
    const orig = nfs.readFileSync(file);
    nfs.appendFileSync(file, "\n// edited by the agent\n");
    await g.kick();
    assert.equal(g.isOpen(), false); assert.equal(g.reason(), `${id}:${reason}`);
    nfs.writeFileSync(file, orig); await g.kick(); assert.equal(g.isOpen(), true, "restored = verified again");
  }
  nfs.rmSync(files.tt); await g.kick();
  assert.match(g.reason(), /^thread_tools:thread_tools_(?:file_changed|source_mismatch)$/, "a deleted file"); assert.equal(g.isOpen(), false);
  // the server's gate (no `expected`) takes the hashes once at creation: expectedProtection is not re-read per pass
  const src = nfs.readFileSync(new URL("./threads-protection.js", import.meta.url), "utf8");
  assert.match(src, /const exp = enabled \? \(expected \?\? expectedProtection\(\)\) : null;/);
  assert.match(src, /verify\(\{ env, gatewayCall, runCli, expected: exp, dotenvFiles \}\)/);
  assert.match(EXP.sha.guard, /^[0-9a-f]{64}$/);
  nfs.rmSync(d, { recursive: true, force: true });
});

test("Codex P2: a pass that hangs closes the gate at its deadline (verify_timeout) and a later pass can run and reopen it", async () => {
  const w = world();
  const d = deps(w);
  let hang = false;
  const hung = { ...d, gatewayCall: async (m, p) => { if (hang) return new Promise(() => {}); return d.gatewayCall(m, p); } };
  const deadlines = [];
  const g = createThreadsProtection({ enabled: true, ...hung, setTimer: () => null, clearTimer: () => {}, passTimeoutMs: 1000,
    deadlineTimer: (fn, ms) => { const t = { fn, ms }; deadlines.push(t); return t; }, clearDeadline: (t) => { t.cleared = true; } });
  await g.kick("boot");
  assert.equal(g.isOpen(), true);
  assert.equal(deadlines.at(-1).cleared, true, "a pass that answered clears its deadline");
  hang = true;
  const p = g.kick("periodic");
  await new Promise((r) => setImmediate(r));
  assert.equal(deadlines.at(-1).ms, 1000);
  deadlines.at(-1).fn(); // the deadline fires while every read is still hanging
  await p;
  assert.equal(g.isOpen(), false);
  assert.ok(g.status().checks.every((c) => !c.ok && c.reason === "verify_timeout"));
  assert.match(g.reason(), /:verify_timeout$/);
  hang = false;
  await g.kick("periodic"); // not stuck behind the hung pass
  assert.equal(g.isOpen(), true);
});

test("Codex P2: an open state without a fresh pass reads as closed (verification_stale), in isOpen, reason and /status", async () => {
  const w = world();
  let t = 1_000_000;
  const g = createThreadsProtection({ enabled: true, ...deps(w), now: () => t, everyMs: 300_000, passTimeoutMs: 120_000,
    setTimer: () => null, clearTimer: () => {} });
  await g.kick();
  assert.equal(g.isOpen(), true);
  t += 300_000 + 120_000 + 30_000; // exactly the limit: still fresh
  assert.equal(g.isOpen(), true);
  t += 1;
  assert.equal(g.isOpen(), false);
  assert.equal(g.reason(), "verification_stale");
  const s = g.status();
  assert.equal(s.state, "stale"); assert.equal(s.verified, false); assert.equal(s.reason, "verification_stale");
  await g.kick("periodic");
  assert.equal(g.isOpen(), true); assert.equal(g.status().state, "verified");
});

// ------------------------------------------ review round 5 (I3, I4, M7) ------------------------------------------
import { NUDGE_COALESCE_MS } from "./threads-protection.js";
const fakeTimers = () => {
  const timers = [];
  return { timers, setTimer: (fn, ms) => { const t = { fn, ms, cleared: false }; timers.push(t); return t; }, clearTimer: (t) => { if (t) t.cleared = true; },
    live: () => timers.filter((t) => !t.cleared && !t.fired), fire: async (t) => { t.fired = true; await t.fn(); for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r)); } };
};

test("I4: closed: back off 1 -> 2 -> 4 … minutes, capped at the open interval; a pass that verifies or a kick resets it", async () => {
  const w = world(); w.runtime[GUARD_ID].gatewayRuntime = { state: "unloaded" };
  const T = fakeTimers();
  const g = createThreadsProtection({ enabled: true, ...deps(w), setTimer: T.setTimer, clearTimer: T.clearTimer, everyMs: 300_000, retryMs: 60_000 });
  await g.start("boot");
  const delays = [T.timers.at(-1).ms];
  for (let i = 0; i < 5; i++) { await T.fire(T.timers.at(-1)); delays.push(T.timers.at(-1).ms); }
  assert.deepEqual(delays, [60_000, 120_000, 240_000, 300_000, 300_000, 300_000]);
  await g.kick("manual");
  assert.equal(T.timers.at(-1).ms, 60_000, "a kick resets the backoff");
  await T.fire(T.timers.at(-1)); assert.equal(T.timers.at(-1).ms, 120_000);
  w.runtime[GUARD_ID].gatewayRuntime = { state: "active" };
  await T.fire(T.timers.at(-1));
  assert.equal(g.isOpen(), true); assert.equal(T.timers.at(-1).ms, 300_000);
  w.runtime[GUARD_ID].gatewayRuntime = null;
  await T.fire(T.timers.at(-1));
  assert.equal(g.isOpen(), false); assert.equal(T.timers.at(-1).ms, 60_000, "after a success the backoff starts again at 1 min");
  g.invalidate("gateway_exit"); assert.equal(T.timers.at(-1).ms, 60_000);
  g.stop();
});

test("I4: the documented rollback state (BASHT_AGENT_ADMIN_TOOLS=allow, threads on): no CLI process and no RPC per pass, backing off", async () => {
  const w = world(); w.env.BASHT_AGENT_ADMIN_TOOLS = "allow";
  const T = fakeTimers();
  const g = createThreadsProtection({ enabled: true, ...deps(w), setTimer: T.setTimer, clearTimer: T.clearTimer, everyMs: 300_000, retryMs: 60_000 });
  await g.start("boot");
  for (let i = 0; i < 4; i++) await T.fire(T.timers.at(-1));
  assert.deepEqual(w.calls, [], "nothing read at all");
  assert.equal(g.reason(), "admin_tools_mode:admin_tools_allow");
  assert.deepEqual(g.status().checks.map((c) => c.reason), ["admin_tools_allow", "not_checked", "not_checked", "not_checked", "not_checked"]);
  assert.equal(T.timers.at(-1).ms, 300_000);
  g.stop();
});

test("I3: nudge() (a link reconnected, config.changed, plugins.changed) re-verifies soon; a burst is ONE pass; a pass already started after it covers it", async () => {
  const w = world();
  const T = fakeTimers();
  let passes = 0;
  const d = deps(w);
  const counted = { ...d, gatewayCall: async (m, p) => { if (m === "config.get") passes += 1; return d.gatewayCall(m, p); } };
  let t = 1_000;
  const g = createThreadsProtection({ enabled: true, ...counted, now: () => t, setTimer: T.setTimer, clearTimer: T.clearTimer, nudgeGapMs: 0 });
  await g.start("boot"); assert.equal(passes, 1); assert.equal(g.isOpen(), true);
  w.config.runtimeConfig.tools.deny = ["gateway"]; // what an in-process reload could leave
  t += 10; g.nudge("gateway_link_up"); g.nudge("gateway_config_changed"); g.nudge("gateway_plugins_changed");
  const nudges = T.live().filter((x) => x.ms === NUDGE_COALESCE_MS);
  assert.equal(nudges.length, 1, "coalesced into one timer");
  t += NUDGE_COALESCE_MS; await T.fire(nudges[0]);
  assert.equal(passes, 2, "one pass for the burst");
  assert.equal(g.isOpen(), false, "the change is seen at once, not at the next 5-min pass");
  assert.match(g.reason(), /^tools_deny:deny_missing_runtime$/);
  // a pass that started AFTER the nudge (the wrapper's own gateway_start) already covers it
  w.config.runtimeConfig.tools.deny = ["gateway", "openclaw", "plugins"];
  t += 10; g.nudge("gateway_link_up");
  const n2 = T.live().filter((x) => x.ms === NUDGE_COALESCE_MS).at(-1);
  t += 5; await g.kick("gateway_start"); assert.equal(passes, 3);
  t += NUDGE_COALESCE_MS; await T.fire(n2);
  assert.equal(passes, 3, "not repeated"); assert.equal(g.isOpen(), true);
  g.stop();
});

test("I3: invalidate on a link drop closes at once; flag off: nudge does nothing", async () => {
  const w = world();
  const g = createThreadsProtection({ enabled: true, ...deps(w), setTimer: () => null, clearTimer: () => {} });
  await g.kick(); assert.equal(g.isOpen(), true);
  g.invalidate("gateway_link_down"); assert.equal(g.isOpen(), false); assert.equal(g.reason(), "gateway_link_down");
  const off = createThreadsProtection({ enabled: false, ...deps(w), setTimer: () => { throw new Error("no timer"); } });
  off.nudge("x"); off.start(); assert.equal(off.status().state, "off");
});

test("M7: a throwing log (or setState) never becomes an unhandled rejection; the gate stays closed and keeps its schedule", async () => {
  const w = world();
  const T = fakeTimers();
  const boom = { info: () => { throw new Error("log down"); }, warn: () => { throw new Error("log down"); } };
  const unhandled = [];
  const onU = (e) => unhandled.push(e);
  process.on("unhandledRejection", onU);
  try {
    const g = createThreadsProtection({ enabled: true, ...deps(w), log: boom, setTimer: T.setTimer, clearTimer: T.clearTimer });
    await g.start("boot");
    assert.equal(g.isOpen(), true, "a log that throws does not undo a verified pass");
    w.live[GUARD_ID].plugin.enabled = false;
    await T.fire(T.timers.at(-1));
    assert.equal(g.isOpen(), false);
    const bad = createThreadsProtection({ enabled: true, ...deps(w), verify: () => { throw new Error("sync throw"); }, setTimer: T.setTimer, clearTimer: T.clearTimer });
    await bad.start(); assert.equal(bad.isOpen(), false);
    assert.ok(T.live().length >= 1, "still scheduled");
    await new Promise((r) => setTimeout(r, 20));
    assert.deepEqual(unhandled, []);
    g.stop(); bad.stop();
  } finally { process.off("unhandledRejection", onU); }
});

test("M7: a pass that throws outside its own reads (here: clearing its deadline) closes an OPEN gate at once, never keeps it open", async () => {
  const w = world();
  let throwClear = false;
  const g = createThreadsProtection({ enabled: true, ...deps(w), setTimer: () => null, clearTimer: () => {},
    clearDeadline: () => { if (throwClear) throw new Error("timer api broken"); } });
  await g.kick("boot"); assert.equal(g.isOpen(), true);
  throwClear = true;
  await g.kick("periodic");
  assert.equal(g.isOpen(), false); assert.equal(g.status().state, "failed"); assert.equal(g.reason(), "verify_failed");
  assert.ok(g.status().checks.every((c) => !c.ok && c.reason === "verify_failed"));
});

test("I2: the CLI inspection's gatewayRuntime is the running gateway's own registry view; only `active` passes", () => {
  const w = world();
  for (const [gr, reason] of [[{ state: "active" }, null], [{ state: "disabled" }, "guard_gateway_inactive"], [{ state: "unloaded" }, "guard_gateway_inactive"],
    [{ state: "service-failed" }, "guard_gateway_inactive"], [null, "guard_gateway_unavailable"], [undefined, "guard_gateway_unavailable"], [{}, "guard_gateway_inactive"]]) {
    const rt = { ...w.runtime[GUARD_ID], gatewayRuntime: gr };
    assert.equal(checkPlugin("guard", w.live[GUARD_ID], rt, {}).reason, reason, JSON.stringify(gr));
  }
});

test("review r5 m3: a flapping link starts at most one nudge pass per NUDGE_MIN_GAP_MS; the close on a drop stays immediate", async () => {
  const { NUDGE_MIN_GAP_MS } = await import("./threads-protection.js");
  assert.equal(NUDGE_MIN_GAP_MS, 30_000);
  const w = world();
  const T = fakeTimers();
  let passes = 0;
  const d = deps(w);
  const counted = { ...d, gatewayCall: async (m, p) => { if (m === "config.get") passes += 1; return d.gatewayCall(m, p); } };
  let t = 1_000;
  const g = createThreadsProtection({ enabled: true, ...counted, now: () => t, setTimer: T.setTimer, clearTimer: T.clearTimer });
  await g.start("boot"); assert.equal(passes, 1);
  t += 10; g.nudge("gateway_link_up");
  let n = T.live().at(-1); assert.equal(n.ms, NUDGE_COALESCE_MS, "the first nudge: the short coalescing window");
  t += NUDGE_COALESCE_MS; await T.fire(n); assert.equal(passes, 2);
  g.invalidate("gateway_link_down"); assert.equal(g.isOpen(), false, "a drop still closes at once");
  t += 100; g.nudge("gateway_link_up");
  n = T.live().filter((x) => x.ms !== VERIFY_EVERY_MS && x.ms !== RETRY_CLOSED_MS).at(-1);
  assert.ok(n.ms >= NUDGE_MIN_GAP_MS - NUDGE_COALESCE_MS - 200 && n.ms <= NUDGE_MIN_GAP_MS, `the next nudge pass waits out the gap (${n.ms})`);
  t += n.ms; await T.fire(n); assert.equal(passes, 3);
  g.stop();
});

// PR #63 review I1: no codex runs (not installed, disabled) = nothing to verify; the allowlist is exact and closed
test("codex_harness: codex not installed (the gateway's own not-found answer) or disabled passes; only verified versions open the gate", async () => {
  for (const mutate of [(w) => { delete w.live[CODEX_PLUGIN_ID]; }, (w) => { w.live[CODEX_PLUGIN_ID].plugin.enabled = false; },
    (w) => { w.live[CODEX_PLUGIN_ID].plugin.installed = false; w.live[CODEX_PLUGIN_ID].plugin.version = "9.9.9"; },
    (w) => { w.live[CODEX_PLUGIN_ID].plugin.enabled = false; w.config.runtimeConfig.plugins.entries.codex.config.codexPlugins = { enabled: true }; }]) {
    const w = world(); mutate(w);
    assert.deepEqual(verdict(await verifyProtection(deps(w))), ALL_OK);
  }
  assert.deepEqual(CODEX_VERIFIED_VERSIONS, ["2026.11.10"], "re-verify in the codex lab before adding a version");
  assert.ok(Object.isFrozen(CODEX_VERIFIED_VERSIONS));
  const none = () => false;
  const ok = { ok: true, plugin: { id: "codex", version: "2026.11.10", installed: true, enabled: true }, source: { packageName: "@openclaw/codex" } };
  assert.equal(checkCodex(null, { refused: true }, {}, none).reason, "codex_read_failed", "a refusal that is not the not-found answer fails closed");
  assert.equal(checkCodex(null, {}, {}, none).reason, "codex_read_failed");
  assert.equal(checkCodex(ok, null, null, none).reason, "codex_config_unreadable");
  assert.equal(checkCodex(ok, null, {}, none).ok, true, "no codex config block: defaults (apps and Computer Use off)");
  assert.equal(checkCodex(ok, null, {}).reason, "codex_env_unreadable", "no environment test given: fail closed");
  assert.equal(checkCodex(ok, null, {}, null).reason, "codex_env_unreadable", "an unreadable dotenv (null): fail closed");
});

test("codex_harness: only the gateway's exact not-found answer counts as 'not installed' (as captured from 2026.11.10)", () => {
  const nf = (message, code = "INVALID_REQUEST") => ({ ok: false, error: { type: "gateway_request_error", code, message, retryable: false } });
  assert.equal(isPluginNotFoundAnswer(nf('Plugin "codex" not found.')), true);
  for (const j of [nf('Plugin "codex" not found'), nf("Plugin codex not found."), nf('Plugin "codex" not found.', "UNAVAILABLE"), nf("gateway timeout"),
    { ok: true, plugin: {} }, { ok: false }, null, "x", nf('Plugin "" not found.')]) assert.equal(isPluginNotFoundAnswer(j), false, JSON.stringify(j));
});

// PR #63 review N2: Computer Use off only when explicitly false, or when nothing that implies it is set anywhere in the gateway's env
const DOTENV = (text) => { const f = `${os.tmpdir()}/basht-gate-dotenv-${process.pid}-${Math.random().toString(16).slice(2)}`; fs.writeFileSync(f, text); return f; };
test("codex_harness N2: an explicit computerUse.enabled=false wins over any implying key or env (as the codex resolver); nothing set = off", async () => {
  for (const mutate of [(w) => { w.config.runtimeConfig.plugins.entries.codex.config.computerUse = { enabled: false, autoInstall: true, pluginName: "x" }; w.env.OPENCLAW_CODEX_COMPUTER_USE = "1"; },
    (w) => { w.config.runtimeConfig.plugins.entries.codex.config.computerUse = {}; },
    (w) => { w.config.runtimeConfig.plugins.entries.codex.config.computerUse = { healthCheckEnabled: true, toolCallTimeoutMs: 5 }; },
    (w) => { w.env.OPENCLAW_CODEX_APP_SERVER_BIN = "/x"; w.env.OPENCLAW_CODEX_COMPUTER_USE_X = ""; w.dotenvFiles = [DOTENV("# OPENCLAW_CODEX_COMPUTER_USE=1\nOTHER=1\n"), "/nonexistent/.env"]; },
    (w) => { w.config.runtimeConfig.plugins.entries.codex.config.codexPlugins = { enabled: false, plugins: { a: { enabled: true, marketplaceName: "m", pluginName: "p" } } }; }]) {
    const w = world(); mutate(w);
    assert.deepEqual(verdict(await verifyProtection(deps(w))), ALL_OK);
  }
  const has = gatewayEnvNames({ env: { a_b: "1", EMPTY: "" }, runtimeConfig: { env: { vars: { V1: "x" }, T1: "y", shellEnv: { enabled: true }, NUM: 5 } }, dotenvFiles: [DOTENV(" export D1 = 2\nD2=\n#D3=1\n")] });
  assert.deepEqual(["A_B", "V1", "T1", "D1", "D2", "NUM", "EMPTY", "D3", "SHELLENV"].map(has), [true, true, true, true, true, true, false, false, false]);
  assert.equal(gatewayEnvNames({ env: {}, dotenvFiles: ["/x"], readFile: () => { throw Object.assign(new Error("perm"), { code: "EACCES" }); } }), null);
  assert.equal(computerUseEnvName("marketplaceSource"), "OPENCLAW_CODEX_COMPUTER_USE_MARKETPLACE_SOURCE");
});
// PR #63 review n7/n9: the wrapper's gateway call marks ONLY the gateway's not-found refusal (src/server.js appBridgeCliCall uses this)
test("markPluginNotFound: the not-found refusal only; appBridgeCliCall's rejection path uses it (and nothing else sets notFound)", () => {
  const nf = { ok: false, error: { type: "gateway_request_error", code: "INVALID_REQUEST", message: 'Plugin "codex" not found.', retryable: false } };
  const e = new Error("x");
  assert.equal(markPluginNotFound(e, nf), e);
  assert.equal(e.notFound, true);
  for (const j of [{ ok: false, error: { type: "gateway_request_error", code: "UNAVAILABLE", message: "gateway closed" } }, { ok: false }, null, { ok: true }]) assert.equal(markPluginNotFound(new Error("y"), j).notFound, false, JSON.stringify(j));
  const src = fs.readFileSync(new URL("./server.js", import.meta.url), "utf8");
  const a = src.indexOf("function appBridgeCliCall("), b = src.indexOf("\n}\n", a);
  const body = src.slice(a, b);
  assert.ok(a > 0 && /e\.refused = [^\n]+\n\s*(?:\/\/[^\n]*\n\s*)*markPluginNotFound\(e, j\);\n\s*return reject\(e\);/.test(body), "the rejection marks the error with markPluginNotFound(e, j)");
  assert.equal((src.match(/\.notFound\s*=/g) ?? []).length, 0, "server.js never sets notFound itself");
});
// PR #63 review N2: the wrapper hands the gate the dotenv files OpenClaw loads into the gateway's env (<state>/.env, the cwd .env)
test("server.js: the readiness gate gets the gateway's dotenv files (state dir and cwd .env)", () => {
  const src = fs.readFileSync(new URL("./server.js", import.meta.url), "utf8");
  const a = src.indexOf("const threadsGateCandidate = BASHT_THREADS_ON && appTokenOk ? createThreadsProtection({"), b = src.indexOf("}) : null;", a);
  assert.ok(a > 0 && b > a);
  assert.match(src.slice(a, b), /\n\s*dotenvFiles: \[path\.join\(STATE_DIR, "\.env"\), path\.join\(process\.cwd\(\), "\.env"\)\],/);
});

test("follow-up review: the gate's dotenv reading covers what dotenv 18 loads (colon form, bare CR); a comment is not an assignment", async () => {
  const { gatewayEnvNames } = await import("./threads-protection.js");
  const files = {
    a: "OPENCLAW_CODEX_COMPUTER_USE: 1\n",
    b: "A=1\rOPENCLAW_CODEX_COMPUTER_USE_AUTO_INSTALL=true\r",
    c: "# OPENCLAW_CODEX_COMPUTER_USE_PLUGIN_NAME is mentioned here only\n",
    d: "OTHER=1\nNOTHING_ELSE: x\n",
  };
  const has = (f) => gatewayEnvNames({ env: {}, runtimeConfig: {}, dotenvFiles: [f], readFile: (x) => files[x] });
  assert.equal(has("a")("OPENCLAW_CODEX_COMPUTER_USE"), true, "the colon form");
  assert.equal(has("b")("OPENCLAW_CODEX_COMPUTER_USE_AUTO_INSTALL"), true, "a bare CR ends the line");
  assert.equal(has("c")("OPENCLAW_CODEX_COMPUTER_USE_PLUGIN_NAME"), false, "a comment line is not loaded (as dotenv)");
  assert.equal(has("d")("OTHER"), true); assert.equal(has("d")("NOTHING_ELSE"), true);
  assert.equal(has("d")("OPENCLAW_CODEX_COMPUTER_USE"), false);
});
