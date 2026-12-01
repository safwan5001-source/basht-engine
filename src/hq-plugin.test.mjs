// BASHT_HQ_PLUGIN loads/unloads the basht-hq governance plugin before the gateway starts (src/hq-plugin.js).
import assert from "node:assert/strict";
import { test } from "node:test";
import { HQ_PLUGIN_ID, LOAD_PATHS, applyHqPlugin, entryValue, hqPluginDir, hqPluginMode, parseHqPluginConfig, planHqPlugin } from "./hq-plugin.js";

const UNSET = (p) => ({ code: 1, output: JSON.stringify({ ok: false, error: { type: "cli_error", message: `Config path is valid but unset: ${p}. …` } }) });
const quiet = { info() {}, warn() {} };
const DIR = hqPluginDir("/app");
const CFG = { mode: "enforce", gateway: "TD-A", controlPlaneUrl: "http://safwan-api.railway.internal:8080", brokerUrl: "http://basht-broker.railway.internal:8081",
  cpSecretEnv: "BASHT_HQ_CP_SECRET", secretEnv: "BASHT_HQ_GATEWAY_SECRET", observeAgents: ["main"], agentAllowlists: { mizan: ["hq__task_read", "broker__daftra_read*"] } };
const ENV_ON = { BASHT_HQ_PLUGIN: "on", BASHT_HQ_PLUGIN_CONFIG: JSON.stringify(CFG) };

function fakeClaw(initial = {}, { failSet = null, failValidate = false, failGet = null } = {}) {
  const cfg = structuredClone(initial); const calls = [];
  const getPath = (p) => p.split(".").reduce((o, k) => (o && typeof o === "object" && k in o ? o[k] : undefined), cfg);
  const setPath = (p, v) => { const ks = p.split("."); let o = cfg; for (const k of ks.slice(0, -1)) o = o[k] ??= {}; o[ks.at(-1)] = v; };
  const delPath = (p) => { const ks = p.split("."); let o = cfg; for (const k of ks.slice(0, -1)) { o = o?.[k]; } if (o) delete o[ks.at(-1)]; };
  const run = async (args) => {
    calls.push(args); const [a, b, p, v] = args;
    if (a !== "config") return { code: 2, output: "?" };
    if (b === "get") { if (failGet === p) return { code: 3, output: "boom" }; const x = getPath(p); return x === undefined ? UNSET(p) : { code: 0, output: JSON.stringify(x, null, 2) }; }
    if (b === "set") { if (failSet === p) return { code: 1, output: "nope" }; setPath(p, JSON.parse(v)); return { code: 0, output: "" }; }
    if (b === "unset") { delPath(p); return { code: 0, output: "" }; }
    if (b === "validate") return { code: failValidate ? 1 : 0, output: "" };
    return { code: 2, output: "?" };
  };
  return { run, cfg, calls, writes: () => calls.filter((c) => c[1] === "set" || c[1] === "unset") };
}

test("the switch reads exact values only; unset or anything else changes nothing and runs nothing", async () => {
  assert.equal(hqPluginMode({}), null);
  assert.equal(hqPluginMode({ BASHT_HQ_PLUGIN: " on " }), "on");
  for (const v of ["ON", "true", "1", "", "enforce"]) assert.equal(hqPluginMode({ BASHT_HQ_PLUGIN: v }), null, v);
  for (const env of [{}, { BASHT_HQ_PLUGIN: "true" }, { BASHT_HQ_PLUGIN_CONFIG: JSON.stringify(CFG) }]) {
    const f = fakeClaw({});
    assert.deepEqual(await applyHqPlugin(f.run, env, quiet), { mode: null, changed: false, written: [] });
    assert.equal(f.calls.length, 0);
  }
  assert.equal(hqPluginDir("/app/"), "/app/plugins/basht-hq");
});

test("config validation: required urls, https or internal http, no credentials, names not values, no secret shapes, no loopback test flag", () => {
  assert.ok(parseHqPluginConfig(JSON.stringify(CFG)).config);
  const bad = (patch, re) => { const r = parseHqPluginConfig(JSON.stringify({ ...CFG, ...patch })); assert.match(r.error ?? "", re, JSON.stringify(patch)); };
  assert.match(parseHqPluginConfig("{nope").error, /valid JSON/); assert.match(parseHqPluginConfig("[]").error, /object/); assert.match(parseHqPluginConfig(undefined).error, /valid JSON/);
  bad({ controlPlaneUrl: undefined }, /required/); bad({ brokerUrl: "" }, /required/);
  bad({ controlPlaneUrl: "http://evil.example.com" }, /https/); bad({ controlPlaneUrl: "https://u:p@api.example.com" }, /credentials/);
  bad({ controlPlaneUrl: "not a url" }, /URL/); bad({ allowLoopback: true }, /tests only/); bad({ gateway: "TD-C" }, /TD-A or TD-B/); bad({ mode: "off" }, /enforce or observe/);
  bad({ cpSecretEnv: "sk-live-1234567890abcdef" }, /env-var NAME/); bad({ secretEnv: "lower" }, /env-var NAME/);
  bad({ defaultTenantId: "ghp_" + "a".repeat(30) }, /secret/); bad({ note: "Bearer abcdefghijkl" }, /secret/); bad({ observeAgents: "main" }, /list/);
  assert.ok(parseHqPluginConfig(JSON.stringify({ ...CFG, controlPlaneUrl: "https://api.example.com" })).config);
});

test("on: from an unset config adds the plugin dir and the entry exactly (secrets by NAME only), then validates", async () => {
  const f = fakeClaw({});
  const r = await applyHqPlugin(f.run, ENV_ON, quiet, { appDir: "/app" });
  assert.equal(r.changed, true); assert.deepEqual(r.written, [LOAD_PATHS, `plugins.entries.${HQ_PLUGIN_ID}`]);
  assert.deepEqual(f.cfg.plugins.load.paths, [DIR]);
  assert.deepEqual(f.cfg.plugins.entries[HQ_PLUGIN_ID], entryValue(CFG));
  assert.equal(JSON.stringify(f.cfg).includes("sk-"), false);
  assert.deepEqual(f.calls.at(-1), ["config", "validate"]);
});

test("on is idempotent: already right = no write; other paths and OpenClaw's extra entry fields are kept", async () => {
  const f = fakeClaw({ plugins: { load: { paths: ["/x.mjs", DIR] }, entries: { [HQ_PLUGIN_ID]: { ...entryValue(CFG), installedAt: "t" } } } });
  const r = await applyHqPlugin(f.run, ENV_ON, quiet);
  assert.deepEqual(r, { mode: "on", changed: false, written: [] }); assert.equal(f.writes().length, 0);
  const g = fakeClaw({ plugins: { load: { paths: ["/x.mjs"] }, entries: { [HQ_PLUGIN_ID]: { enabled: false, extra: 1 } } } });
  await applyHqPlugin(g.run, ENV_ON, quiet);
  assert.deepEqual(g.cfg.plugins.load.paths, ["/x.mjs", DIR]); assert.equal(g.cfg.plugins.entries[HQ_PLUGIN_ID].enabled, true); assert.equal(g.cfg.plugins.entries[HQ_PLUGIN_ID].extra, 1);
});

test("on: bad config, unreadable or malformed current values stop BEFORE any write", async () => {
  const f = fakeClaw({});
  const r = await applyHqPlugin(f.run, { BASHT_HQ_PLUGIN: "on", BASHT_HQ_PLUGIN_CONFIG: "{}" }, quiet);
  assert.match(r.error, /required/); assert.equal(f.calls.length, 0);
  for (const [init, opts, re] of [[{}, { failGet: LOAD_PATHS }, /could not be read/], [{ plugins: { load: { paths: "x" } } }, {}, /array of strings/], [{ plugins: { load: { paths: [] }, entries: { [HQ_PLUGIN_ID]: 5 } } }, {}, /JSON object/]]) {
    const g = fakeClaw(init, opts); const x = await applyHqPlugin(g.run, ENV_ON, quiet);
    assert.match(x.error, re); assert.equal(g.writes().length, 0);
  }
});

test("on: a failed write or an invalid config puts back exactly what this run changed", async () => {
  const init = { plugins: { load: { paths: ["/x.mjs"] } } };
  const f = fakeClaw(init, { failSet: `plugins.entries.${HQ_PLUGIN_ID}` });
  const r = await applyHqPlugin(f.run, ENV_ON, quiet);
  assert.match(r.error, /config set/); assert.deepEqual(f.cfg.plugins.load.paths, ["/x.mjs"]); assert.equal(f.cfg.plugins.entries?.[HQ_PLUGIN_ID], undefined);
  const g = fakeClaw(init, { failValidate: true });
  const x = await applyHqPlugin(g.run, ENV_ON, quiet);
  assert.match(x.error, /validate/); assert.deepEqual(g.cfg.plugins.load.paths, ["/x.mjs"]); assert.equal(g.cfg.plugins.entries?.[HQ_PLUGIN_ID], undefined);
});

test("off: disables the entry, keeps the path, never re-enables; a listed dir without entry gets enabled:false; nothing listed = nothing written", async () => {
  const f = fakeClaw({ plugins: { load: { paths: [DIR] }, entries: { [HQ_PLUGIN_ID]: entryValue(CFG) } } });
  const r = await applyHqPlugin(f.run, { BASHT_HQ_PLUGIN: "off" }, quiet);
  assert.equal(r.changed, true); assert.equal(f.cfg.plugins.entries[HQ_PLUGIN_ID].enabled, false); assert.deepEqual(f.cfg.plugins.load.paths, [DIR]);
  assert.deepEqual(await applyHqPlugin(f.run, { BASHT_HQ_PLUGIN: "off" }, quiet), { mode: "off", changed: false, written: [] });
  const g = fakeClaw({ plugins: { load: { paths: [DIR] } } });
  await applyHqPlugin(g.run, { BASHT_HQ_PLUGIN: "off" }, quiet);
  assert.deepEqual(g.cfg.plugins.entries[HQ_PLUGIN_ID], { enabled: false });
  const h = fakeClaw({}); assert.deepEqual(await applyHqPlugin(h.run, { BASHT_HQ_PLUGIN: "off" }, quiet), { mode: "off", changed: false, written: [] }); assert.equal(h.writes().length, 0);
});

test("planHqPlugin is pure and never touches other plugins' entries", () => {
  const cur = { [LOAD_PATHS]: { state: "value", value: ["/a.mjs"] }, [`plugins.entries.${HQ_PLUGIN_ID}`]: { state: "unset" } };
  const p = planHqPlugin("on", cur, CFG); assert.deepEqual(p.writes.map((w) => w.path), [LOAD_PATHS, `plugins.entries.${HQ_PLUGIN_ID}`]);
  assert.deepEqual(cur[LOAD_PATHS].value, ["/a.mjs"]);
});
