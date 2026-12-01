// W2-P: BASHT_PROTECTION_PLUGINS loads/unloads the two protection plugins before the gateway starts (src/protection-plugins.js).
import assert from "node:assert/strict";
import { test } from "node:test";
import { ENTRY_VALUES, GUARD_ID, LOAD_PATHS, THREAD_TOOLS_ID, applyProtectionPlugins, planProtection, pluginFiles, protectionPluginsMode, sameJson } from "./protection-plugins.js";

const UNSET = (p) => ({ code: 1, output: JSON.stringify({ ok: false, error: { type: "cli_error", message: `Config path is valid but unset: ${p}. …` } }) });
const quiet = { info() {}, warn() {} };
const [G, T] = pluginFiles("/app");

/** A fake `openclaw` over an in-memory config: get/set/unset/validate, with optional failures. */
function fakeClaw(initial = {}, { failSet = null, failValidate = false, failGet = null } = {}) {
  const cfg = structuredClone(initial);
  const calls = [];
  const getPath = (p) => p.split(".").reduce((o, k) => (o && typeof o === "object" && k in o ? o[k] : undefined), cfg);
  const setPath = (p, v) => { const ks = p.split("."); let o = cfg; for (const k of ks.slice(0, -1)) o = o[k] ??= {}; o[ks.at(-1)] = v; };
  const delPath = (p) => { const ks = p.split("."); let o = cfg; for (const k of ks.slice(0, -1)) { o = o?.[k]; } if (o) delete o[ks.at(-1)]; };
  const run = async (args) => {
    calls.push(args);
    const [a, b, p, v] = args;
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
  assert.equal(protectionPluginsMode({}), null);
  assert.equal(protectionPluginsMode({ BASHT_PROTECTION_PLUGINS: " on " }), "on");
  assert.equal(protectionPluginsMode({ BASHT_PROTECTION_PLUGINS: "off" }), "off");
  for (const v of ["ON", "true", "1", "yes", "deny", ""]) assert.equal(protectionPluginsMode({ BASHT_PROTECTION_PLUGINS: v }), null, v);
  for (const env of [{}, { BASHT_PROTECTION_PLUGINS: "true" }]) {
    const f = fakeClaw({ plugins: { load: { paths: ["/x.mjs"] } } });
    const r = await applyProtectionPlugins(f.run, env, quiet);
    assert.deepEqual(r, { mode: null, changed: false, written: [] });
    assert.equal(f.calls.length, 0);
  }
  assert.deepEqual(pluginFiles("/app/"), ["/app/src/plugins/basht-resume-guard.mjs", "/app/src/plugins/basht-thread-tools.mjs"]);
});

test("on: from an unset config, adds both paths and both entries exactly, then validates", async () => {
  const f = fakeClaw({ plugins: {} });
  const r = await applyProtectionPlugins(f.run, { BASHT_PROTECTION_PLUGINS: "on" }, quiet, { appDir: "/app" });
  assert.equal(r.changed, true);
  assert.deepEqual(f.cfg.plugins.load.paths, [G, T]);
  assert.deepEqual(f.cfg.plugins.entries[GUARD_ID], { enabled: true, hooks: { allowConversationAccess: true } });
  assert.deepEqual(f.cfg.plugins.entries[THREAD_TOOLS_ID], { enabled: true });
  assert.deepEqual(f.calls.at(-1), ["config", "validate"]);
});

test("on: other load paths and other plugin entries are kept, order kept; values already right are not written (idempotent)", async () => {
  const f = fakeClaw({ plugins: { load: { paths: ["/data/x.mjs", T] }, entries: { other: { enabled: true, config: { a: 1 } } } } });
  await applyProtectionPlugins(f.run, { BASHT_PROTECTION_PLUGINS: "on" }, quiet, { appDir: "/app" });
  assert.deepEqual(f.cfg.plugins.load.paths, ["/data/x.mjs", T, G]);
  assert.deepEqual(f.cfg.plugins.entries.other, { enabled: true, config: { a: 1 } });
  const again = fakeClaw(f.cfg);
  const r = await applyProtectionPlugins(again.run, { BASHT_PROTECTION_PLUGINS: "on" }, quiet, { appDir: "/app" });
  assert.deepEqual(r, { mode: "on", changed: false, written: [] });
  assert.equal(again.writes().length, 0);
});

test("on: a disabled or different entry is set to the exact value", async () => {
  const f = fakeClaw({ plugins: { load: { paths: [G, T] }, entries: { [GUARD_ID]: { enabled: false }, [THREAD_TOOLS_ID]: { enabled: true, extra: 1 } } } });
  const r = await applyProtectionPlugins(f.run, { BASHT_PROTECTION_PLUGINS: "on" }, quiet, { appDir: "/app" });
  assert.deepEqual(r.written, [`plugins.entries.${GUARD_ID}`, `plugins.entries.${THREAD_TOOLS_ID}`]);
  assert.deepEqual(f.cfg.plugins.entries, structuredClone(ENTRY_VALUES));
});

test("on: a failed read or an unexpected value stops before ANY write", async () => {
  for (const [initial, opts] of [[{ plugins: { load: { paths: "x" } } }, {}], [{ plugins: { load: { paths: [1] } } }, {}],
    [{ plugins: { entries: { [GUARD_ID]: "yes" } } }, {}], [{ plugins: {} }, { failGet: LOAD_PATHS }], [{ plugins: {} }, { failGet: `plugins.entries.${THREAD_TOOLS_ID}` }]]) {
    const f = fakeClaw(initial, opts);
    const r = await applyProtectionPlugins(f.run, { BASHT_PROTECTION_PLUGINS: "on" }, quiet);
    assert.equal(r.changed, false); assert.ok(r.error, JSON.stringify(initial));
    assert.equal(f.writes().length, 0, JSON.stringify(initial));
  }
});

test("on: a failed write or an invalid config puts back EXACTLY what was there (unset keys unset again)", async () => {
  const before = { plugins: { load: { paths: ["/data/x.mjs"] }, entries: { [THREAD_TOOLS_ID]: { enabled: false } } } };
  for (const opts of [{ failSet: `plugins.entries.${THREAD_TOOLS_ID}` }, { failValidate: true }]) {
    const f = fakeClaw(before, opts);
    const r = await applyProtectionPlugins(f.run, { BASHT_PROTECTION_PLUGINS: "on" }, quiet, { appDir: "/app" });
    assert.equal(r.changed, false); assert.ok(r.error);
    assert.ok(sameJson(f.cfg, before), JSON.stringify(f.cfg));
  }
});

test("off: disables enabled entries; a LISTED plugin file with no entry (enabled by default) gets {enabled:false}; paths stay (BUG-3)", async () => {
  const f = fakeClaw({ plugins: { load: { paths: [G, T] }, entries: { [GUARD_ID]: { enabled: true, hooks: { allowConversationAccess: true } } } } });
  const r = await applyProtectionPlugins(f.run, { BASHT_PROTECTION_PLUGINS: "off" }, quiet, { appDir: "/app" });
  assert.deepEqual(r.written, [`plugins.entries.${GUARD_ID}.enabled`, `plugins.entries.${THREAD_TOOLS_ID}`]);
  assert.equal(f.cfg.plugins.entries[GUARD_ID].enabled, false);
  assert.deepEqual(f.cfg.plugins.entries[GUARD_ID].hooks, { allowConversationAccess: true });
  assert.deepEqual(f.cfg.plugins.entries[THREAD_TOOLS_ID], { enabled: false });
  assert.deepEqual(f.cfg.plugins.load.paths, [G, T]);
  // a file that is NOT listed and has no entry is not loaded: nothing to write
  const g = fakeClaw({ plugins: { load: { paths: ["/data/x.mjs"] } } });
  assert.equal((await applyProtectionPlugins(g.run, { BASHT_PROTECTION_PLUGINS: "off" }, quiet, { appDir: "/app" })).changed, false);
  assert.equal(g.writes().length, 0);
  const again = fakeClaw(f.cfg);
  assert.equal((await applyProtectionPlugins(again.run, { BASHT_PROTECTION_PLUGINS: "off" }, quiet, { appDir: "/app" })).changed, false);
  assert.equal(again.writes().length, 0);
});

test("off then on round-trips to the enabled state; planProtection is pure", () => {
  const cur = { [LOAD_PATHS]: { state: "unset" }, [`plugins.entries.${GUARD_ID}`]: { state: "unset" }, [`plugins.entries.${THREAD_TOOLS_ID}`]: { state: "unset" } };
  const snapshot = structuredClone(cur);
  const p = planProtection("on", cur, "/app");
  assert.equal(p.writes.length, 3);
  assert.deepEqual(cur, snapshot);
  assert.deepEqual(planProtection("off", cur).writes, []);
  assert.ok(planProtection("off", { ...cur, [LOAD_PATHS]: { state: "error", why: "x" } }).stop, "off stops on an unreadable paths list too");
  assert.deepEqual(planProtection(null, cur).writes, []);
});

test("never throws: a run that throws is caught, earlier writes are put back", async () => {
  const f = fakeClaw({ plugins: {} });
  let n = 0;
  const run = async (args) => { if (args[1] === "set" && ++n === 2) throw new Error("spawn failed"); return f.run(args); };
  const r = await applyProtectionPlugins(run, { BASHT_PROTECTION_PLUGINS: "on" }, quiet, { appDir: "/app" });
  assert.equal(r.changed, false); assert.match(r.error, /spawn failed/);
  assert.equal(f.cfg.plugins.load?.paths, undefined);
});

test("the wrapper applies the switch before the gateway starts, next to the D-B4-12 switch", async () => {
  const fs = await import("node:fs");
  const src = fs.readFileSync(new URL("./server.js", import.meta.url), "utf8");
  const a = src.indexOf("await applyProtectionPlugins("), b = src.indexOf("await applyAgentAdminTools("), c = src.indexOf("await startGateway();", b);
  assert.ok(a > 0 && b > a && c > b, "order: protection plugins, admin tools, gateway start");
});

test("readConfig: 'unset' only for OpenClaw's answer about THIS path; another path's unset or any other failure is an error", async () => {
  const { readConfig } = await import("./protection-plugins.js");
  assert.deepEqual(await readConfig(async () => UNSET("plugins.load.paths"), "plugins.load.paths"), { state: "unset" });
  assert.equal((await readConfig(async () => UNSET("tools.deny"), "plugins.load.paths")).state, "error");
  assert.equal((await readConfig(async () => UNSET("plugins.load.pathsX"), "plugins.load.paths")).state, "error");
  assert.equal((await readConfig(async () => ({ code: 1, output: "gateway unreachable" }), "plugins.load.paths")).state, "error");
  assert.deepEqual(await readConfig(async () => ({ code: 0, output: "warn: x\n[\"/a\"]" }), "plugins.load.paths"), { state: "value", value: ["/a"] });
});

test("off is the rollback: a failed disable never re-enables the one already done; the result says INCOMPLETE", async () => {
  const f = fakeClaw({ plugins: { load: { paths: [G, T] }, entries: { [GUARD_ID]: { enabled: true }, [THREAD_TOOLS_ID]: { enabled: true } } } },
    { failSet: `plugins.entries.${GUARD_ID}.enabled` });
  const r = await applyProtectionPlugins(f.run, { BASHT_PROTECTION_PLUGINS: "off" }, quiet, { appDir: "/app" });
  assert.match(r.error, /config set failed/);
  assert.deepEqual(r.written, [`plugins.entries.${THREAD_TOOLS_ID}.enabled`]);
  assert.equal(f.cfg.plugins.entries[THREAD_TOOLS_ID].enabled, false);
});

test("restore: when an entry cannot be put back, the load paths are left (no entry without its path, BUG-3)", async () => {
  const f = fakeClaw({ plugins: {} }, { failValidate: true });
  const run = async (args) => (args[1] === "unset" && String(args[2]).startsWith("plugins.entries.") ? { code: 1, output: "locked" } : f.run(args));
  const r = await applyProtectionPlugins(run, { BASHT_PROTECTION_PLUGINS: "on" }, quiet, { appDir: "/app" });
  assert.equal(r.changed, false);
  assert.deepEqual(f.cfg.plugins.load.paths, [G, T], "paths kept because the entries are still there");
});
