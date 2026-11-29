// D-B4-12: the agent's plugin/gateway admin tools are denied through tools.deny, behind BASHT_AGENT_ADMIN_TOOLS (default: no change).
// The fake CLI answers exactly as OpenClaw 2026.11.10 does (captured in the engine-cond lab, cli-probe): an unset path exits 1 with
// the JSON error on stdout; `config set` prints "Updated tools.deny. …"; `config get` prints the JSON value.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { ADMIN_TOOLS, AGENT_ADMIN_TOOLS_ENV, adminToolsDenied, adminToolsMode, applyAgentAdminTools, parseConfigGet, planDeny } from "./agent-admin-tools.js";

const UNSET = JSON.stringify({ ok: false, error: { type: "cli_error", message: "Config path is valid but unset: tools.deny. The runtime default applies until you set an authored value with openclaw config set tools.deny <value>." } }, null, 2);
const quiet = { info() {}, warn() {} };
/** A fake `openclaw` holding one tools.deny value; records every call. */
function fakeCli(initial, { failSet = false, getError = null, warnings = "" } = {}) {
  const st = { value: initial, calls: [] };
  st.run = async (args) => {
    st.calls.push(args.join(" "));
    if (args[0] === "config" && args[1] === "get") {
      if (getError) return getError;
      return st.value === undefined ? { code: 1, output: `${UNSET}\n` } : { code: 0, output: `${warnings}${JSON.stringify(st.value, null, 2)}\n` };
    }
    if (args[0] === "config" && args[1] === "set") {
      if (failSet) return { code: 1, output: "Config validation failed\n" };
      st.value = JSON.parse(args[3]); return { code: 0, output: "Updated tools.deny. Change will apply without restarting the gateway.\n" };
    }
    if (args[0] === "config" && args[1] === "unset") { st.value = undefined; return { code: 0, output: "Removed tools.deny.\n" }; }
    return { code: 2, output: "unexpected" };
  };
  return st;
}
const env = (v) => (v === undefined ? {} : { [AGENT_ADMIN_TOOLS_ENV]: v });

test("default OFF: unset or any other value changes nothing (not even a read)", async () => {
  for (const v of [undefined, "", "on", "DENY", "deny ", "true", "1", "off"]) {
    const cli = fakeCli(undefined);
    const r = await applyAgentAdminTools(cli.run, env(v), quiet);
    assert.deepEqual(r, { mode: null, changed: false }, String(v));
    assert.deepEqual(cli.calls, [], `${v}: no CLI call`);
    assert.equal(adminToolsMode(env(v)), null);
  }
  assert.deepEqual([...ADMIN_TOOLS], ["gateway", "openclaw", "plugins"]);
});

test("deny: unset -> the three are set; existing entries are kept; applying again writes nothing (idempotent)", async () => {
  const a = fakeCli(undefined);
  assert.deepEqual(await applyAgentAdminTools(a.run, env("deny"), quiet), { mode: "deny", changed: true, denied: true });
  assert.deepEqual(a.value, ["gateway", "openclaw", "plugins"]);
  assert.ok(a.calls.includes('config set tools.deny ["gateway","openclaw","plugins"] --strict-json'));
  const n = a.calls.length;
  assert.deepEqual(await applyAgentAdminTools(a.run, env("deny"), quiet), { mode: "deny", changed: false, denied: true });
  assert.ok(!a.calls.slice(n).some((c) => c.startsWith("config set")), "no second write");
  const b = fakeCli(["browser", "Plugins"]);
  await applyAgentAdminTools(b.run, env("deny"), quiet);
  assert.deepEqual(b.value, ["browser", "Plugins", "gateway", "openclaw"], "merged, case-insensitive, order kept");
  const c = fakeCli([], { warnings: "[config] warnings: plugins.entries.x: settings cannot be checked\n" });
  await applyAgentAdminTools(c.run, env("deny"), quiet);
  assert.deepEqual(c.value, ["gateway", "openclaw", "plugins"], "warning lines before the JSON are skipped");
});

test("allow (the rollback) removes exactly the three; an emptied list is unset; other entries stay", async () => {
  const a = fakeCli(["gateway", "openclaw", "plugins"]);
  assert.deepEqual(await applyAgentAdminTools(a.run, env("allow"), quiet), { mode: "allow", changed: true, denied: false });
  assert.equal(a.value, undefined); assert.ok(a.calls.includes("config unset tools.deny"));
  const b = fakeCli(["browser", "GATEWAY", "openclaw", "plugins", "canvas"]);
  await applyAgentAdminTools(b.run, env("allow"), quiet);
  assert.deepEqual(b.value, ["browser", "canvas"]);
  const c = fakeCli(undefined);
  assert.deepEqual(await applyAgentAdminTools(c.run, env("allow"), quiet), { mode: "allow", changed: false, denied: false });
  assert.ok(!c.calls.some((x) => /config (set|unset)/.test(x)));
});

test("fail safe: an unreadable or unexpected current value is never overwritten", async () => {
  for (const initial of [{ a: 1 }, "plugins", 5, [1, "x"], null]) {
    const cli = fakeCli(initial);
    const r = await applyAgentAdminTools(cli.run, env("deny"), quiet);
    assert.equal(r.changed, false); assert.ok(r.error, JSON.stringify(initial));
    assert.ok(!cli.calls.some((x) => /config (set|unset)/.test(x)), `${JSON.stringify(initial)}: nothing written`);
  }
  for (const getError of [{ code: 1, output: "Gateway token missing\n" }, { code: 2, output: "" }, { code: 0, output: "not json at all\n" }, { code: 1, output: "Config path is valid but unset: tools.denyX." }]) {
    const cli = fakeCli(undefined, { getError });
    assert.ok((await applyAgentAdminTools(cli.run, env("deny"), quiet)).error, JSON.stringify(getError));
    assert.ok(!cli.calls.some((x) => /config (set|unset)/.test(x)));
  }
  const failing = fakeCli(undefined, { failSet: true });
  assert.match((await applyAgentAdminTools(failing.run, env("deny"), quiet)).error, /config set exit 1/);
  const throwing = { run: async () => { throw new Error("spawn failed"); } };
  assert.deepEqual(await applyAgentAdminTools(throwing.run, env("deny"), quiet), { mode: "deny", changed: false, error: "exception" });
  // read-back that does not show the denial is reported, never assumed
  const liar = fakeCli(undefined); const orig = liar.run;
  liar.run = async (a) => (a[1] === "set" ? { code: 0, output: "ok" } : orig(a));
  assert.equal((await applyAgentAdminTools(liar.run, env("deny"), quiet)).error, "read-back mismatch");
});

test("parse and plan helpers", () => {
  assert.deepEqual(parseConfigGet(1, UNSET), { state: "unset" });
  assert.deepEqual(parseConfigGet(1, "Config path is valid but unset: tools.deny. text"), { state: "unset" });
  assert.deepEqual(parseConfigGet(0, '\u001b[33m[warn]\u001b[0m x\n["a"]\n'), { state: "value", value: ["a"] });
  assert.equal(parseConfigGet(1, "boom").state, "error");
  assert.deepEqual(planDeny({ state: "unset" }, null), { write: false });
  assert.equal(adminToolsDenied({ state: "value", value: ["*"] }), true);
  assert.equal(adminToolsDenied({ state: "value", value: ["plugins", "gateway"] }), false, "all three are required");
  assert.equal(adminToolsDenied({ state: "unset" }), false);
});

test("wiring: the wrapper applies it before every gateway start; nothing in the repo turns it on", () => {
  const server = fs.readFileSync(new URL("./server.js", import.meta.url), "utf8");
  const fn = server.slice(server.indexOf("async function ensureGatewayRunning()"), server.indexOf("function isGatewayStarting()"));
  const at = fn.indexOf("await applyAgentAdminTools((args) => runCmd(OPENCLAW_NODE, clawArgs(args)), process.env, log);");
  assert.ok(at > 0, "called in ensureGatewayRunning");
  assert.ok(at < fn.indexOf("await startGateway();"), "before the gateway starts");
  for (const f of ["Dockerfile", "railway.toml", "entrypoint.sh", "compose.dev.yml"]) {
    const p = new URL(`../${f}`, import.meta.url);
    if (fs.existsSync(p)) assert.ok(!fs.readFileSync(p, "utf8").includes(AGENT_ADMIN_TOOLS_ENV), `${f} must not set it`);
  }
});

test("operator CLI (node src/agent-admin-tools.js status|deny|allow) against a stub openclaw with the real output shapes", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "d-b4-12-"));
  const store = path.join(dir, "deny.json"), log = path.join(dir, "calls.log");
  const stub = path.join(dir, "openclaw");
  fs.writeFileSync(stub, `#!/usr/bin/env node
const fs = require("fs"); const a = process.argv.slice(2); fs.appendFileSync(${JSON.stringify(log)}, a.join(" ") + "\\n");
const has = fs.existsSync(${JSON.stringify(store)});
if (a[1] === "get") { if (!has) { process.stdout.write(${JSON.stringify(UNSET)} + "\\n"); process.exit(1); } process.stdout.write(fs.readFileSync(${JSON.stringify(store)}, "utf8")); process.exit(0); }
if (a[1] === "set") { fs.writeFileSync(${JSON.stringify(store)}, JSON.stringify(JSON.parse(a[3]), null, 2) + "\\n"); console.log("Updated tools.deny. Change will apply without restarting the gateway."); process.exit(0); }
if (a[1] === "unset") { fs.rmSync(${JSON.stringify(store)}, { force: true }); console.log("Removed tools.deny."); process.exit(0); }
process.exit(2);`, { mode: 0o755 });
  const cli = (cmd) => spawnSync(process.execPath, [new URL("./agent-admin-tools.js", import.meta.url).pathname, cmd], { env: { ...process.env, OPENCLAW_BIN: stub }, encoding: "utf8" });
  try {
    let r = cli("status"); assert.equal(r.status, 0); assert.deepEqual(JSON.parse(r.stdout), { state: "unset", value: null, adminToolsDenied: false });
    r = cli("deny"); assert.equal(r.status, 0, r.stderr); assert.equal(JSON.parse(r.stdout.trim().split("\n").at(-1)).denied, true);
    assert.deepEqual(JSON.parse(fs.readFileSync(store, "utf8")), ["gateway", "openclaw", "plugins"]);
    r = cli("status"); assert.equal(JSON.parse(r.stdout).adminToolsDenied, true);
    r = cli("allow"); assert.equal(r.status, 0); assert.equal(fs.existsSync(store), false, "rolled back to unset");
    assert.equal(cli("bogus").status, 2);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
