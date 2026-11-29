// D-B4-12: the agent's plugin/gateway admin tools are denied through tools.deny, behind BASHT_AGENT_ADMIN_TOOLS (default: no change).
// The fake CLI answers exactly as OpenClaw 2026.11.10 does (captured in the engine-cond lab, cli-probe): an unset path exits 1 with
// the JSON error on stdout; `config set` prints "Updated tools.deny. …"; `config get` prints the JSON value.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { after, test } from "node:test";
import { ADMIN_TOOLS, AGENT_ADMIN_TOOLS_ENV, STATE_FILE, adminToolsDenied, adminToolsMode, applyAgentAdminTools as apply0, parseConfigGet, planDeny, readState, writeState } from "./agent-admin-tools.js";

const made = [];
const tmpState = () => { const d = fs.mkdtempSync(path.join(os.tmpdir(), "aat-state-")); made.push(d); return d; };
after(() => { for (const d of made) { try { fs.chmodSync(d, 0o700); } catch { /* gone */ } fs.rmSync(d, { recursive: true, force: true }); } });
let SD = tmpState();
const applyAgentAdminTools = (run, e, l, o = { stateDir: SD }) => apply0(run, e, l, o);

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

test("review #2 exact rollback: deny records only what it ADDED; allow removes only that; pre-existing entries survive", async () => {
  SD = tmpState();
  const a = fakeCli(["browser", "gateway"]);
  assert.equal((await applyAgentAdminTools(a.run, env("deny"), quiet)).denied, true);
  assert.deepEqual(a.value, ["browser", "gateway", "openclaw", "plugins"]);
  const st = readState(SD);
  assert.deepEqual({ prior: st.prior, added: st.added }, { prior: ["browser", "gateway"], added: ["openclaw", "plugins"] });
  const r = await applyAgentAdminTools(a.run, env("allow"), quiet);
  assert.deepEqual(a.value, ["browser", "gateway"], "a pre-existing gateway deny survives deny -> allow");
  assert.deepEqual(r.diff, { removed: ["openclaw", "plugins"], keptOwnerAdditions: [], ownerRemovedFromSnapshot: [], alreadyGone: [] });
  assert.equal(fs.existsSync(path.join(SD, STATE_FILE)), false, "the record is gone after a complete rollback");
  // case: a pre-existing "Plugins" is not recorded and stays
  SD = tmpState(); const c = fakeCli(["Plugins"]);
  await applyAgentAdminTools(c.run, env("deny"), quiet); assert.deepEqual(readState(SD).added, ["gateway", "openclaw"]);
  await applyAgentAdminTools(c.run, env("allow"), quiet); assert.deepEqual(c.value, ["Plugins"]);
});

test("review #2: unset -> deny -> allow -> unset; repeated deny/allow; a second allow removes nothing", async () => {
  SD = tmpState();
  const a = fakeCli(undefined);
  await applyAgentAdminTools(a.run, env("deny"), quiet);
  assert.deepEqual(readState(SD).prior, null);
  const rec = fs.readFileSync(path.join(SD, STATE_FILE), "utf8");
  assert.equal((await applyAgentAdminTools(a.run, env("deny"), quiet)).changed, false);
  assert.equal(fs.readFileSync(path.join(SD, STATE_FILE), "utf8"), rec, "a no-op deny keeps the first snapshot");
  await applyAgentAdminTools(a.run, env("allow"), quiet);
  assert.equal(a.value, undefined, "back to unset"); assert.ok(a.calls.includes("config unset tools.deny"));
  const again = await applyAgentAdminTools(a.run, env("allow"), quiet);
  assert.deepEqual(again, { mode: "allow", changed: false, denied: false, note: "no_state" });
  a.value = ["gateway"]; // the owner adds a gateway deny of their own later
  assert.equal((await applyAgentAdminTools(a.run, env("allow"), quiet)).changed, false);
  assert.deepEqual(a.value, ["gateway"], "without a record nothing is ever removed");
  await applyAgentAdminTools(a.run, env("deny"), quiet);
  assert.deepEqual(readState(SD), { prior: ["gateway"], added: ["openclaw", "plugins"], at: readState(SD).at }, "a fresh activation takes a fresh snapshot");
  // [] (not unset) before activation comes back as []
  SD = tmpState(); const e = fakeCli([]);
  await applyAgentAdminTools(e.run, env("deny"), quiet); await applyAgentAdminTools(e.run, env("allow"), quiet);
  assert.deepEqual(e.value, []);
});

test("review #2: owner edits between deny and allow are kept and reported; a re-added entry stays recorded", async () => {
  SD = tmpState();
  const a = fakeCli(["browser"]);
  await applyAgentAdminTools(a.run, env("deny"), quiet);
  a.value = ["canvas", "gateway", "OpenClaw", "plugins"]; // owner: added canvas, removed browser (snapshot), kept the rest
  const r = await applyAgentAdminTools(a.run, env("allow"), quiet);
  assert.deepEqual(a.value, ["canvas"]);
  assert.deepEqual(r.diff, { removed: ["gateway", "OpenClaw", "plugins"], keptOwnerAdditions: ["canvas"], ownerRemovedFromSnapshot: ["browser"], alreadyGone: [] });
  // the owner removed "plugins" after deny; the next deny re-adds it and it stays recorded as ours
  SD = tmpState(); const b = fakeCli(undefined);
  await applyAgentAdminTools(b.run, env("deny"), quiet);
  b.value = ["gateway", "openclaw"];
  await applyAgentAdminTools(b.run, env("deny"), quiet);
  assert.deepEqual(readState(SD).added, ["gateway", "openclaw", "plugins"]);
  b.value = ["gateway", "plugins"]; // and removed openclaw by hand before the rollback
  const r2 = await applyAgentAdminTools(b.run, env("allow"), quiet);
  assert.equal(b.value, undefined); assert.deepEqual(r2.diff.alreadyGone, ["openclaw"]);
});

test("review #3: an entry that is in the snapshot is NEVER removed, even if a (hand-written) record also lists it as added", async () => {
  SD = tmpState();
  fs.writeFileSync(path.join(SD, STATE_FILE), JSON.stringify({ version: 1, prior: ["Gateway"], added: ["gateway", "openclaw", "plugins"], at: "x" }));
  const a = fakeCli(["Gateway", "openclaw", "plugins"]);
  const r = await applyAgentAdminTools(a.run, env("allow"), quiet);
  assert.deepEqual(a.value, ["Gateway"], "the pre-activation entry survives the rollback");
  assert.deepEqual(r.diff.removed, ["openclaw", "plugins"]);
});

test("review #2: a missing or corrupt record removes nothing (reported); deny still protects and leaves a corrupt record untouched", async () => {
  for (const bad of ["{", "[]", '{"version":2,"prior":null,"added":["plugins"]}', '{"version":1,"prior":null,"added":["browser"]}', '{"version":1,"prior":"x","added":[]}', '{"version":1,"added":["plugins"]}']) {
    SD = tmpState(); fs.writeFileSync(path.join(SD, STATE_FILE), bad);
    const a = fakeCli(["gateway", "openclaw", "plugins", "browser"]);
    const r = await applyAgentAdminTools(a.run, env("allow"), quiet);
    assert.equal(r.error, "state_corrupt", bad); assert.equal(r.changed, false);
    assert.deepEqual(a.value, ["gateway", "openclaw", "plugins", "browser"], `${bad}: nothing removed`);
    const d = fakeCli(undefined);
    const rd = await applyAgentAdminTools(d.run, env("deny"), quiet);
    assert.equal(rd.denied, true); assert.equal(rd.error, "state_corrupt");
    assert.equal(fs.readFileSync(path.join(SD, STATE_FILE), "utf8"), bad, "left untouched");
  }
  SD = tmpState();
  const none = fakeCli(["gateway", "openclaw", "plugins"]);
  assert.equal((await applyAgentAdminTools(none.run, env("allow"), quiet)).note, "no_state");
  assert.deepEqual(none.value, ["gateway", "openclaw", "plugins"], "no record: nothing removed");
});

test("review #2: the record is written atomically (no temp file left, mode 0600) and only after a successful write", async () => {
  SD = tmpState();
  const failing = fakeCli(undefined, { failSet: true });
  await applyAgentAdminTools(failing.run, env("deny"), quiet);
  assert.deepEqual(fs.readdirSync(SD), [], "no record when the config write failed");
  const a = fakeCli(undefined);
  await applyAgentAdminTools(a.run, env("deny"), quiet);
  assert.deepEqual(fs.readdirSync(SD), [STATE_FILE]);
  assert.equal(fs.statSync(path.join(SD, STATE_FILE)).mode & 0o777, 0o600);
  const blocked = path.join(tmpState(), "not-a-dir"); fs.writeFileSync(blocked, "x");
  const b = fakeCli(undefined);
  const r = await apply0(b.run, env("deny"), quiet, { stateDir: blocked });
  assert.equal(r.denied, true, "the protection is applied anyway");
  assert.ok(["state_unreadable", "state_write_failed"].includes(r.error), `reported: ${r.error}`);
  assert.equal((await apply0(b.run, env("allow"), quiet, { stateDir: blocked })).changed, false, "and allow then removes nothing");
  assert.deepEqual(b.value, ["gateway", "openclaw", "plugins"]);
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
  assert.deepEqual(planDeny({ state: "unset" }), { write: true, value: ["gateway", "openclaw", "plugins"], missing: ["gateway", "openclaw", "plugins"] });
  assert.equal(adminToolsDenied({ state: "value", value: ["*"] }), true);
  assert.equal(adminToolsDenied({ state: "value", value: ["plugins", "gateway"] }), false, "all three are required");
  assert.equal(adminToolsDenied({ state: "unset" }), false);
});

test("wiring: the wrapper applies it before every gateway start; nothing in the repo turns it on", () => {
  const server = fs.readFileSync(new URL("./server.js", import.meta.url), "utf8");
  const fn = server.slice(server.indexOf("async function ensureGatewayRunning()"), server.indexOf("function isGatewayStarting()"));
  const at = fn.indexOf("await applyAgentAdminTools((args) => runCmd(OPENCLAW_NODE, clawArgs(args)), process.env, log, { stateDir: STATE_DIR });");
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
  const sd = path.join(dir, "state");
  const cli = (cmd) => spawnSync(process.execPath, [new URL("./agent-admin-tools.js", import.meta.url).pathname, cmd], { env: { ...process.env, OPENCLAW_BIN: stub, OPENCLAW_STATE_DIR: sd }, encoding: "utf8" });
  try {
    let r = cli("status"); assert.equal(r.status, 0); assert.deepEqual(JSON.parse(r.stdout), { state: "unset", value: null, adminToolsDenied: false, rollback: { error: "no_state" } });
    r = cli("deny"); assert.equal(r.status, 0, r.stderr); assert.equal(JSON.parse(r.stdout.trim().split("\n").at(-1)).denied, true);
    assert.deepEqual(JSON.parse(fs.readFileSync(store, "utf8")), ["gateway", "openclaw", "plugins"]);
    r = cli("status"); assert.equal(JSON.parse(r.stdout).adminToolsDenied, true); assert.deepEqual(JSON.parse(r.stdout).rollback.added, ["gateway", "openclaw", "plugins"]);
    r = cli("allow"); assert.equal(r.status, 0); assert.equal(fs.existsSync(store), false, "rolled back to unset");
    assert.equal(cli("bogus").status, 2);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("Codex P2: a read-back that fails after a successful set still records every addition; a later allow removes them exactly", async () => {
  SD = tmpState();
  const cli = fakeCli(["exec"]);
  const run0 = cli.run;
  let failNextGet = false;
  cli.run = async (args) => {
    if (args[0] === "config" && args[1] === "set") { const r = await run0(args); failNextGet = true; return r; }
    if (args[0] === "config" && args[1] === "get" && failNextGet) { failNextGet = false; cli.calls.push(args.join(" ")); return { code: 1, output: "gateway busy\n" }; }
    return run0(args);
  };
  const r = await applyAgentAdminTools(cli.run, env("deny"), quiet);
  assert.equal(r.changed, true);
  assert.deepEqual(cli.value, ["exec", "gateway", "openclaw", "plugins"], "the write itself happened");
  const st = readState(SD);
  assert.deepEqual(st.prior, ["exec"]);
  assert.deepEqual([...st.added].sort(), ["gateway", "openclaw", "plugins"], "the additions are owned by the record, not lost");
  const again = await applyAgentAdminTools(cli.run, env("deny"), quiet); // a later deny: nothing to add, record kept
  assert.equal(again.changed, false);
  assert.deepEqual([...readState(SD).added].sort(), ["gateway", "openclaw", "plugins"]);
  const a = await applyAgentAdminTools(cli.run, env("allow"), quiet);
  assert.deepEqual(cli.value, ["exec"], "exact rollback: back to the snapshot");
  assert.deepEqual([...a.diff.removed].sort(), ["gateway", "openclaw", "plugins"]);
  SD = tmpState();
});

test("review M6: the record is written BEFORE the config write: a crash right after the write leaves additions that allow still removes exactly", async () => {
  SD = tmpState();
  const cli = fakeCli(["exec"]);
  const run0 = cli.run;
  let crash = true;
  // the "crash": the config write lands, then the wrapper dies before it reads back or records anything
  cli.run = async (args) => { const r = await run0(args); if (crash && args[0] === "config" && args[1] === "set") { crash = false; throw new Error("SIGKILL"); } return r; };
  const r = await applyAgentAdminTools(cli.run, env("deny"), quiet);
  assert.equal(r.error, "exception");
  assert.deepEqual(cli.value, ["exec", "gateway", "openclaw", "plugins"], "the write happened");
  const st = readState(SD);
  assert.deepEqual(st.prior, ["exec"]); assert.deepEqual([...st.added].sort(), ["gateway", "openclaw", "plugins"], "recorded before the write");
  const a = await applyAgentAdminTools(cli.run, env("allow"), quiet);
  assert.deepEqual(cli.value, ["exec"], "exact rollback");
  assert.deepEqual([...a.diff.removed].sort(), ["gateway", "openclaw", "plugins"]);
  // a write that FAILS restores the previous record (here: none)
  SD = tmpState();
  const failing = fakeCli(["exec"], { failSet: true });
  await applyAgentAdminTools(failing.run, env("deny"), quiet);
  assert.deepEqual(fs.readdirSync(SD), [], "no record left by a failed write");
  // … and an existing record is put back exactly as it was (here the planned one would have recorded all three)
  writeState(SD, { prior: [], added: ["gateway"], at: "2026-11-29T00:00:00.000Z" });
  const ok = fakeCli([], { failSet: true });
  await applyAgentAdminTools(ok.run, env("deny"), quiet);
  assert.deepEqual(readState(SD), { prior: [], added: ["gateway"], at: "2026-11-29T00:00:00.000Z" });
  SD = tmpState();
});
