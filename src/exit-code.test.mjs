// B6-0: a child killed by a signal is never a success (src/exit-code.js, used by runCmd in src/server.js).
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import { test } from "node:test";
import { applyAgentAdminTools } from "./agent-admin-tools.js";
import { exitCodeOf } from "./exit-code.js";
import { applyProtectionPlugins } from "./protection-plugins.js";

const quiet = { info() {}, warn() {} };
/** The same close handling as runCmd: spawn, collect, resolve {code, output, signal}. */
const runChild = (code) => new Promise((resolve) => {
  const p = spawn(process.execPath, ["-e", code]);
  let out = "";
  p.stdout.on("data", (d) => { out += d; });
  p.on("close", (c, signal) => resolve({ rawCode: c, code: exitCodeOf(c, signal), output: out, signal: signal ?? null }));
});

test("exitCodeOf: a normal exit keeps its code; a signal is 128 + its number; nothing is ever 0 by default", () => {
  assert.equal(exitCodeOf(0, null), 0);
  assert.equal(exitCodeOf(2, null), 2);
  assert.equal(exitCodeOf(1, "SIGTERM"), 1, "a numeric code wins");
  assert.equal(exitCodeOf(null, "SIGKILL"), 137);
  assert.equal(exitCodeOf(null, "SIGTERM"), 143);
  assert.equal(exitCodeOf(null, "SIGHUP"), 129);
  assert.equal(exitCodeOf(null, "SIGNOPE"), 1);
  assert.equal(exitCodeOf(null, null), 1);
  assert.equal(exitCodeOf(undefined, undefined), 1);
});

test("a real child that kills itself with SIGKILL or SIGTERM reports a non-zero code and keeps the signal", async () => {
  const k = await runChild('process.stdout.write("x"); process.kill(process.pid, "SIGKILL"); setTimeout(() => {}, 5000);');
  assert.equal(k.rawCode, null, "the OS says: no exit code");
  assert.equal(k.signal, "SIGKILL");
  assert.equal(k.code, 137);
  assert.notEqual(k.code, 0);
  const t = await runChild('process.kill(process.pid, "SIGTERM"); setTimeout(() => {}, 5000);');
  assert.equal(t.signal, "SIGTERM");
  assert.equal(t.code, 143);
  const ok = await runChild('process.stdout.write("fine")');
  assert.deepEqual([ok.code, ok.signal, ok.output], [0, null, "fine"]);
  const bad = await runChild("process.exit(3)");
  assert.deepEqual([bad.code, bad.signal], [3, null]);
});

test("the wrapper's runCmd uses it (a killed child is never `code ?? 0`), and every caller checks the code, not a clean exit by default", () => {
  const server = fs.readFileSync(new URL("./server.js", import.meta.url), "utf8");
  const fn = server.slice(server.indexOf("function runCmd("), server.indexOf("const VALID_AUTH_CHOICES"));
  assert.ok(fn.includes("code: exitCodeOf(code, signal)") && fn.includes("signal: signal ?? null"));
  assert.ok(!/code \?\? 0/.test(fn));
  assert.ok(server.includes('import { exitCodeOf } from "./exit-code.js";'));
  // the one caller that kills on purpose (the readiness gate's CLI, killSignal SIGKILL after 60 s) still sees `signal` and refuses
  assert.ok(server.includes('{ timeout: 60_000, killSignal: "SIGKILL" }') && server.includes("if (r.signal) throw new Error("));
});

test("applyAgentAdminTools and applyProtectionPlugins treat a signal-killed `openclaw config` as a failure (137), not as success", async () => {
  const killed = { code: exitCodeOf(null, "SIGKILL"), output: "", signal: "SIGKILL" };
  // protection plugins: a killed read stops before any write; a killed write is put back and reported
  const calls = [];
  const readKilled = async (args) => { calls.push(args); return killed; };
  const r1 = await applyProtectionPlugins(readKilled, { BASHT_PROTECTION_PLUGINS: "on" }, quiet, { appDir: "/app" });
  assert.equal(r1.changed, false); assert.ok(r1.error);
  assert.ok(!calls.some((c) => c[1] === "set"));
  const state = {};
  const writeKilled = async (args) => {
    if (args[1] === "get") return { code: 1, output: JSON.stringify({ ok: false, error: { message: `Config path is valid but unset: ${args[2]}. x` } }) };
    // the killed `config set` did not write; the load paths write before it succeeded and must be put back
    if (args[1] === "set") { if (args[2] !== "plugins.load.paths") return killed; state[args[2]] = args[3]; return { code: 0, output: "" }; }
    if (args[1] === "unset") { delete state[args[2]]; return { code: 0, output: "" }; }
    return { code: 0, output: "" };
  };
  const r2 = await applyProtectionPlugins(writeKilled, { BASHT_PROTECTION_PLUGINS: "on" }, quiet, { appDir: "/app" });
  assert.equal(r2.changed, false); assert.match(r2.error, /exit 137/);
  assert.deepEqual(state, {}, "the earlier write was put back");
  // agent admin tools: a killed set is a failed set
  const r3 = await applyAgentAdminTools(async (args) => (args[1] === "get" ? { code: 1, output: JSON.stringify({ ok: false, error: { message: "Config path is valid but unset: tools.deny. x" } }) } : killed),
    { BASHT_AGENT_ADMIN_TOOLS: "deny" }, quiet, { stateDir: fs.mkdtempSync("/tmp/exit-code-state-") });
  assert.equal(r3.changed, false); assert.match(r3.error, /137/);
  const r4 = await applyAgentAdminTools(async () => killed, { BASHT_AGENT_ADMIN_TOOLS: "deny" }, quiet, { stateDir: fs.mkdtempSync("/tmp/exit-code-state-") });
  assert.equal(r4.changed, false); assert.ok(r4.error || r4.denied === false);
});
