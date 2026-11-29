// The threads readiness gate (owner review #3, item 1): every protection verified on the running gateway, or no threads.
import assert from "node:assert/strict";
import { test } from "node:test";
import { CHECK_IDS, GUARD_ID, PROTECTION_RPC, RETRY_CLOSED_MS, THREAD_TOOLS_ID, VERIFY_EVERY_MS, checkPlugin, checkToolsDeny, createThreadsProtection,
  expectedProtection, jsonOf, verifyProtection } from "./threads-protection.js";
import { ALLOWLIST_STAMP, GUARD_PRIORITY } from "./plugins/basht-resume-guard.mjs";

const EXP = expectedProtection();
const SECRET = "synthetic-config-token-must-never-show-0123456789";

/** A healthy gateway; each mutate(world) breaks one thing. */
function world() {
  const deny = ["gateway", "openclaw", "plugins"];
  return {
    env: { BASHT_THREADS: "on", BASHT_AGENT_ADMIN_TOOLS: "deny" },
    config: { runtimeConfig: { tools: { deny: [...deny] }, gateway: { auth: { token: SECRET } } }, resolved: { tools: { deny: [...deny] } } },
    live: { [GUARD_ID]: { ok: true, plugin: { id: GUARD_ID, installed: true, enabled: true } }, [THREAD_TOOLS_ID]: { ok: true, plugin: { id: THREAD_TOOLS_ID, installed: true, enabled: true } } },
    runtime: {
      [GUARD_ID]: { plugin: { id: GUARD_ID, enabled: true, status: "loaded", activated: true, source: EXP.guardSource,
        description: `Fresh owner approval … (D-B4-9). allowlist=${EXP.stamp}` },
      typedHooks: [{ name: "before_agent_run", priority: GUARD_PRIORITY }, { name: "before_tool_call", priority: GUARD_PRIORITY }] },
      [THREAD_TOOLS_ID]: { plugin: { id: THREAD_TOOLS_ID, enabled: true, status: "loaded", activated: true, source: EXP.threadToolsSource, description: "Narrows…" },
        typedHooks: [{ name: "before_tool_call" }] },
    },
    throws: new Set(), // "config.get" | "inspect:<id>" | "runtime:<id>"
    calls: [],
  };
}
function deps(w) {
  return {
    env: w.env,
    gatewayCall: async (method, params) => {
      w.calls.push(method);
      assert.ok(PROTECTION_RPC.includes(method), `only ${PROTECTION_RPC}`);
      if (method === "config.get") { if (w.throws.has("config.get")) throw new Error("gateway down"); return structuredClone(w.config); }
      if (w.throws.has(`inspect:${params.pluginId}`)) throw new Error("no answer");
      return structuredClone(w.live[params.pluginId] ?? { ok: false, error: { type: "not_found" } });
    },
    runCli: async (args) => {
      w.calls.push(args.join(" "));
      assert.deepEqual([args[0], args[1], args[3], args[4]], ["plugins", "inspect", "--runtime", "--json"]);
      if (w.throws.has(`runtime:${args[2]}`)) throw new Error("spawn failed");
      const r = w.runtime[args[2]];
      return { code: r ? 0 : 1, output: r ? `[plugins] warning: something\n${JSON.stringify(r, null, 2)}\n` : "not found" };
    },
  };
}
const verdict = (checks) => Object.fromEntries(checks.map((c) => [c.id, c.ok ? "ok" : c.reason]));
const ALL_OK = Object.fromEntries(CHECK_IDS.map((id) => [id, "ok"]));

test("all protections verified: every check ok (and the checks are exactly the four, in order)", async () => {
  const checks = await verifyProtection(deps(world()));
  assert.deepEqual(checks.map((c) => c.id), ["admin_tools_mode", "tools_deny", "resume_guard", "thread_tools"]);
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
  ["tools_deny", "config_unreadable", (w) => { delete w.config.runtimeConfig; }],
  ["tools_deny", "config_read_failed", (w) => { w.throws.add("config.get"); }],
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
  ["resume_guard", "guard_hook_priority", (w) => { w.runtime[GUARD_ID].typedHooks[1].priority = 0; }],
  ["resume_guard", "guard_stamp_missing", (w) => { w.runtime[GUARD_ID].plugin.description = "Fresh owner approval (D-B4-9)."; }],
  ["resume_guard", "guard_stamp_mismatch", (w) => { w.runtime[GUARD_ID].plugin.description = "x allowlist=463#000000000000"; }],
  ["resume_guard", "guard_stamp_mismatch", (w) => { w.runtime[GUARD_ID].plugin.description = "x allowlist=unavailable:malformed"; }],
  ["thread_tools", "thread_tools_live_read_failed", (w) => { w.throws.add(`inspect:${THREAD_TOOLS_ID}`); }],
  ["thread_tools", "thread_tools_disabled", (w) => { w.live[THREAD_TOOLS_ID].plugin.enabled = false; }],
  ["thread_tools", "thread_tools_runtime_read_failed", (w) => { w.throws.add(`runtime:${THREAD_TOOLS_ID}`); }],
  ["thread_tools", "thread_tools_not_loaded", (w) => { w.runtime[THREAD_TOOLS_ID].plugin.status = "disabled"; }],
  ["thread_tools", "thread_tools_hook_missing", (w) => { w.runtime[THREAD_TOOLS_ID].typedHooks = []; }],
  ["thread_tools", "thread_tools_source_mismatch", (w) => { w.runtime[THREAD_TOOLS_ID].plugin.source = "/nonexistent/basht-thread-tools.mjs"; }],
];
for (const [id, reason, mutate] of BREAKS) {
  test(`one failure alone: ${id} -> ${reason}; the gate stays closed, the other checks ok`, async () => {
    const w = world(); mutate(w);
    const checks = await verifyProtection(deps(w));
    assert.deepEqual(verdict(checks), { ...ALL_OK, [id]: reason });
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

test("wiring (server.js): gate created only with the flag on, passed to the bridge, verified after every gateway start, closed on exit/restart", async () => {
  const src = (await import("node:fs")).readFileSync(new URL("./server.js", import.meta.url), "utf8");
  assert.match(src, /const threadsGate = BASHT_THREADS_ON && [^\n]*\? createThreadsProtection\(\{/);
  assert.match(src, /gatewayCall: \(method, params\) => \(PROTECTION_RPC\.includes\(method\) \? appBridgeCliCall\(method, params\) : Promise\.reject/);
  assert.match(src, /createAppBridge\(\{[\s\S]{0,400}\n  threadsGate,\n/);
  const ready = src.indexOf("const ready = await waitForGatewayReady({ timeoutMs: 60_000 });");
  const startAt = src.indexOf('void threadsGate?.start("gateway_start");');
  assert.ok(ready > 0 && startAt > ready && startAt - ready < 700, "start/kick right after the gateway is ready (boot, restart, auto-restart)");
  assert.match(src, /if \(wasCurrentProcess\) threadsGate\?\.invalidate\("gateway_exit"\);/);
  assert.match(src, /async function restartGateway\(\) \{\n  threadsGate\?\.invalidate\("gateway_restart"\);/);
  assert.deepEqual([...PROTECTION_RPC], ["config.get", "plugins.inspect"]);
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
  assert.match(src, /verify\(\{ env, gatewayCall, runCli, expected: exp \}\)/);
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
