// BASHT independent conversations: the READINESS GATE (owner review of PR #62, item 1: "failure blocks threads, never the service").
//
// With BASHT_THREADS=on the thread capability ids and the /threads/* routes are exposed ONLY while every protection the threads
// release depends on is verified on the RUNNING gateway:
//   admin_tools_mode  BASHT_AGENT_ADMIN_TOOLS=deny (D-B4-12). Required while threads are on: the wrapper then re-applies the deny at
//                     every gateway start, and `allow` (which removes it) closes the gate. Unset or "allow" = closed.
//   tools_deny        `gateway call config.get`: gateway, openclaw and plugins are in tools.deny BOTH in the gateway's applied
//                     runtime config and in the config file it will load on its next start.
//   resume_guard      basht-resume-guard (D-B4-9): live `gateway call plugins.inspect` says enabled + installed, and
//                     `openclaw plugins inspect --runtime` says loaded + activated from the wrapper's own file, with before_agent_run
//                     and before_tool_call at GUARD_PRIORITY and the allowlist stamp of the committed Daftra read allowlist.
//   thread_tools      basht-thread-tools (D-B4-11): the same, with its before_tool_call hook.
// Anything else (a check fails, a read fails, the verifier throws, the gateway is restarting, nothing verified yet) = CLOSED. A closed
// gate never touches the legacy conversation, the other routes or the gateway: /status keeps answering, legacy /send keeps working.
//
// Every pass has a deadline (PASS_TIMEOUT_MS: a hung read = "verify_timeout", closed), and an open state older than one interval
// plus that deadline reads as closed ("verification_stale"). Re-verified every 5 minutes while open (every minute while closed, so a recovery shows quickly), at once after every gateway
// (re)start the wrapper does, and closed immediately when the gateway exits. A change of state is logged (drift = warn).
// /status carries `threadsProtection` (state, checks with ok + reason code, time): ids and reason codes only, never a config value,
// a path, a token or an error text.

import crypto from "node:crypto";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { adminToolsDenied, adminToolsMode } from "./agent-admin-tools.js";
import { GUARD_PRIORITY, PLUGIN_ID as GUARD_ID, allowlistStamp, loadReadAllowlist } from "./plugins/basht-resume-guard.mjs";

export { GUARD_ID };
export const THREAD_TOOLS_ID = "basht-thread-tools";
export const CHECK_IDS = Object.freeze(["admin_tools_mode", "tools_deny", "resume_guard", "thread_tools"]);
export const VERIFY_EVERY_MS = 5 * 60_000;
export const RETRY_CLOSED_MS = 60_000;
/** A pass that has not answered by then counts as failed ("verify_timeout"); its CLI children have their own, shorter kill timeouts. */
export const PASS_TIMEOUT_MS = 120_000;
/** BASHT_THREADS_VERIFY_EVERY_MS: the open-gate interval, an integer clamped to [30 s, 1 h]; anything else = 5 min. Retry = min(it, 1 min). */
export function verifyEveryFromEnv(env = process.env) {
  const v = Number(env?.BASHT_THREADS_VERIFY_EVERY_MS);
  return Number.isInteger(v) && v > 0 ? Math.min(Math.max(v, 30_000), 3_600_000) : VERIFY_EVERY_MS;
}
/** The two read-only gateway RPCs the gate makes (nothing else may go through its call function). */
export const PROTECTION_RPC = Object.freeze(["config.get", "plugins.inspect"]);

const here = (rel) => fileURLToPath(new URL(rel, import.meta.url));
const real = (p) => { try { return fs.realpathSync(p); } catch { return null; } };

/** sha256 of a file (hex), or null when it cannot be read. */
export const fileSha = (p) => { try { return crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex"); } catch { return null; } };
/**
 * What the running guard and thread tools must look like: the wrapper's own plugin files, the committed allowlist's stamp, and the
 * sha256 of the plugin files and the allowlist AS THEY WERE when the wrapper started (the image's files: review #3 item 3, an edit by
 * the agent's file or exec tools is drift). Taken once, by createThreadsProtection.
 */
export function expectedProtection() {
  const guardSource = here("./plugins/basht-resume-guard.mjs"), threadToolsSource = here("./plugins/basht-thread-tools.mjs");
  const allowlistFile = here("./plugins/daftra-read-allowlist.json");
  return { guardSource, threadToolsSource, allowlistFile, stamp: allowlistStamp(loadReadAllowlist()),
    sha: { guard: fileSha(guardSource), threadTools: fileSha(threadToolsSource), allowlist: fileSha(allowlistFile) } };
}
/** The files still have their boot-time content? {ok} or {ok:false, reason}. No expected hashes (a test fixture) = not checked. */
function filesUnchanged(prefix, pairs) {
  for (const [file, want] of pairs) {
    if (want === undefined) continue;
    if (!want || fileSha(file) !== want) return fail(`${prefix}_file_changed`);
  }
  return PASS;
}

/** The JSON object in a CLI output that may carry warning lines around it, or null. */
export function jsonOf(output) {
  const s = String(output ?? "");
  const a = s.indexOf("{"), b = s.lastIndexOf("}");
  if (a < 0 || b <= a) return null;
  try { const j = JSON.parse(s.slice(a, b + 1)); return j && typeof j === "object" && !Array.isArray(j) ? j : null; } catch { return null; }
}

const fail = (reason) => ({ ok: false, reason });
const PASS = Object.freeze({ ok: true, reason: null });
const firstFail = (...rs) => rs.find((r) => !r.ok) ?? PASS;

/** tools.deny of the applied runtime config and of the file, from a `config.get` answer. */
export function checkToolsDeny(cfg) {
  if (!cfg || typeof cfg !== "object" || !cfg.runtimeConfig || typeof cfg.runtimeConfig !== "object") return fail("config_unreadable");
  const has = (c) => adminToolsDenied(Array.isArray(c?.tools?.deny) ? { state: "value", value: c.tools.deny } : { state: "unset" });
  if (!has(cfg.runtimeConfig)) return fail("deny_missing_runtime");
  const file = cfg.resolved ?? cfg.parsed ?? cfg.sourceConfig;
  if (!file || typeof file !== "object") return fail("config_file_unreadable");
  if (!has(file)) return fail("deny_missing_file");
  return PASS;
}

/**
 * One plugin: the live answer (`plugins.inspect`) and the runtime inspection (`plugins inspect --runtime --json`).
 * prefix: "guard" | "thread_tools"; hooks: [name, priority|undefined][]; stamp: the description must contain "allowlist=<stamp>".
 */
export function checkPlugin(prefix, live, runtime, { source, hooks, stamp } = {}) {
  if (!live || live.ok === false || !live.plugin) return fail(`${prefix}_live_unreadable`);
  if (live.plugin.installed === false) return fail(`${prefix}_not_installed`);
  if (live.plugin.enabled !== true) return fail(`${prefix}_disabled`);
  const p = runtime?.plugin;
  if (!p || typeof p !== "object") return fail(`${prefix}_runtime_unreadable`);
  if (p.enabled !== true) return fail(`${prefix}_disabled`);
  if (p.status !== "loaded" || p.activated !== true) return fail(`${prefix}_not_loaded`);
  if (source && (typeof p.source !== "string" || real(p.source) === null || real(p.source) !== real(source))) return fail(`${prefix}_source_mismatch`);
  const typed = Array.isArray(runtime.typedHooks) ? runtime.typedHooks : [];
  for (const [name, priority] of hooks ?? []) {
    const h = typed.find((x) => x?.name === name);
    if (!h) return fail(`${prefix}_hook_missing`);
    if (priority !== undefined && h.priority !== priority) return fail(`${prefix}_hook_priority`);
  }
  if (stamp !== undefined) {
    const m = /(?:^|\s)allowlist=(\S+)/.exec(String(p.description ?? ""));
    if (!m) return fail(`${prefix}_stamp_missing`);
    if (m[1] !== stamp || stamp.startsWith("unavailable:")) return fail(`${prefix}_stamp_mismatch`);
  }
  return PASS;
}

/**
 * The verifier. Each source is read once per pass; a read that throws fails only the checks that need it. Never throws.
 * deps: { env, gatewayCall(method, params) -> JSON, runCli(args) -> {code, output}, expected }
 */
export async function verifyProtection({ env, gatewayCall, runCli, expected = expectedProtection() }) {
  const read = async (fn) => { try { return { v: await fn() }; } catch { return { v: null, threw: true }; } };
  const mode = adminToolsMode(env);
  const [cfg, gLive, gRun, tLive, tRun] = await Promise.all([
    read(() => gatewayCall("config.get", {})),
    read(() => gatewayCall("plugins.inspect", { pluginId: GUARD_ID })),
    read(async () => jsonOf((await runCli(["plugins", "inspect", GUARD_ID, "--runtime", "--json"]))?.output)),
    read(() => gatewayCall("plugins.inspect", { pluginId: THREAD_TOOLS_ID })),
    read(async () => jsonOf((await runCli(["plugins", "inspect", THREAD_TOOLS_ID, "--runtime", "--json"]))?.output)),
  ]);
  const checks = {
    admin_tools_mode: mode === "deny" ? PASS : fail(`admin_tools_${mode ?? "unset"}`),
    tools_deny: cfg.threw ? fail("config_read_failed") : checkToolsDeny(cfg.v),
    resume_guard: gLive.threw ? fail("guard_live_read_failed") : gRun.threw ? fail("guard_runtime_read_failed")
      : firstFail(checkPlugin("guard", gLive.v, gRun.v, { source: expected.guardSource,
        hooks: [["before_agent_run", GUARD_PRIORITY], ["before_tool_call", GUARD_PRIORITY]], stamp: expected.stamp }),
      filesUnchanged("guard", [[expected.guardSource, expected.sha?.guard], [expected.allowlistFile, expected.sha?.allowlist]])),
    thread_tools: tLive.threw ? fail("thread_tools_live_read_failed") : tRun.threw ? fail("thread_tools_runtime_read_failed")
      : firstFail(checkPlugin("thread_tools", tLive.v, tRun.v, { source: expected.threadToolsSource, hooks: [["before_tool_call"]] }),
        filesUnchanged("thread_tools", [[expected.threadToolsSource, expected.sha?.threadTools]])),
  };
  return CHECK_IDS.map((id) => ({ id, ok: checks[id]?.ok === true, reason: checks[id]?.ok === true ? null : (checks[id]?.reason ?? "unknown") }));
}

/**
 * The gate. enabled=false (BASHT_THREADS off): always closed, never verifies, state "off" (and /status shows nothing).
 * The gate starts CLOSED ("pending") and opens only after a pass where every check is ok.
 */
export function createThreadsProtection({ enabled, env = process.env, gatewayCall, runCli, log, now = Date.now, expected,
  verify = verifyProtection, everyMs = VERIFY_EVERY_MS, retryMs = RETRY_CLOSED_MS, setTimer = setTimeout, clearTimer = clearTimeout,
  passTimeoutMs = PASS_TIMEOUT_MS, deadlineTimer = setTimeout, clearDeadline = clearTimeout }) {
  let state = enabled ? "pending" : "off";
  let reason = enabled ? "not_verified_yet" : "threads_off";
  let checks = [];
  let checkedAt = null;
  let changedAt = null;
  let running = null;
  let again = false;
  let timer = null;
  let started = false;
  let generation = 0; // bumped by invalidate(): a pass that started before it can never open the gate
  const exp = enabled ? (expected ?? expectedProtection()) : null; // ONCE, at wrapper start: the boot-time file hashes
  // An open gate is only as good as its last pass: without a fresh one (a hung pass, a timer that never fired) it reads as closed.
  const maxAgeMs = everyMs + passTimeoutMs + 30_000;
  const fresh = () => checkedAt !== null && now() - checkedAt <= maxAgeMs;
  const open = () => enabled && state === "verified" && fresh();

  const schedule = (ms) => {
    if (!started) return;
    if (timer) clearTimer(timer);
    timer = setTimer(() => { timer = null; void run("periodic"); }, ms);
    timer?.unref?.();
  };
  const setState = (next, why, cause) => {
    const was = state;
    state = next; reason = why;
    if (was === next) return;
    changedAt = now();
    if (next === "verified") log?.info?.("threads-protection", `threads protection verified (${cause}): thread routes and capabilities exposed`);
    else if (was === "verified") log?.warn?.("threads-protection", `threads protection DRIFT (${cause}): ${why}; thread routes closed, legacy unaffected`);
    else log?.warn?.("threads-protection", `threads protection not verified (${cause}): ${why}; thread routes stay closed`);
  };

  async function pass(cause) {
    const gen = generation;
    let result;
    let deadline = null;
    try {
      const timedOut = new Promise((_, reject) => {
        deadline = deadlineTimer(() => reject(Object.assign(new Error("verify timeout"), { timeout: true })), passTimeoutMs);
        deadline?.unref?.();
      });
      timedOut.catch(() => {});
      result = await Promise.race([Promise.resolve().then(() => verify({ env, gatewayCall, runCli, expected: exp })), timedOut]);
      if (!Array.isArray(result) || result.length !== CHECK_IDS.length || !CHECK_IDS.every((id, i) => result[i]?.id === id)) throw new Error("bad result");
    } catch (e) {
      const why = e?.timeout === true ? "verify_timeout" : "verify_failed";
      result = CHECK_IDS.map((id) => ({ id, ok: false, reason: why }));
    } finally {
      if (deadline) clearDeadline(deadline);
    }
    if (gen !== generation) return; // the gateway went away during this pass: its answer is stale
    checks = result.map(({ id, ok, reason: r }) => ({ id, ok: ok === true, reason: ok === true ? null : String(r ?? "unknown").slice(0, 64) }));
    checkedAt = now();
    const bad = checks.find((c) => !c.ok);
    setState(bad ? "failed" : "verified", bad ? `${bad.id}:${bad.reason}` : null, cause);
  }

  function run(cause) {
    if (!enabled) return Promise.resolve();
    if (running) { again = true; return running; }
    running = (async () => {
      try {
        do { again = false; await pass(cause); } while (again);
      } finally {
        running = null;
        schedule(state === "verified" ? everyMs : retryMs);
      }
    })();
    return running;
  }

  return {
    /** true only while the last pass verified every check (and nothing invalidated it since). */
    isOpen: open,
    /** For /status (flag on only): ids and reason codes, no config values. A verified state without a fresh pass shows as "stale". */
    status: () => {
      const stale = state === "verified" && !fresh();
      return { state: stale ? "stale" : state, verified: open(), reason: stale ? "verification_stale" : reason, checkedAt, changedAt,
        checks: checks.map((c) => ({ ...c })), everyMs };
    },
    reason: () => (open() ? null : state === "verified" ? "verification_stale" : reason),
    /** Start the periodic verification with a pass at once; once started, the same as kick(). */
    start(cause = "start") { if (!enabled) return Promise.resolve(); started = true; return run(cause); },
    /** Verify now (after a gateway start/restart the wrapper did). */
    kick: (cause = "kick") => run(cause),
    /** Close at once: the gateway exited or is being restarted. The next pass decides again. */
    invalidate(cause = "gateway_exit") {
      if (!enabled) return;
      generation += 1;
      setState("pending", cause, cause);
      schedule(retryMs); // decide again soon even if nobody kicks (the gateway may restart itself)
    },
    stop() { started = false; if (timer) clearTimer(timer); timer = null; },
  };
}
