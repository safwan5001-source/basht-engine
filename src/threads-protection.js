// BASHT independent conversations: the READINESS GATE (owner review of PR #62, item 1: "failure blocks threads, never the service").
//
// With BASHT_THREADS=on the thread capability ids and the /threads/* routes are exposed ONLY while the last pass verified every
// protection the threads release depends on. What a pass reads (review I2: precisely, nothing more):
//   admin_tools_mode  the wrapper's environment: BASHT_AGENT_ADMIN_TOOLS=deny (D-B4-12). Required while threads are on: the wrapper then
//                     re-applies the deny at every gateway start, and `allow` (which removes it) closes the gate. Unset or "allow" =
//                     closed, and (review I4) nothing else is read in that pass: the result is closed anyway.
//   tools_deny        gateway, openclaw and plugins in tools.deny: in the gateway's APPLIED runtime config (`gateway call config.get`,
//                     runtimeConfig), in the file view config.get returns, AND in the config FILE as the CLI reads it now (`openclaw config
//                     get tools.deny --json`, review M1: config.get's file view may be cached).
//   resume_guard      basht-resume-guard (D-B4-9): the gateway's `plugins.inspect` RPC says installed + enabled (config enablement); the
//                     CLI runtime inspection (`openclaw plugins inspect <id> --runtime --json`, a SEPARATE CLI process that loads the
//                     plugin from the configured path: `inspectionScope: "cli"`) says loaded + activated from the wrapper's own file, with
//                     before_agent_run and before_tool_call at GUARD_PRIORITY, before_prompt_build (the codex harness, D-B4-13) at
//                     GUARD_RECORD_PRIORITY, and the committed allowlist's stamp; and that same output's
//                     `gatewayRuntime` (the CLI's `plugins.list` RPC to the RUNNING gateway: its own plugin registry) says `active`.
//                     Plus the plugin file and the allowlist still hash as they did when the wrapper started.
//   thread_tools      basht-thread-tools (D-B4-11): the same, with its before_tool_call hook.
//   codex_harness     (D-B4-13, PR #63 review I1) the gateway's `plugins.inspect` RPC for "codex": not installed (the gateway answers
//                     "not found") or disabled = ok; otherwise its version must be in CODEX_VERIFIED_VERSIONS, and codex apps / Computer
//                     Use (tools codex runs itself, outside before_tool_call) must be off in the applied runtime config and in the
//                     gateway's environment (the wrapper's env, the config's env block, <state>/.env and the cwd .env); the answer must be
//                     about the codex plugin from the @openclaw/codex package (PR #63 review N2, N3).
// Not observable through any 2026.11.10 interface, so not checked: the hooks registered INSIDE the gateway process and the code of the
// gateway's captured plugin copy (the gateway registry says `active`, the CLI shows what the configured file registers, the hashes
// cover edits of the source files).
// Anything else (a check fails, a read fails, the verifier throws, the gateway is restarting, nothing verified yet) = CLOSED. A closed
// gate never touches the legacy conversation, the other routes or the gateway: /status keeps answering, legacy /send keeps working.
//
// Every pass has a deadline (PASS_TIMEOUT_MS: a hung read = "verify_timeout", closed), and an open state older than one interval
// plus that deadline reads as closed ("verification_stale"). Re-verified every 5 minutes while open; while closed after 1 min, then 2,
// 4, … capped at the open interval (review I4), the backoff reset by a pass that verifies and by any kick. Kicked (re-verified at once,
// coalesced) after every gateway (re)start the wrapper does and, from the wrapper (review I3), when a gateway link reconnects and on
// the gateway's config.changed / plugins.changed events; closed immediately when the gateway exits or a link drops. A change of state
// is logged (drift = warn).
// /status carries `threadsProtection` (state, checks with ok + reason code, time): ids and reason codes only, never a config value,
// a path, a token or an error text.

import crypto from "node:crypto";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { adminToolsDenied, adminToolsMode, readDeny } from "./agent-admin-tools.js";
import { GUARD_PRIORITY, GUARD_RECORD_PRIORITY, PLUGIN_ID as GUARD_ID, allowlistStamp, loadReadAllowlist } from "./plugins/basht-resume-guard.mjs";

export { GUARD_ID };
export const THREAD_TOOLS_ID = "basht-thread-tools";
export const CHECK_IDS = Object.freeze(["admin_tools_mode", "tools_deny", "resume_guard", "thread_tools", "codex_harness"]);
/**
 * PR #63 review I1 (D-B4-13): the codex app-server harness plugin (installed on the volume, not in the image) and the versions whose
 * tool surface was verified under this deny: with `plugins` in tools.deny, @openclaw/codex 2026.11.10 marks every run's tool policy
 * restricted (`plugins` is not in its CODEX_TOOL_POLICY_SAFE_DENY_NAMES) and so starts codex threads WITHOUT native tools (lab
 * ev/codex-s1-toolsurface-w2). Another version may tolerate that deny and bring codex's native shell back, so any other version closes
 * the gate until it is re-verified and added here.
 */
export const CODEX_PLUGIN_ID = "codex";
export const CODEX_VERIFIED_VERSIONS = Object.freeze(["2026.11.10"]);
export const VERIFY_EVERY_MS = 5 * 60_000;
export const RETRY_CLOSED_MS = 60_000;
/** A pass that has not answered by then counts as failed ("verify_timeout"); its CLI children have their own, shorter kill timeouts. */
export const PASS_TIMEOUT_MS = 120_000;
/** Kicks within this window are one pass (two links reconnecting, a burst of config.changed events). */
export const NUDGE_COALESCE_MS = 2_000;
/** review r5 m3: the least time between two passes that nudges start (a link that keeps reconnecting cannot cause a pass storm). */
export const NUDGE_MIN_GAP_MS = 30_000;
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

/**
 * tools.deny of the applied runtime config and of the file: from a `config.get` answer (runtimeConfig and its file view) and, when
 * given (review M1), from `openclaw config get tools.deny --json` (parseConfigGet's {state, value}), the file as it is NOW.
 */
export function checkToolsDeny(cfg, fileRead) {
  if (!cfg || typeof cfg !== "object" || !cfg.runtimeConfig || typeof cfg.runtimeConfig !== "object") return fail("config_unreadable");
  const has = (c) => adminToolsDenied(Array.isArray(c?.tools?.deny) ? { state: "value", value: c.tools.deny } : { state: "unset" });
  if (!has(cfg.runtimeConfig)) return fail("deny_missing_runtime");
  const file = cfg.resolved ?? cfg.parsed ?? cfg.sourceConfig;
  if (!file || typeof file !== "object") return fail("config_file_unreadable");
  if (!has(file)) return fail("deny_missing_file");
  if (fileRead !== undefined) {
    if (!fileRead || (fileRead.state !== "value" && fileRead.state !== "unset")) return fail("config_file_unreadable");
    if (!adminToolsDenied(fileRead)) return fail("deny_missing_file");
  }
  return PASS;
}

/**
 * The gateway's own "no such plugin" answer to `plugins.inspect` (2026.11.10, `openclaw gateway call plugins.inspect --json`):
 * {"ok":false,"error":{"type":"gateway_request_error","code":"INVALID_REQUEST","message":"Plugin \"<id>\" not found.",…}}. Anything
 * else (no answer, another refusal) is not "not found".
 */
export function isPluginNotFoundAnswer(j) {
  return !!j && typeof j === "object" && j.ok === false && j.error?.code === "INVALID_REQUEST"
    && /^Plugin ".{1,200}" not found\.$/.test(String(j.error?.message ?? ""));
}
/** The wrapper's gateway call marks its rejection with that (server.js appBridgeCliCall); returns the error. */
export function markPluginNotFound(err, json) {
  err.notFound = isPluginNotFoundAnswer(json);
  return err;
}
/** The npm package the codex harness plugin must come from (`plugins.inspect` answer: source.packageName). */
export const CODEX_PACKAGE = "@openclaw/codex";
/**
 * PR #63 review N2: Computer Use is on exactly as the codex plugin resolves it (@openclaw/codex 2026.11.10 dist/.setup/config-options-
 * *.mjs resolveCodexComputerUseConfig): `computerUse.enabled` ?? env OPENCLAW_CODEX_COMPUTER_USE ?? Boolean(autoInstall ||
 * marketplaceSource || marketplacePath || marketplaceName || pluginName || mcpServerName), each of those also from env
 * OPENCLAW_CODEX_COMPUTER_USE_<KEY> (camelCase -> SNAKE_CASE). It counts as off only when `enabled === false`, or when none of those
 * keys and none of those variables is set at all (any value counts, even "false": fail closed).
 */
export const COMPUTER_USE_KEYS = Object.freeze(["autoInstall", "marketplaceSource", "marketplacePath", "marketplaceName", "pluginName", "mcpServerName"]);
export const computerUseEnvName = (key) => `OPENCLAW_CODEX_COMPUTER_USE_${key.replace(/[A-Z]/g, "_$&").toUpperCase()}`;
export function computerUseMayBeOn(cu, envHas) {
  if (cu !== undefined && cu !== null && (typeof cu !== "object" || Array.isArray(cu))) return true;
  if (cu?.enabled === false) return false;
  if (cu?.enabled !== undefined && cu?.enabled !== null) return true;
  if (envHas("OPENCLAW_CODEX_COMPUTER_USE")) return true;
  return COMPUTER_USE_KEYS.some((k) => (cu?.[k] !== undefined && cu?.[k] !== null) || envHas(computerUseEnvName(k)));
}
/**
 * The environment the GATEWAY gets (review N2): the wrapper's own (startGateway passes process.env), the applied config's `env`
 * block (`env.vars` and top-level string entries: 2026.11.10 collectConfigRuntimeEnvVars) and the dotenv files OpenClaw loads at
 * gateway start (`<state dir>/.env`, the gateway's cwd `.env`: dist dotenv-global resolveGlobalDotEnvFiles / loadDotEnv). Returns a
 * name -> present test (names compared upper-cased), or null when a dotenv file exists but cannot be read.
 */
export function gatewayEnvNames({ env, runtimeConfig, dotenvFiles = [], readFile = (f) => fs.readFileSync(f, "utf8") }) {
  const names = new Set();
  const add = (k, v) => { if (typeof k === "string" && v !== undefined && v !== null && String(v).length) names.add(k.toUpperCase()); };
  for (const [k, v] of Object.entries(env ?? {})) add(k, v);
  const ce = runtimeConfig?.env;
  if (ce && typeof ce === "object") {
    for (const [k, v] of Object.entries(ce.vars && typeof ce.vars === "object" ? ce.vars : {})) add(k, v);
    for (const [k, v] of Object.entries(ce)) if (k !== "vars" && k !== "shellEnv") add(k, v);
  }
  for (const f of dotenvFiles) {
    let text;
    try { text = readFile(f); } catch (e) { if (e?.code === "ENOENT") continue; return null; }
    // as dotenv 18 parses it (OpenClaw's loader): a bare \r also ends a line, and `KEY: value` is an assignment too
    for (const line of String(text).split(/\r\n?|\n/)) {
      const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)(?:\s*=|:\s)/.exec(line);
      if (m) names.add(m[1].toUpperCase());
    }
  }
  return (name) => names.has(name.toUpperCase());
}
/**
 * The codex harness (review I1, N2, N3): the gateway's `plugins.inspect` answer for "codex" (or the error of that call), the applied
 * runtime config and the gateway's environment (gatewayEnvNames). Not installed (the gateway answers "not found") or explicitly disabled
 * = no codex runs = ok. Otherwise: the answer must be about the codex plugin from the @openclaw/codex npm package, its version must be a
 * verified one, and the codex features that run tools INSIDE codex, outside before_tool_call, must be off: codex apps
 * (`codexPlugins.enabled === true` is its resolver's only switch, config-parsing resolveCodexPluginsPolicy; no env) and Computer Use.
 */
export function checkCodex(live, err, runtimeConfig, envHas) {
  if (err) return err.notFound === true ? PASS : fail("codex_read_failed");
  const p = live?.plugin;
  if (!live || live.ok === false || !p || typeof p !== "object") return fail("codex_live_unreadable");
  if (p.id !== CODEX_PLUGIN_ID) return fail("codex_identity_mismatch");
  if (p.installed === false || p.enabled === false) return PASS;
  if (live.source?.packageName !== CODEX_PACKAGE) return fail("codex_source_unverified");
  if (typeof p.version !== "string" || !CODEX_VERIFIED_VERSIONS.includes(p.version)) return fail("codex_version_unverified");
  if (!runtimeConfig || typeof runtimeConfig !== "object") return fail("codex_config_unreadable");
  if (typeof envHas !== "function") return fail("codex_env_unreadable"); // a dotenv file the gate could not read (null), or none given
  const cc = runtimeConfig.plugins?.entries?.codex?.config;
  if (cc?.codexPlugins?.enabled === true) return fail("codex_apps_enabled");
  if (computerUseMayBeOn(cc?.computerUse, envHas)) return fail("codex_computer_use_enabled");
  return PASS;
}

/**
 * One plugin: the live answer (`plugins.inspect`) and the runtime inspection (`plugins inspect --runtime --json`, with the gateway's
 * own registry state in `gatewayRuntime`).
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
  // review I2: the RUNNING gateway's own registry (2026.11.10 plugins-inspect-command: `gatewayRuntime = plugins.list(...).plugins
  // [id].runtime`, whose state is "active" only for a plugin the gateway registry has loaded; "disabled" | "unloaded" |
  // "service-failed" otherwise; null when the CLI could not reach the gateway). Missing or anything but "active" = closed.
  const gr = runtime.gatewayRuntime;
  if (!gr || typeof gr !== "object") return fail(`${prefix}_gateway_unavailable`);
  if (gr.state !== "active") return fail(`${prefix}_gateway_inactive`);
  return PASS;
}

/**
 * The verifier. Each source is read once per pass; a read that throws fails only the checks that need it. Never throws.
 * deps: { env, gatewayCall(method, params) -> JSON, runCli(args) -> {code, output}, expected }
 */
export async function verifyProtection({ env, gatewayCall, runCli, expected = expectedProtection(), dotenvFiles = [] }) {
  const read = async (fn) => { try { return { v: await fn() }; } catch (err) { return { v: null, threw: true, err }; } };
  const mode = adminToolsMode(env);
  // review I4: without the admin-tools deny the gate is closed whatever the rest says: read nothing else (no CLI process at all)
  if (mode !== "deny") {
    return CHECK_IDS.map((id) => (id === "admin_tools_mode" ? { id, ok: false, reason: `admin_tools_${mode ?? "unset"}` } : { id, ok: false, reason: "not_checked" }));
  }
  const [cfg, fileDeny, gLive, gRun, tLive, tRun, cLive] = await Promise.all([
    read(() => gatewayCall("config.get", {})),
    read(() => readDeny(runCli)),
    read(() => gatewayCall("plugins.inspect", { pluginId: GUARD_ID })),
    read(async () => jsonOf((await runCli(["plugins", "inspect", GUARD_ID, "--runtime", "--json"]))?.output)),
    read(() => gatewayCall("plugins.inspect", { pluginId: THREAD_TOOLS_ID })),
    read(async () => jsonOf((await runCli(["plugins", "inspect", THREAD_TOOLS_ID, "--runtime", "--json"]))?.output)),
    read(() => gatewayCall("plugins.inspect", { pluginId: CODEX_PLUGIN_ID })),
  ]);
  const checks = {
    admin_tools_mode: PASS,
    tools_deny: cfg.threw ? fail("config_read_failed") : fileDeny.threw ? fail("config_file_read_failed") : checkToolsDeny(cfg.v, fileDeny.v),
    resume_guard: gLive.threw ? fail("guard_live_read_failed") : gRun.threw ? fail("guard_runtime_read_failed")
      : firstFail(checkPlugin("guard", gLive.v, gRun.v, { source: expected.guardSource,
        hooks: [["before_agent_run", GUARD_PRIORITY], ["before_prompt_build", GUARD_RECORD_PRIORITY], ["before_tool_call", GUARD_PRIORITY]], stamp: expected.stamp }),
      filesUnchanged("guard", [[expected.guardSource, expected.sha?.guard], [expected.allowlistFile, expected.sha?.allowlist]])),
    thread_tools: tLive.threw ? fail("thread_tools_live_read_failed") : tRun.threw ? fail("thread_tools_runtime_read_failed")
      : firstFail(checkPlugin("thread_tools", tLive.v, tRun.v, { source: expected.threadToolsSource, hooks: [["before_tool_call"]] }),
        filesUnchanged("thread_tools", [[expected.threadToolsSource, expected.sha?.threadTools]])),
    codex_harness: cfg.threw ? fail("config_read_failed")
      : checkCodex(cLive.v, cLive.threw ? (cLive.err ?? {}) : null, cfg.v?.runtimeConfig,
        gatewayEnvNames({ env, runtimeConfig: cfg.v?.runtimeConfig, dotenvFiles })),
  };
  return CHECK_IDS.map((id) => ({ id, ok: checks[id]?.ok === true, reason: checks[id]?.ok === true ? null : (checks[id]?.reason ?? "unknown") }));
}

/**
 * The gate. enabled=false (BASHT_THREADS off): always closed, never verifies, state "off" (and /status shows nothing).
 * The gate starts CLOSED ("pending") and opens only after a pass where every check is ok.
 */
export function createThreadsProtection({ enabled, env = process.env, gatewayCall, runCli, log, now = Date.now, expected, dotenvFiles = [],
  verify = verifyProtection, everyMs = VERIFY_EVERY_MS, retryMs = RETRY_CLOSED_MS, setTimer = setTimeout, clearTimer = clearTimeout,
  passTimeoutMs = PASS_TIMEOUT_MS, deadlineTimer = setTimeout, clearDeadline = clearTimeout, nudgeMs = NUDGE_COALESCE_MS, nudgeGapMs = NUDGE_MIN_GAP_MS }) {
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
  let closedPasses = 0; // review I4: consecutive closed passes since the last success or kick (the backoff exponent)
  let lastPass = null; // { at, gen } of the pass that started last (a nudge it already covers is not repeated)
  let nudgeTimer = null, nudgeAt = null, nudgeCause = null;
  let lastNudgeRun = -Infinity; // review r5 m3: a flapping link starts at most one nudge pass per nudgeGapMs (the close stays immediate)
  const exp = enabled ? (expected ?? expectedProtection()) : null; // ONCE, at wrapper start: the boot-time file hashes
  // An open gate is only as good as its last pass: without a fresh one (a hung pass, a timer that never fired) it reads as closed.
  const maxAgeMs = everyMs + passTimeoutMs + 30_000;
  const fresh = () => checkedAt !== null && now() - checkedAt <= maxAgeMs;
  const open = () => enabled && state === "verified" && fresh();
  /** review I4: closed: retryMs, then x2 per closed pass, capped at the open interval. */
  const closedDelay = () => Math.min(retryMs * 2 ** Math.min(Math.max(closedPasses - 1, 0), 20), Math.max(everyMs, retryMs));
  const say = (level, msg) => { try { log?.[level]?.("threads-protection", msg); } catch { /* a log never breaks the gate */ } };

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
    if (next === "verified") say("info", `threads protection verified (${cause}): thread routes and capabilities exposed`);
    else if (was === "verified") say("warn", `threads protection DRIFT (${cause}): ${why}; thread routes closed, legacy unaffected`);
    else say("warn", `threads protection not verified (${cause}): ${why}; thread routes stay closed`);
  };

  async function pass(cause) {
    const gen = generation;
    lastPass = { at: now(), gen };
    let result;
    let deadline = null;
    try {
      const timedOut = new Promise((_, reject) => {
        deadline = deadlineTimer(() => reject(Object.assign(new Error("verify timeout"), { timeout: true })), passTimeoutMs);
        deadline?.unref?.();
      });
      timedOut.catch(() => {});
      result = await Promise.race([Promise.resolve().then(() => verify({ env, gatewayCall, runCli, expected: exp, dotenvFiles })), timedOut]);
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
    closedPasses = bad ? closedPasses + 1 : 0;
    setState(bad ? "failed" : "verified", bad ? `${bad.id}:${bad.reason}` : null, cause);
  }

  function run(cause, { reset = false } = {}) {
    if (!enabled) return Promise.resolve();
    if (reset) closedPasses = 0; // a kick restarts the backoff: something changed, look again soon
    if (running) { again = true; return running; }
    running = (async () => {
      try {
        do {
          again = false;
          // review M7: nothing in a pass (a throwing log, a broken result) may escape as an unhandled rejection; it closes the gate
          try { await pass(cause); } catch {
            try { checks = CHECK_IDS.map((id) => ({ id, ok: false, reason: "verify_failed" })); checkedAt = now(); state = "failed"; reason = "verify_failed"; } catch { /* */ }
          }
        } while (again);
      } catch { /* never reached; belt and braces */ } finally {
        running = null;
        try { schedule(state === "verified" ? everyMs : closedDelay()); } catch { /* a timer that cannot be set: the stale check closes the gate */ }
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
    start(cause = "start") { if (!enabled) return Promise.resolve(); started = true; return run(cause, { reset: true }); },
    /** Verify now (after a gateway start/restart the wrapper did). Resets the closed-state backoff. */
    kick: (cause = "kick") => run(cause, { reset: true }),
    /**
     * review I3: something on the gateway may have changed (a link reconnected, config.changed, plugins.changed): verify soon. Calls
     * within `nudgeMs` are one pass, and a pass that STARTED after the first of them (in the same generation) already covers them.
     */
    nudge(cause = "nudge") {
      if (!enabled) return;
      if (nudgeAt === null) { nudgeAt = now(); nudgeCause = cause; }
      if (nudgeTimer) return;
      const wait = Math.max(nudgeMs, nudgeGapMs - (now() - lastNudgeRun));
      nudgeTimer = setTimer(() => {
        nudgeTimer = null;
        const at = nudgeAt, why = nudgeCause; nudgeAt = null; nudgeCause = null;
        if (lastPass && lastPass.gen === generation && lastPass.at > at && (running || checkedAt !== null && checkedAt >= lastPass.at)) return;
        lastNudgeRun = now();
        void run(why, { reset: true });
      }, wait);
      nudgeTimer?.unref?.();
    },
    /** Close at once: the gateway exited, is being restarted, or a link to it dropped. The next pass decides again. */
    invalidate(cause = "gateway_exit") {
      if (!enabled) return;
      generation += 1;
      closedPasses = 0;
      setState("pending", cause, cause);
      schedule(retryMs); // decide again soon even if nobody kicks (the gateway may restart itself)
    },
    stop() { started = false; if (timer) clearTimer(timer); timer = null; if (nudgeTimer) clearTimer(nudgeTimer); nudgeTimer = null; },
  };
}
