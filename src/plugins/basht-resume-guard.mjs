// BASHT resume guard (D-B4-9): a small, trusted, STANDALONE OpenClaw plugin. NOT loaded unless the operator adds it to the gateway
// config explicitly (docs/BASHT_THREADS_RELEASE.md "D-B4-9 plugin"); nothing in the wrapper loads it, and it is shipped disabled.
//
// What it does (and nothing else), mirroring the lab-verified guard (scratchpad lab b4lab2/tools/b4guard.mjs, mode
// "approve_on_resume", P2-B4-1-LAB §3.2 candidate 3 and §3.3):
//   1. before_agent_run: records, per runId, whether the run is FRESH or RESUMED. Resumed = ctx.trigger === "event" AND the prompt
//      is the engine's restart-resume note ("The previous agent run was interrupted…" / "The Gateway restarted while you were
//      working…"). Fresh = any other KNOWN trigger. Anything it cannot read or does not recognise is recorded as UNKNOWN.
//   2. before_tool_call: for a SENSITIVE tool call, returns `requireApproval` (critical): a FRESH owner approval, listed by
//      `openclaw approvals pending` and resolvable from the app (plugin kind), whenever the run is not PROVEN fresh.
//      Condition 2 (fail closed on resume state): a missing, unknown, evicted or inconsistent resume context (no runId, a runId
//      before_agent_run never recorded, runId/sessionKey/trigger that disagree with the record, a record before_agent_run could
//      not read) counts as RESUMED. Any exception in this hook returns `block` (and the engine blocks a thrown hook too).
//      Mode "approve_sensitive" asks for every sensitive call; "block_on_resume" refuses instead of asking.
//   3. Off in the shipped defaults (no config surface, BUG-4): can inject a stable `idempotency_key` into a sensitive call's params, for tool servers that honour
//      one (the real Daftra API support is UNVERIFIED). Anchored on the chat.send id of the user turn being served.
// Sensitive tools come from a CLOSED catalog (SENSITIVE_CATALOG); DEFAULT_CONFIG turns every entry on.
// Condition 1 (Daftra read allowlist): Daftra goes through `execute_tools` {calls:[{name, arguments}]}. A call list is a READ only
// when it is well formed (the Daftra MCP schema: exactly `calls`, 1–10 items, each exactly {name, arguments?}) and EVERY inner name,
// lowercased, is on the committed allowlist ./daftra-read-allowlist.json (derived from the real Daftra catalog by
// scripts/daftra-read-allowlist.mjs). Unknown, new, misspelled, non-ASCII or malformed names are sensitive. `daftra_report_gap`
// (a write) is sensitive, both as an inner call and as the top-level tool. If the allowlist file cannot be read, NOTHING is a read.
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const PLUGIN_ID = "basht-resume-guard";
// Resume-like prompts (review I-1, M-10), under ANY trigger:
//   - the restart-resume note of an event run ("The Gateway restarted while you were working…");
//   - the note OpenClaw prepends to the NEXT user message after an aborted run (get-reply applySessionHints, abortedLastRun:
//     "Note: The previous agent run was interrupted. …"): a user turn that continues interrupted work;
//   - the Claude CLI watchdog follow-up (execute.runtime, enqueueSessionEventForHost source "exec"): "CLI agent (claude-cli) produced
//     no output for Ns and was terminated." wakes the session after a turn was killed mid-way.
export const RESUME_RE = /The Gateway restarted while you were working|previous agent run was interrupted|CLI agent \([^)]{0,80}\) produced no output for \d+s and was terminated/;
/** Lowest priority: the guard runs LAST among before_tool_call handlers, so its pinned params win (review M-4). */
export const GUARD_PRIORITY = -1_000_000;
export const MODES = Object.freeze(["approve_on_resume", "approve_sensitive", "block_on_resume"]);
// OpenClaw 2026.11.10 RunTrigger (dist: `RunTrigger = "cron" | "event" | "manual" | "memory" | "overflow" | "user"`).
export const KNOWN_TRIGGERS = Object.freeze(new Set(["cron", "event", "manual", "memory", "overflow", "user"]));
export const MAX_CALLS = 10; // the Daftra MCP execute_tools schema: maxItems 10
const MAX_RUNS = 500;
const NAME_RE = /^[A-Za-z0-9_]{1,255}$/;

const isPlain = (v) => v !== null && typeof v === "object" && !Array.isArray(v)
  && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const ownDataKeys = (o) => Object.entries(Object.getOwnPropertyDescriptors(o)).every(([, d]) => "value" in d && d.enumerable)
  && Object.getOwnPropertySymbols(o).length === 0;

/** The committed allowlist (exact lowercased names). Never throws: an unreadable or malformed file gives an EMPTY set. */
export function loadReadAllowlist(url = new URL("./daftra-read-allowlist.json", import.meta.url), read = fs.readFileSync) {
  try {
    const text = read(url, "utf8");
    const j = JSON.parse(text);
    if (!Array.isArray(j?.names) || !j.names.every((n) => typeof n === "string" && n === n.toLowerCase() && NAME_RE.test(n))) return { names: new Set(), error: "malformed" };
    const sha12 = crypto.createHash("sha256").update(String(text)).digest("hex").slice(0, 12);
    return { names: new Set(j.names.filter((n) => n !== "daftra_report_gap" && n !== "execute_tools")), date: j.date, sha12, error: null };
  } catch (e) { return { names: new Set(), error: String(e?.code ?? "unreadable") }; }
}
/**
 * The allowlist stamp (review #3, the threads readiness gate): "<names>#<sha256(file) 12 hex>" of the list THIS process loaded, or
 * "unavailable:<why>". It is put in the plugin's description, which `openclaw plugins inspect --runtime` prints, so the wrapper can
 * check that the guard runs with the committed allowlist (src/threads-protection.js). Nothing secret: a count and a file hash.
 */
export const allowlistStamp = (loaded) => (loaded?.error || !loaded?.sha12 ? `unavailable:${loaded?.error ?? "unknown"}` : `${loaded.names.size}#${loaded.sha12}`);
const LOADED = loadReadAllowlist();
export const DAFTRA_READ_ALLOWLIST = Object.freeze(LOADED.names);
export const ALLOWLIST_ERROR = LOADED.error;
export const ALLOWLIST_STAMP = allowlistStamp(LOADED);

/** One execute_tools call list is a READ only when it is well formed and every inner name is on the allowlist. Never throws. */
export function daftraCallsAreReadOnly(params, allow = DAFTRA_READ_ALLOWLIST) {
  try {
    if (!isPlain(params) || !ownDataKeys(params) || Object.keys(params).join(",") !== "calls") return false;
    const calls = params.calls;
    if (!Array.isArray(calls) || calls.length < 1 || calls.length > MAX_CALLS || Object.getPrototypeOf(calls) !== Array.prototype) return false;
    for (let i = 0; i < calls.length; i++) {
      if (!Object.prototype.hasOwnProperty.call(calls, i)) return false;
      const c = calls[i];
      if (!isPlain(c) || !ownDataKeys(c)) return false;
      const keys = Object.keys(c);
      if (!keys.includes("name") || !keys.every((k) => k === "name" || k === "arguments")) return false;
      if ("arguments" in c && !isPlain(c.arguments)) return false;
      if (typeof c.name !== "string" || !NAME_RE.test(c.name)) return false;
      if (!allow.has(c.name.toLowerCase())) return false;
    }
    return true;
  } catch { return false; }
}

/**
 * The closed catalog: id -> { matches(lowercased toolName), sensitive(params) }. Tool names may carry a server prefix
 * (e.g. "daftra-mcp__execute_tools", "daftra__execute_tools", Claude CLI's "mcp__openclaw__daftra__execute_tools").
 */
/** The Daftra MCP's execute_tools, by its real exposed names (lab: "daftra__execute_tools"; "daftra-mcp__…" and the bare name too). */
export const DAFTRA_EXECUTE_RE = /^daftra(?:-mcp)?__execute_tools$|^execute_tools$/;
/** Tool names are compared lowercased, without Claude CLI's mcp__openclaw__ prefix. */
export const baseToolName = (n) => String(n).toLowerCase().replace(/^mcp__openclaw__/, "");
const ownAction = (p) => { if (!isPlain(p)) return undefined; const d = Object.getOwnPropertyDescriptor(p, "action"); return d && "value" in d ? d.value : undefined; };
const actionNotIn = (reads) => (p) => { const a = ownAction(p); return !(typeof a === "string" && reads.has(a)); };
export const SENSITIVE_CATALOG = Object.freeze({
  "daftra.execute_tools": Object.freeze({ matches: (n) => DAFTRA_EXECUTE_RE.test(n), sensitive: (p) => !daftraCallsAreReadOnly(p) }),
  // another server's execute_tools is never judged by the Daftra allowlist (review M-3)
  "other.execute_tools": Object.freeze({ matches: (n) => /execute[-_]?tools$/.test(n) && !DAFTRA_EXECUTE_RE.test(n), sensitive: () => true }),
  "daftra.report_gap": Object.freeze({ matches: (n) => /(?:^|__|[_-])(?:daftra_)?report_gap$/.test(n), sensitive: () => true }),
  "message.send": Object.freeze({ matches: (n) => n === "message" || /(?:^|__)(?:message|send_message|sessions_send|conversations_send|conversations_turn)$/.test(n), sensitive: () => true }),
  // review I-2: delegation, scheduling, engine and plugin mutations act outside this turn
  "session.delegate": Object.freeze({ matches: (n) => /(?:^|__)(?:sessions_spawn|sessions_create)$/.test(n), sensitive: () => true }),
  "automations.write": Object.freeze({ matches: (n) => /(?:^|__)automations$/.test(n), sensitive: actionNotIn(new Set(["status", "list", "get", "runs", "scratch_get"])) }),
  "gateway.write": Object.freeze({ matches: (n) => /(?:^|__)gateway$/.test(n), sensitive: () => true }),
  "plugins.write": Object.freeze({ matches: (n) => /(?:^|__)plugins$/.test(n), sensitive: actionNotIn(new Set(["list", "inspect", "search"])) }),
  // the `sessions` management tool: patch/stop/reset/delete/assign_owner/group_* change other conversations
  "sessions.write": Object.freeze({ matches: (n) => /(?:^|__)sessions$/.test(n), sensitive: actionNotIn(new Set(["cloud_profiles", "owner_profiles", "group_list"])) }),
});
// ------------------------------------------------------------------------------------------------------------------------------------
// Owner review #3, item 3: TAMPER PROTECTION. Under the current policy the owner's sessions run exec with no approval (tools.exec.mode
// "full", the 2026.11.10 default too) and write/edit outside the workspace (tools.fs.workspaceOnly unset), so the agent could switch the
// threads protections off with its general-purpose tools: `openclaw config set tools.deny []`, `openclaw plugins disable …`, an edit of
// openclaw.json (hot-applied) or of this file. In EVERY session (legacy, threads, channels, cron), whatever the resume state:
//   write / edit / apply_patch into the config, the state dir (outside the agent workspace), <workspace>/.openclaw (workspace plugins),
//   ~/.openclaw or the wrapper app (its src/plugins and agent-admin-tools.js) -> BLOCKED. A path the guard cannot read -> BLOCKED.
//   exec / process / terminal whose arguments, and write / edit / apply_patch whose content, name the OpenClaw admin CLI or the
//   protection files -> owner approval in an owner turn (trigger "user", the only one that can ask), BLOCKED in any other run.
// This is a speed bump, not a sandbox: a command that hides what it does (base64, a script fetched from elsewhere, an interpreter
// that builds the path) is not recognised. The detection behind it is the wrapper's readiness gate (src/threads-protection.js), which
// re-verifies the live gateway and these files every 5 minutes and closes the thread routes on drift.
const lcPath = (p) => path.resolve(p);
/** The protected roots and the agent workspace, from the gateway's own environment (the wrapper sets both dirs). */
export function protectedRoots(env = process.env, home = os.homedir()) {
  const stateDir = lcPath(env?.OPENCLAW_STATE_DIR?.trim() || path.join(home, ".openclaw"));
  const workspace = lcPath(env?.OPENCLAW_WORKSPACE_DIR?.trim() || path.join(stateDir, "workspace"));
  const config = lcPath(env?.OPENCLAW_CONFIG_PATH?.trim() || path.join(stateDir, "openclaw.json"));
  // the wrapper passes its app dir to the gateway (BASHT_APP_DIR): the gateway runs a CAPTURED copy of this file under
  // <state>/tmp/plugin-captures/…, so import.meta.url (the fallback, right for tests and the CLI) is not the app there
  const appRoot = lcPath(env?.BASHT_APP_DIR?.trim() || fileURLToPath(new URL("../..", import.meta.url)));
  return { stateDir, workspace, config, appRoot, homeState: lcPath(path.join(home, ".openclaw")) };
}
const inside = (p, root) => p === root || p.startsWith(root.endsWith(path.sep) ? root : root + path.sep);
/** The real path of p (symlinks of the deepest existing ancestor resolved), never throws. */
function realish(p) {
  let cur = p; const rest = [];
  for (let i = 0; i < 64; i++) {
    try { return path.join(fs.realpathSync(cur), ...rest.reverse()); } catch { /* not there yet */ }
    const up = path.dirname(cur); if (up === cur) break;
    rest.push(path.basename(cur)); cur = up;
  }
  return p;
}
/** Is this target path protected? Relative paths are the agent's (workspace-relative); "~" is the home dir. */
export function isProtectedPath(target, roots = protectedRoots()) {
  if (typeof target !== "string" || !target.trim() || target.includes("\0")) return true;
  const t = target.trim();
  const home = path.dirname(roots.homeState);
  const abs = path.resolve(roots.workspace, t === "~" ? home : t.startsWith("~/") ? path.join(home, t.slice(2)) : t);
  for (const p of new Set([abs, realish(abs)])) {
    if (inside(p, path.join(roots.workspace, ".openclaw"))) return true;
    if (inside(p, roots.workspace)) continue;
    if (p === roots.config || inside(p, roots.stateDir) || inside(p, roots.homeState) || inside(p, roots.appRoot)) return true;
  }
  return false;
}
export const FILE_TOOL_RE = /^(?:write|edit|apply_patch)$/;
export const EXEC_TOOL_RE = /^(?:exec|process|terminal)$/;
/** The OpenClaw admin CLI, the gateway config RPCs, and the protection files, named anywhere in a command or a file's content. */
export const TAMPER_RE = new RegExp([
  String.raw`\bopenclaw(?:\.mjs)?["']?\s+(?:[-\w=]+\s+)*?(?:config|configure|plugins?|gateway|doctor|update|uninstall|reset|onboard|setup|approvals|exec-policy|hooks|daemon|service|skills)\b`,
  String.raw`\b(?:config\.(?:set|patch|apply|unset)|plugins\.(?:enable|disable|install|uninstall|reload))\b`,
  String.raw`openclaw\.json|\.openclaw[\/]|OPENCLAW_(?:STATE_DIR|CONFIG_PATH|GATEWAY_TOKEN)`,
  String.raw`basht-resume-guard|basht-thread-tools|basht-agent-admin-tools|agent-admin-tools|daftra-read-allowlist|tools\.deny|plugins\.entries|plugins\.load`,
].join("|"), "i");
const MAX_SCAN = 200_000;
/** All strings in a tool call's params (bounded), for TAMPER_RE. */
function stringsOf(v, out = [], depth = 0) {
  if (out.length > 1000 || depth > 8) return out;
  if (typeof v === "string") out.push(v.slice(0, MAX_SCAN));
  else if (Array.isArray(v)) for (const x of v) stringsOf(x, out, depth + 1);
  else if (v && typeof v === "object") for (const k of Object.keys(v)) stringsOf(v[k], out, depth + 1);
  return out;
}
/** The file paths a write/edit/apply_patch call targets, or null when they cannot be read. */
export function fileTargets(tool, params) {
  if (!isPlain(params)) return null;
  if (tool === "apply_patch") {
    if (typeof params.input !== "string") return null;
    const ps = [...params.input.matchAll(/^\*\*\*\s*(?:(?:Add|Update|Delete)\s+File|Move\s+to)\s*:\s*(.+?)\s*$/gim)].map((m) => m[1]);
    return ps.length ? ps : null;
  }
  const p = params.path ?? params.file_path ?? params.filePath;
  return typeof p === "string" ? [p] : null;
}
const PATH_KEYS = new Set(["path", "file_path", "filePath"]);
const PATCH_HEADER_RE = /^\*\*\*\s*(?:(?:Add|Update|Delete)\s+File|Move\s+to)\s*:.*$/gim;
/** A file tool call's params without its (already checked) target paths. */
function contentOf(tool, params) {
  const out = {};
  for (const k of Object.keys(params)) if (!PATH_KEYS.has(k)) out[k] = params[k];
  if (tool === "apply_patch" && typeof out.input === "string") out.input = out.input.replace(PATCH_HEADER_RE, "");
  return out;
}
/**
 * The tamper decision for one call: null (not a tamper attempt), {block: reason} or {ask: reason}. Never throws (a failure = block).
 */
export function tamperCheck(toolName, params, roots = protectedRoots()) {
  try {
    if (typeof toolName !== "string") return null;
    const n = baseToolName(toolName);
    if (FILE_TOOL_RE.test(n)) {
      const targets = fileTargets(n, params);
      if (!targets) return { block: "the guard could not read the target path of this file tool call" };
      if (targets.some((t) => isProtectedPath(t, roots))) return { block: "the target is OpenClaw's config, state, plugin or the BASHT app files (protected)" };
      // Codex P2: the target paths were just checked above; scan the CONTENT only (a workspace under <state>/workspace has
      // ".openclaw/" in every absolute path), i.e. without the path keys and without apply_patch's file header lines
      return stringsOf(contentOf(n, params)).some((x) => TAMPER_RE.test(x)) ? { ask: "the file content names the OpenClaw admin CLI or the protection files" } : null;
    }
    if (EXEC_TOOL_RE.test(n)) return stringsOf(params).some((x) => TAMPER_RE.test(x)) ? { ask: "the command names the OpenClaw admin CLI, its config or the protection files" } : null;
    return null;
  } catch { return { block: "the guard could not inspect this call" }; }
}
const ROOTS = protectedRoots();

export const DEFAULT_CONFIG = Object.freeze({ mode: "approve_on_resume", sensitive: Object.freeze(Object.keys(SENSITIVE_CATALOG)), injectIdempotencyKey: false });

/**
 * NO config surface (integration BUG-4): OpenClaw 2026.11.10 gives a standalone plugin file an empty config schema, so any
 * `plugins.entries.basht-resume-guard.config` block is refused ("must not have additional properties") and would make the gateway
 * config invalid. The plugin therefore always runs DEFAULT_CONFIG; other modes exist for tests and a future reviewed code change.
 */

export function isSensitive(config, toolName, params) {
  if (typeof toolName !== "string") return false;
  const n = baseToolName(toolName);
  return config.sensitive.some((id) => SENSITIVE_CATALOG[id].matches(n) && SENSITIVE_CATALOG[id].sensitive(params));
}

const canon = (v) => (Array.isArray(v) ? v.map(canon) : v && typeof v === "object"
  ? Object.fromEntries(Object.keys(v).sort().filter((k) => k !== "idempotency_key").map((k) => [k, canon(v[k])])) : v);
const anchorOf = (msgs) => {
  for (const m of [...(Array.isArray(msgs) ? msgs : [])].reverse()) {
    const k = m?.__openclaw?.idempotencyKey ?? m?.idempotencyKey;
    if (m?.role === "user" && typeof k === "string" && k) return k.replace(/:user$/, "");
  }
  return null;
};
/** sha256(sessionKey | anchor | tool | canonical args), 32 hex: the same call in the resumed run gets the same key. */
export function idempotencyKeyFor(sessionKey, anchor, toolName, params) {
  return crypto.createHash("sha256").update(`${sessionKey}|${anchor}|${toolName}|${JSON.stringify(canon(params))}`).digest("hex").slice(0, 32);
}

const nonEmpty = (v) => typeof v === "string" && v.length > 0 && v.length <= 512;
export const STATE = Object.freeze({ FRESH: "fresh", RESUMED: "resumed", UNKNOWN: "unknown" });

/**
 * The resume state of the run a tool call belongs to, from the record before_agent_run left and the tool call's own context.
 * Returns { state, why }. Only a complete, consistent record of a fresh run is "fresh"; everything else is resumed or unknown.
 */
export function resumeStateOf(runs, event, ctx) {
  const ctxRun = ctx?.runId, evRun = event?.runId;
  if (ctxRun !== undefined && !nonEmpty(ctxRun)) return { state: STATE.UNKNOWN, why: "ctx.runId malformed" };
  if (evRun !== undefined && !nonEmpty(evRun)) return { state: STATE.UNKNOWN, why: "event.runId malformed" };
  if (nonEmpty(ctxRun) && nonEmpty(evRun) && ctxRun !== evRun) return { state: STATE.UNKNOWN, why: "ctx.runId and event.runId differ" };
  const runId = ctxRun ?? evRun;
  if (!nonEmpty(runId)) return { state: STATE.UNKNOWN, why: "no runId" };
  const rec = runs.get(runId);
  if (!rec || typeof rec !== "object") return { state: STATE.UNKNOWN, why: "run never seen by before_agent_run (or evicted)" };
  if (rec.state === STATE.RESUMED) return { state: STATE.RESUMED, why: "restart-resumed run" };
  if (rec.state !== STATE.FRESH) return { state: STATE.UNKNOWN, why: rec.why ?? "run state not determined" };
  if (!nonEmpty(rec.sessionKey) || ctx?.sessionKey !== rec.sessionKey) return { state: STATE.UNKNOWN, why: "sessionKey missing or differs from the run's" };
  if (ctx?.trigger !== undefined && ctx.trigger !== rec.trigger) return { state: STATE.UNKNOWN, why: "trigger differs from the run's" };
  return { state: STATE.FRESH, why: null };
}

/** The hook handlers (exported for tests). `config` is the resolved config; `log` an optional (line) => void. */
export function createGuard(config, log = () => {}) {
  const runs = new Map(); // runId -> { state, trigger, sessionKey, why }
  const anchors = new Map();
  const put = (map, k, v) => { map.delete(k); map.set(k, v); while (map.size > MAX_RUNS) map.delete(map.keys().next().value); };
  // a run never goes back to fresh: resumed/unknown are sticky (a second before_agent_run for the same id cannot clear them)
  const record = (runId, rec) => { const prev = runs.get(runId); put(runs, runId, prev && prev.state !== STATE.FRESH ? prev : rec); };
  const guard = {
    runs,
    /** compat for tests and logs: the run ids recorded as resumed */
    get resumed() { return new Set([...runs].filter(([, r]) => r.state === STATE.RESUMED).map(([k]) => k)); },
    // before_agent_run is fail-closed in the engine: a throw here would block EVERY run (WhatsApp included), so it never throws
    // (review m9). A run it could not inspect is recorded UNKNOWN (or not at all): before_tool_call then treats it as resumed.
    before_agent_run(event, ctx) {
      let runId;
      try { runId = ctx?.runId; } catch { return undefined; }
      if (!nonEmpty(runId)) return undefined;
      try {
        const trigger = ctx.trigger, sessionKey = ctx.sessionKey;
        let rec;
        const prompt = event?.prompt;
        if (!KNOWN_TRIGGERS.has(trigger)) rec = { state: STATE.UNKNOWN, why: "unknown or missing trigger" };
        else if (typeof prompt !== "string") rec = { state: STATE.UNKNOWN, why: "run without a readable prompt" };
        else if (RESUME_RE.test(prompt)) rec = { state: STATE.RESUMED, why: trigger === "user" ? "user turn continuing an interrupted run" : "resumed run" };
        else rec = { state: STATE.FRESH };
        if (rec.state === STATE.FRESH && !nonEmpty(sessionKey)) rec = { state: STATE.UNKNOWN, why: "run without a sessionKey" };
        record(runId, { ...rec, trigger, sessionKey });
        if (rec.state !== STATE.FRESH) log(`run marked ${rec.state}`);
        put(anchors, runId, trigger === "user" ? runId : anchorOf(event?.messages));
      } catch {
        try { record(runId, { state: STATE.UNKNOWN, why: "before_agent_run could not read the run" }); } catch { /* never block a run from here */ }
      }
      return undefined;
    },
    before_tool_call(event, ctx) {
      try {
        const toolName = event?.toolName;
        const params = event?.params;
        // item 3: tamper protection first, in every run (see TAMPER_RE above)
        const tamper = config.tamper === false ? null : tamperCheck(toolName, params, config.roots ?? ROOTS);
        if (tamper) {
          const why = tamper.block ?? tamper.ask;
          log(`protection tamper (${tamper.block ? "blocked" : "approval"}): ${String(toolName).slice(0, 40)}`);
          if (tamper.block || ctx?.trigger !== "user") {
            return { block: true, blockReason: `Blocked: ${why}. Changing the engine's protections is for the owner, from the setup page or the server CLI.` };
          }
          return { requireApproval: { title: "تغيير إعدادات الحماية", description: `This call may change the engine's protections (${why}). Allow ${String(toolName).slice(0, 80)}?`,
            severity: "critical", timeoutMs: 30 * 60_000, allowedDecisions: ["allow-once", "deny"] } };
        }
        // M-4: a Daftra execute_tools decision pins the exact params it judged (the guard runs last, GUARD_PRIORITY), so no other
        // handler's rewrite can turn a judged read into an unjudged write
        const pin = typeof toolName === "string" && DAFTRA_EXECUTE_RE.test(baseToolName(toolName)) && isPlain(params) ? { params: structuredClone(params) } : {};
        if (!isSensitive(config, toolName, params)) return Object.keys(pin).length ? pin : undefined;
        const { state, why } = resumeStateOf(runs, event, ctx);
        const notFresh = state !== STATE.FRESH;
        const runId = ctx?.runId ?? event?.runId;
        const extra = config.injectIdempotencyKey && isPlain(params)
          ? { params: { ...params, idempotency_key: idempotencyKeyFor(ctx?.sessionKey, anchors.get(runId) ?? "no-anchor", toolName, params) } } : {};
        if (notFresh) log(`sensitive call in a ${state} run (${why})`);
        // Claude CLI (engine-cond lab, condition 3): bridged tool calls carry ctx.trigger, and OpenClaw refuses a plugin approval in
        // any run whose trigger is not "user" ("Plugin approval unavailable: event runs have no approval-capable initiating
        // surface."). A restart-resumed run is trigger "event", so asking cannot reach the owner there: block explicitly, with the
        // resume reason, instead of relying on that refusal.
        const cannotAsk = typeof ctx?.trigger === "string" && ctx.trigger !== "user";
        if ((config.mode === "block_on_resume" || cannotAsk) && notFresh) {
          return { block: true, blockReason: state === STATE.RESUMED
            ? "Blocked: sensitive tool in a run the engine resumed after a restart. Ask the owner to confirm first; the earlier attempt's outcome is unknown."
            : "Blocked: sensitive tool in a run whose resume state could not be determined. Ask the owner to confirm first." };
        }
        if (config.mode === "approve_sensitive" || (config.mode === "approve_on_resume" && notFresh)) {
          return { ...pin, ...extra, requireApproval: {
            title: state === STATE.RESUMED ? "تشغيل مستأنف بعد إعادة التشغيل" : state === STATE.UNKNOWN ? "تعذّر التحقق من حالة التشغيل" : "أداة حساسة",
            description: `${state === STATE.RESUMED ? "RESUMED RUN after a gateway restart: the earlier attempt's outcome is unknown. Check the external state first. "
              : state === STATE.UNKNOWN ? "The guard could not prove this run is a fresh owner turn (treated as resumed). Check the external state first. " : ""}Allow ${String(toolName).slice(0, 80)}?`,
            severity: "critical", timeoutMs: 30 * 60_000, allowedDecisions: ["allow-once", "deny"],
          } };
        }
        const out = { ...pin, ...extra };
        return Object.keys(out).length ? out : undefined;
      } catch {
        // fail closed: an exception never lets a call through (the engine also blocks a thrown hook)
        return { block: true, blockReason: "Blocked: the resume guard could not inspect this tool call (fail closed). Ask the owner to confirm first." };
      }
    },
  };
  return guard;
}

export default {
  id: PLUGIN_ID,
  name: "BASHT resume guard",
  description: `Fresh owner approval for sensitive tools in runs the engine resumed after a restart (D-B4-9). allowlist=${ALLOWLIST_STAMP}`,
  register(api) {
    const config = DEFAULT_CONFIG; // never api.pluginConfig (see above)
    const log = (line) => api?.logger?.info?.(`[${PLUGIN_ID}] ${line}`);
    if (ALLOWLIST_ERROR) api?.logger?.warn?.(`[${PLUGIN_ID}] Daftra read allowlist unavailable (${ALLOWLIST_ERROR}): every Daftra call is sensitive`);
    const g = createGuard(config, log);
    api.on("before_agent_run", (event, ctx) => g.before_agent_run(event, ctx), { priority: GUARD_PRIORITY });
    api.on("before_tool_call", (event, ctx) => g.before_tool_call(event, ctx), { priority: GUARD_PRIORITY });
  },
};
