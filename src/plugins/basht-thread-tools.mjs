// BASHT thread tools (pending owner decision D-B4-11): a small, trusted, STANDALONE OpenClaw plugin, a sibling of the D-B4-9
// resume guard, loaded the same way (plugins.load.paths + plugins.entries.basht-thread-tools). NOT loaded by anything in the
// wrapper: OFF by default. Loading and enabling it IS the switch (OpenClaw 2026.11.10 gives a standalone plugin file an empty config
// schema, integration BUG-4, so the policy below is code, not config).
//
// Why (security campaign finding I-2): under write-link option A an app thread turn runs as the owner, so the "*" deny list of
// tools.toolsBySender does not apply, and a compliant model steered by text inside a thread can read OTHER conversations
// (sessions_history / sessions_search / sessions_list) and act on other sessions (sessions_send, sessions_spawn, sessions_create,
// the `sessions` management tool). D-B4-1b keeps tools.sessions.visibility unchanged, so this narrows only app THREAD sessions,
// exactly `agent:main:app:owner:<32 hex>`. The legacy app session (`agent:main:app:owner`), WhatsApp, cron, subagents and every
// other session are untouched.
//
// When loaded, for thread sessions only:
//   (a) denySessionWrites: refuse sessions_send, sessions_spawn, sessions_create, every writing action of the `sessions` tool
//       (patch, stop, reset, delete, assign_owner, group_*; unknown actions too) and a session_status model override aimed at
//       another session.
//   (b) crossSessionReads ("deny" | "approve" | "allow"): sessions_history, sessions_search, sessions_list and session_status that
//       target any session other than the current one (a missing target where the tool's default is "all sessions" counts as
//       other; sessions_list always lists others). "approve" asks the owner (critical plugin approval); OpenClaw cannot ask in
//       runs whose trigger is not "user", so there it blocks.
//   (c) denyChannelSends (off): optionally also refuse the outbound channel tools message / conversations_send /
//       conversations_turn. Off, a thread can still send a channel message exactly as the legacy session can.
// Anything this hook cannot inspect in a thread session is refused (fail closed).
export const PLUGIN_ID = "basht-thread-tools";
import path from "node:path";

export const THREAD_KEY_RE = /^agent:main:app:owner:[0-9a-f]{32}$/;
export const POLICY = Object.freeze({ denySessionWrites: true, crossSessionReads: "deny", denyChannelSends: false });
export const READ_MODES = Object.freeze(["deny", "approve", "allow"]);
const SESSION_WRITE_TOOLS = new Set(["sessions_send", "sessions_spawn", "sessions_create"]);
const SESSIONS_READ_ACTIONS = new Set(["cloud_profiles", "owner_profiles", "group_list"]);
const CHANNEL_SEND_TOOLS = new Set(["message", "conversations_send", "conversations_turn"]);
// review I-3: more cross-session surfaces
const AUTOMATION_READ_ACTIONS = new Set(["status"]); // list/get/runs/scratch_get show other sessions' jobs: cross-session reads
const AUTOMATION_LISTING = new Set(["list", "get", "runs", "scratch_get"]);
const PLUGIN_READ_ACTIONS = new Set(["list", "inspect", "search"]);
const MEMORY_LOCAL_CORPORA = new Set(["memory", "wiki"]); // MEMORY.md/USER.md/memory/*.md (+ wiki): the owner's shared memory, by design
// File tools: the engine state dir holds every session's transcripts (agents/<id>/agent/openclaw-agent.sqlite) and config/secrets
const FILE_TOOLS = new Set(["read", "ls", "memory_get", "write", "edit", "apply_patch"]);
const STATE_DIRS = [process.env.OPENCLAW_STATE_DIR, "/data/.openclaw"].filter((d) => typeof d === "string" && d.length > 1).map((d) => d.replace(/\/+$/, ""));
// Codex P2: the agent workspace may live INSIDE the state dir (the wrapper's default <state>/workspace). Its files (MEMORY.md, memory/,
// the owner's work) are the thread's own, by design; only <workspace>/.openclaw (workspace plugins) and a path that climbs out with
// ".." stay engine state.
const WORKSPACE = (() => {
  const ws = process.env.OPENCLAW_WORKSPACE_DIR?.trim() || (STATE_DIRS[0] ? `${STATE_DIRS[0]}/workspace` : "");
  return ws ? path.posix.normalize(ws.replace(/\\/g, "/")).replace(/\/+$/, "") : "";
})();
const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// "<workspace>/" not followed by ".openclaw" and with no ".." segment before the next blank or quote
const WS_PREFIX_RE = WORKSPACE ? new RegExp(`${reEsc(WORKSPACE)}/(?!\\.openclaw(?:[/\\s"'\`]|$))(?!\\.\\.(?:[/\\s"'\`]|$))(?![^\\s"'\`]*/\\.\\.(?:[/\\s"'\`]|$))`, "g") : null;
const inWorkspace = (abs) => WORKSPACE && (abs === WORKSPACE || abs.startsWith(`${WORKSPACE}/`)) && !/^\.openclaw(?:\/|$)/.test(abs.slice(WORKSPACE.length + 1));
const SESSION_STORE_RE = /openclaw-agent\.sqlite|(?:^|\/)agents\/[^/]+\/(?:agent|sessions)(?:\/|$)|\.jsonl\.zst$/;
/** A path argument: resolved against the workspace (relative paths are the agent's), then judged. */
function pathTouchesEngineState(v) {
  if (typeof v !== "string") return false;
  const t = v.replace(/\\/g, "/");
  if (WORKSPACE && !t.includes("\0") && !t.startsWith("~")) {
    const abs = path.posix.resolve(WORKSPACE, t);
    // inside the workspace: judge what is left below it (a session store's shape, a nested ".openclaw", a "C:\\…" path all stay denied)
    if (inWorkspace(abs)) return touchesEngineState(abs.slice(WORKSPACE.length + 1));
    return touchesEngineState(abs) || touchesEngineState(t);
  }
  return touchesEngineState(t);
}
/** Does a file-tool path (or an apply_patch body) point into the engine state dir or at a session store? Lexical, fail closed. */
function touchesEngineState(v) {
  if (typeof v !== "string") return false;
  const t = (WS_PREFIX_RE ? v.replace(/\\/g, "/").replace(WS_PREFIX_RE, "WORKSPACE/") : v.replace(/\\/g, "/"));
  return STATE_DIRS.some((d) => t === d || t.includes(`${d}/`)) || /(?:^|\/)\.openclaw(?:\/|$)/.test(t)
    || SESSION_STORE_RE.test(t);
}

// Claude CLI bridges tools as OpenClaw names; a server prefix or the CLI's mcp__openclaw__ form is stripped, lowercased.
const baseName = (n) => String(n).toLowerCase().replace(/^(?:mcp__)?openclaw__/, "");
const isPlain = (v) => v !== null && typeof v === "object" && !Array.isArray(v) && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const own = (o, k) => { const d = Object.getOwnPropertyDescriptor(o, k); if (d && !("value" in d)) throw new Error("accessor"); return d?.value; };

/** Does `target` name the current thread session? Accepts the qualified key, its unqualified form, "current", or absent (when absent means current). */
function isCurrent(target, sessionKey, absentMeansCurrent) {
  if (target === undefined || target === null) return absentMeansCurrent;
  if (typeof target !== "string") return false;
  return target === sessionKey || target === sessionKey.slice("agent:main:".length) || target === "current";
}

/** The decision for one tool call in a thread session: null (allow), "deny" or "approve", with the reason. */
export function decide(policy, toolName, params, ctx) {
  const n = baseName(toolName);
  const p = params === undefined ? {} : params;
  if (!isPlain(p) || Object.getOwnPropertySymbols(p).length || !Object.values(Object.getOwnPropertyDescriptors(p)).every((d) => "value" in d)) return { d: "deny", why: "unreadable parameters" };
  const key = ctx.sessionKey;
  const read = (why) => (policy.crossSessionReads === "allow" ? null : { d: policy.crossSessionReads === "approve" ? "approve" : "deny", why });
  if (SESSION_WRITE_TOOLS.has(n)) return policy.denySessionWrites ? { d: "deny", why: `${n} is not available in app conversations` } : null;
  if (n === "sessions") {
    const action = own(p, "action");
    if (typeof action === "string" && SESSIONS_READ_ACTIONS.has(action)) return null;
    return policy.denySessionWrites ? { d: "deny", why: "session management is not available in app conversations" } : null;
  }
  if (n === "session_status") {
    const target = own(p, "sessionKey");
    const current = isCurrent(target, key, true);
    if (own(p, "model") !== undefined && !current && policy.denySessionWrites) return { d: "deny", why: "changing another session's model is not available in app conversations" };
    return current ? null : read("another session's status");
  }
  if (n === "sessions_history") {
    const sid = own(p, "sessionId");
    if (sid !== undefined && sid !== ctx.sessionId) return read("another transcript");
    return isCurrent(own(p, "sessionKey"), key, true) ? null : read("another conversation's history"); // M-8: {} = this conversation
  }
  if (n === "conversations_list") return read("listing external conversations");
  if (n === "subagents") {
    const action = own(p, "action");
    if (action === "cancel" || typeof action !== "string") return policy.denySessionWrites ? { d: "deny", why: "cancelling runs is not available in app conversations" } : null;
    return read("other sessions' subagents"); // a thread cannot spawn (a), so any subagent belongs to another session
  }
  if (n === "automations") {
    const action = own(p, "action");
    if (typeof action === "string" && AUTOMATION_READ_ACTIONS.has(action)) return null;
    if (typeof action === "string" && AUTOMATION_LISTING.has(action)) return read("other sessions' automations");
    if (!policy.denySessionWrites) return null;
    if (action === "add") {
      const job = own(p, "job");
      if (!isPlain(job)) return { d: "deny", why: "an automation without a readable job" };
      const target = own(job, "sessionTarget"), jobKey = own(job, "sessionKey"), owner = own(job, "owner"), delivery = own(job, "delivery"), payload = own(job, "payload");
      const kind = isPlain(payload) ? own(payload, "kind") : undefined;
      const targetOk = target === "current" || (target === undefined && kind === "agentTurn");
      const keyOk = jobKey === undefined || isCurrent(jobKey, key, false);
      const ownerOk = owner === undefined || (isPlain(owner) && (own(owner, "sessionKey") === undefined || isCurrent(own(owner, "sessionKey"), key, false)));
      const deliveryOk = delivery === undefined || (isPlain(delivery) && own(delivery, "channel") == null && own(delivery, "to") == null && own(delivery, "mode") !== "webhook");
      return targetOk && keyOk && ownerOk && deliveryOk ? null : { d: "deny", why: "an automation aimed at another session or channel" };
    }
    if (action === "wake") return isCurrent(own(p, "sessionKey"), key, true) && own(p, "agentId") === undefined ? null : { d: "deny", why: "waking another session" };
    return { d: "deny", why: "changing automations is not available in app conversations" }; // update/remove/run/bind/…: the job may target any session
  }
  if (n === "plugins") {
    const action = own(p, "action");
    return typeof action === "string" && PLUGIN_READ_ACTIONS.has(action) ? null : policy.denySessionWrites ? { d: "deny", why: "plugin changes are not available in app conversations" } : null;
  }
  if (n === "gateway") return policy.denySessionWrites ? { d: "deny", why: "gateway changes are not available in app conversations" } : null;
  if (n === "memory_search") {
    const corpus = own(p, "corpus");
    return corpus === undefined || (typeof corpus === "string" && MEMORY_LOCAL_CORPORA.has(corpus)) ? null : read("searching session transcripts");
  }
  if (FILE_TOOLS.has(n)) {
    for (const k of ["path", "file_path", "cwd"]) if (pathTouchesEngineState(own(p, k))) return read("engine state files (other conversations' transcripts)");
    for (const k of ["patch", "input"]) if (touchesEngineState(own(p, k))) return read("engine state files (other conversations' transcripts)");
    return null;
  }
  if (n === "sessions_search") return isCurrent(own(p, "sessionKey"), key, false) ? null : read("searching other conversations");
  if (n === "sessions_list") return read("listing other conversations");
  if (CHANNEL_SEND_TOOLS.has(n)) return policy.denyChannelSends ? { d: "deny", why: `${n} is not available in app conversations` } : null;
  return null;
}

export function createThreadTools(policy = POLICY, log = () => {}) {
  return {
    before_tool_call(event, ctx) {
      let key;
      try { key = ctx?.sessionKey; } catch { return { block: true, blockReason: "Blocked: the thread tool policy could not read this call's session (fail closed)." }; }
      if (typeof key !== "string" || !THREAD_KEY_RE.test(key)) return undefined; // legacy app session, WhatsApp, cron, …: untouched
      try {
        const r = decide(policy, event?.toolName, event?.params, ctx);
        if (!r) return undefined;
        log(`${r.d}: ${baseName(event?.toolName)} (${r.why})`);
        const cannotAsk = typeof ctx.trigger === "string" && ctx.trigger !== "user";
        if (r.d === "approve" && !cannotAsk) {
          return { requireApproval: { title: "قراءة محادثة أخرى", description: `This conversation's turn wants ${r.why} (${String(event.toolName).slice(0, 60)}). Allow once?`,
            severity: "critical", timeoutMs: 10 * 60_000, allowedDecisions: ["allow-once", "deny"] } };
        }
        return { block: true, blockReason: `Blocked in this app conversation: ${r.why}. Ask the owner to do it from the conversation it belongs to.` };
      } catch {
        return { block: true, blockReason: "Blocked: the thread tool policy could not inspect this call (fail closed)." };
      }
    },
  };
}

export default {
  id: PLUGIN_ID,
  name: "BASHT thread tools",
  description: "Narrows cross-session tools in BASHT app thread sessions only (pending owner decision D-B4-11).",
  register(api) {
    const g = createThreadTools(POLICY, (line) => api?.logger?.info?.(`[${PLUGIN_ID}] ${line}`));
    api.on("before_tool_call", (event, ctx) => g.before_tool_call(event, ctx));
  },
};
