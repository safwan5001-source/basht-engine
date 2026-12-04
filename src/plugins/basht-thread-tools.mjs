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
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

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
// Claude CLI native tools under OpenClaw's normalized names (grep, glob, multi_edit, notebook_edit): judged the same way (2026-12-01)
const FILE_TOOLS = new Set(["read", "ls", "memory_get", "write", "edit", "apply_patch", "grep", "glob", "multi_edit", "notebook_edit"]);
// review r5 m5: other tools that read a local file by path (browser `upload {paths}`, `view_image {path}`): their path keys are judged
// the same way (not their other arguments: a typed text or a URL is not a path)
const PATH_READING_TOOLS = new Set(["browser", "view_image"]);
const STATE_DIRS = [process.env.OPENCLAW_STATE_DIR, "/data/.openclaw"].filter((d) => typeof d === "string" && d.length > 1).map((d) => d.replace(/\/+$/, ""));
// Codex P2: the agent workspace may live INSIDE the state dir (the wrapper's default <state>/workspace). Its files (MEMORY.md, memory/,
// the owner's work) are the thread's own, by design; only <workspace>/.openclaw (workspace plugins) and a path that climbs out with
// ".." stay engine state.
const WORKSPACE = (() => {
  const ws = process.env.OPENCLAW_WORKSPACE_DIR?.trim() || (STATE_DIRS[0] ? `${STATE_DIRS[0]}/workspace` : "");
  return ws ? path.posix.normalize(ws.replace(/\\/g, "/")).replace(/\/+$/, "") : "";
})();
// Codex P2 (guard): the configured config file is engine state wherever it lives, its real path too
const CONFIG_FILES = (() => {
  const c = process.env.OPENCLAW_CONFIG_PATH?.trim() || (STATE_DIRS[0] ? `${STATE_DIRS[0]}/openclaw.json` : "");
  if (!c) return [];
  const lex = path.posix.normalize(c.replace(/\\/g, "/"));
  let real = lex; try { real = fs.realpathSync(lex); } catch { /* not there (yet) */ }
  return [...new Set([lex, real])];
})();
const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// "<workspace>/" not followed by ".openclaw" and with no ".." segment before the next blank or quote
const WS_PREFIX_RE = WORKSPACE ? new RegExp(`${reEsc(WORKSPACE)}/(?!\\.openclaw(?:[/\\s"'\`]|$))(?!\\.\\.(?:[/\\s"'\`]|$))(?![^\\s"'\`]*/\\.\\.(?:[/\\s"'\`]|$))`, "g") : null;
const SESSION_STORE_RE = /openclaw-agent\.sqlite|(?:^|\/)agents\/[^/]+\/(?:agent|sessions)(?:\/|$)|\.jsonl\.zst$/;
/** Does a file-tool path (or an apply_patch body) point into the engine state dir or at a session store? Lexical, fail closed. */
function touchesEngineState(v) {
  if (typeof v !== "string") return false;
  const t = (WS_PREFIX_RE ? v.replace(/\\/g, "/").replace(WS_PREFIX_RE, "WORKSPACE/") : v.replace(/\\/g, "/"));
  return STATE_DIRS.some((d) => t === d || t.includes(`${d}/`)) || /(?:^|\/)\.openclaw(?:\/|$)/.test(t)
    || SESSION_STORE_RE.test(t);
}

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
// the workspace in its lexical and real form (a symlinked /data must not make the thread's own files look like engine state)
const WS_FORMS = WORKSPACE ? [...new Set([WORKSPACE, realish(WORKSPACE)])] : [];
/** The path below the workspace ("" for the workspace itself), or null when abs is outside it or inside <workspace>/.openclaw. */
const belowWorkspace = (abs) => {
  for (const ws of WS_FORMS) {
    if (abs !== ws && !abs.startsWith(`${ws}/`)) continue;
    const rel = abs.slice(ws.length + 1);
    return /^\.openclaw(?:\/|$)/.test(rel) ? null : rel;
  }
  return null;
};
// ---- Review B1/M3 (the resume guard's pathCandidates, kept identical; basht-thread-tools.test.mjs compares the two): OpenClaw
// 2026.11.10's own path resolution for its file tools: resolveLocalPathToCwd (dist/path-utils-*.mjs: preserveAtPrefixedRelativePath,
// then expandPath = normalizeFileReferencePrefix drops ONE leading "@", a "file://" URL -> fileURLToPath, "~"/"~/" -> the OS home),
// the param wrapper's "</arg_value>>" / office-extension repair (agent-tools.params-*.mjs), and apply_patch's resolvePathFromInput
// (no file:// conversion). A relative path resolves against the workspace and against any cwd/workdir the call names.
const XML_ARG_SUFFIX_RE = /<\/arg_value>>+$/;
const OFFICE_EXT_RE = /\.(doc|ppt|xls)(?:odex|codex|xodex|xcodex)$/i;
const OFFICE_EXT = { doc: ".docx", ppt: ".pptx", xls: ".xlsx" };
const dropAt = (e) => { const t = e.startsWith("@") ? e.slice(1) : e; return t.startsWith("@") ? `./${t}` : t; };
const homeOf = (e, home) => (e === "~" || e.startsWith("~/") ? `${home}${e.slice(1)}` : e);
export function pathCandidates(raw, cwd, home) {
  const out = new Set();
  const a = raw.includes("</arg_value>") ? raw.replace(XML_ARG_SUFFIX_RE, "") : raw;
  for (const v of new Set([raw, a, a.replace(OFFICE_EXT_RE, (m, f) => OFFICE_EXT[f.toLowerCase()] ?? m)])) {
    for (const form of v.startsWith("@") ? [v, `./${v}`] : [v]) {
      const t = dropAt(form);
      let x = homeOf(t, home);
      if (t.startsWith("file://")) { try { x = fileURLToPath(t); } catch { x = t; } }
      out.add(path.resolve(cwd, x));
      out.add(path.resolve(cwd, homeOf(t, home))); // apply_patch's resolver: no file:// conversion
    }
  }
  return [...out];
}
// B7 (ENG-1 footer): the ORIGINALS of the owner's documents live in <stateDir>/app-files/ (<id>.<ext>, <id>.meta.json, <id>.derived.md).
// READ-class tools (APP_FILES_READ_TOOLS) may reach exactly that subtree; nothing else under the state dir (app-taint, app-staging,
// app-quarantine, credentials, openclaw.json, transcripts stay blocked), and no tool that writes. A path counts as inside only when
// BOTH its lexical form and its real form (symlinks resolved) are below the real <stateDir>/app-files, and that directory is a real
// directory (not a symlink) directly in the real state dir: a symlink in or to app-files, "..", another letter case or a look-alike
// character all land outside and stay blocked. Path forms OpenClaw resolves ("@", "file://", "~") are judged as for every other path.
export const APP_FILES_DIR_NAME = "app-files";
export const APP_FILES_READ_TOOLS = Object.freeze(new Set(["read", "ls", "grep", "glob"]));
/** The real path of <stateDir>/app-files for each configured state dir, when it is a real directory (not a symlink); checked per call. */
function appFilesRoots() {
  const out = [];
  for (const d of STATE_DIRS) {
    try {
      const dir = `${d}/${APP_FILES_DIR_NAME}`;
      // ONE check (review F9): the real path of app-files must be exactly <real state dir>/app-files and a directory. A symlinked
      // app-files (to the state dir, to anything) resolves elsewhere and gives no carve-out.
      const realState = fs.realpathSync(d), realDir = fs.realpathSync(dir);
      if (realDir !== `${realState}/${APP_FILES_DIR_NAME}` || !fs.statSync(realDir).isDirectory()) continue;
      out.push([path.posix.normalize(dir), realDir]);
    } catch { /* absent or unreadable: no carve-out */ }
  }
  return out;
}
const under = (p, root) => p === root || p.startsWith(`${root}/`);
/** Is the absolute candidate (lexical) and its real path inside <stateDir>/app-files (see above)? */
function inAppFiles(c, roots) {
  const r = realish(c);
  return roots.some(([lex, real]) => (under(c, lex) || under(c, real)) && under(r, real));
}
/** A path argument: every form OpenClaw may resolve it to (and its real path), judged; outside the workspace the raw string too. */
function pathTouchesEngineState(v, cwds = [], { appFiles = null } = {}) {
  if (typeof v !== "string") return false;
  const t = v.replace(/\\/g, "/");
  if (t.includes("\0")) return touchesEngineState(t); // OpenClaw refuses such a path; judged lexically
  if (/^@*(?:file:\/\/\/?)?[A-Za-z]:(?:\/|$)/.test(t.trim())) return true; // review r5 m1: a drive path lands outside the workspace
  const home = os.homedir();
  const base = WORKSPACE || process.cwd();
  const bases = [base, ...cwds.filter((c) => typeof c === "string" && c && !c.includes("\0")).flatMap((c) => pathCandidates(c.replace(/\\/g, "/"), base, home))];
  for (const b of new Set(bases)) {
    for (const c0 of pathCandidates(t, b, home)) {
      if (appFiles && appFiles.length && inAppFiles(c0, appFiles)) continue; // B7: a read of the documents' originals only
      for (const c of new Set([c0, realish(c0)])) {
        if (CONFIG_FILES.includes(c)) return true;
        const rel = belowWorkspace(c);
        // inside the workspace: judge what is left below it (a session store's shape stays denied); elsewhere: the absolute path and
        // the raw string (e.g. "C:\…\.openclaw\…")
        if (rel !== null ? touchesEngineState(rel) : touchesEngineState(c) || touchesEngineState(t)) return true;
      }
    }
  }
  return false;
}
// ---- Review I1: OpenClaw 2026.11.10's apply_patch parser, mirrored line for line (the resume guard's parsePatch, kept identical;
// core-coding-tools-*.mjs parsePatchText / checkPatchBoundaries / parseOneHunk / parseUpdateFileChunk: header lines are TRIMMED).
const PM = Object.freeze({ begin: "*** Begin Patch", end: "*** End Patch", add: "*** Add File: ", del: "*** Delete File: ", upd: "*** Update File: ",
  move: "*** Move to: ", eof: "*** End of File", ctx: "@@ ", ctxEmpty: "@@" });
const patchError = (m) => Object.assign(new Error(m), { patch: true });
function parseChunk(e, first) {
  let i = 0;
  const a = e[0];
  if (a === PM.ctxEmpty || a?.startsWith(PM.ctx)) i = 1;
  else if (!first) throw patchError("update hunk without @@");
  if (i >= e.length || e[i] === PM.eof) throw patchError("empty update hunk");
  let s = 0;
  for (const l of e.slice(i)) {
    if (l === PM.eof) { s += 1; break; }
    const c = l[0];
    if (!c || c === " " || c === "+" || c === "-") { s += 1; continue; }
    if (s === 0) throw patchError("unexpected line in update hunk");
    break;
  }
  return { consumed: s + i };
}
export function parsePatch(text) {
  const t = String(text).trim();
  if (!t) throw patchError("empty patch");
  const all = t.split(/\r?\n/);
  let off = 0, r = all;
  if (all.length >= 4 && all.at(-1) && ["<<EOF", "<<'EOF'", '<<"EOF"'].includes(all[0]) && all.at(-1).endsWith("EOF")) { r = all.slice(1, -1); off = 1; }
  if (r[0]?.trim() !== PM.begin) throw patchError("no *** Begin Patch");
  if (r.at(-1)?.trim() !== PM.end) throw patchError("no *** End Patch");
  const understood = new Set([off, off + r.length - 1]);
  const n = r.slice(1, -1), base = off + 1;
  const targets = [];
  for (let i = 0; i < n.length;) {
    const e = n.slice(i);
    const h = e[0].trim();
    understood.add(base + i);
    if (h.startsWith(PM.add)) {
      targets.push({ kind: "add", path: h.slice(PM.add.length), line: base + i });
      let c = 1; for (const l of e.slice(1)) { if (l.startsWith("+")) c += 1; else break; }
      i += c; continue;
    }
    if (h.startsWith(PM.del)) { targets.push({ kind: "delete", path: h.slice(PM.del.length), line: base + i }); i += 1; continue; }
    if (h.startsWith(PM.upd)) {
      targets.push({ kind: "update", path: h.slice(PM.upd.length), line: base + i });
      let k = 1;
      const o = e[k]?.trim();
      if (o?.startsWith(PM.move)) { targets.push({ kind: "move", path: o.slice(PM.move.length), line: base + i + k }); understood.add(base + i + k); k += 1; }
      let chunks = 0;
      while (k < e.length) {
        const l = e[k];
        if (l.trim() === "") { k += 1; continue; }
        if (l.startsWith("***")) break;
        const sub = e.slice(k);
        const { consumed } = parseChunk(sub, chunks === 0);
        for (let q = 0; q < consumed; q++) if (sub[q] === PM.eof) understood.add(base + i + k + q);
        chunks += 1; k += consumed;
      }
      if (!chunks) throw patchError("empty update hunk");
      i += k; continue;
    }
    throw patchError("not a valid hunk header");
  }
  return { targets, lines: all, understood };
}
/** Review M2: every path key OpenClaw knows (the resume guard's PATH_KEYS); cwd / workdir are checked and are bases for relative paths. */
export const PATH_KEYS = Object.freeze(["path", "paths", "file", "file_path", "filePath", "filepath", "from", "to", "targetPath", "target_path",
  "targetFile", "target_file", "sourcePath", "source_path", "destinationPath", "destination_path", "oldPath", "old_path", "newPath", "new_path",
  "outputPath", "output_path", "inputPath", "input_path", "notebook_path", "notebookPath"]);
const CWD_KEYS = ["cwd", "workdir"];
/** The file-tool decision for engine state: null (fine) or a reason. Unreadable path keys and unparseable patches: refused. */
function fileToolEngineState(n, p, { bodies = true, appFiles = null } = {}) {
  const cwds = CWD_KEYS.map((k) => own(p, k));
  if (cwds.some((c) => c !== undefined && c !== null && typeof c !== "string")) return "unreadable";
  const paths = [];
  for (const k of PATH_KEYS) {
    const v = own(p, k);
    if (v === undefined || v === null) continue;
    if (typeof v === "string") paths.push(v);
    else if (k === "paths" && Array.isArray(v) && v.every((x) => typeof x === "string")) paths.push(...v);
    else return "unreadable";
  }
  const strs = cwds.filter((c) => typeof c === "string");
  if (paths.some((v) => pathTouchesEngineState(v, strs, { appFiles })) || strs.some((c) => pathTouchesEngineState(c, [], { appFiles }))) return "state";
  // Codex (D-B4-13): a native codex apply_patch reaches before_tool_call as {command: <patch text>}
  for (const k of bodies ? ["patch", "input", ...(n === "apply_patch" ? ["command"] : [])] : []) {
    const body = own(p, k);
    if (body === undefined || body === null) continue;
    if (typeof body !== "string") return "unreadable";
    if (touchesEngineState(body)) return "state";
    if (n !== "apply_patch") continue;
    let parsed;
    try { parsed = parsePatch(body); } catch { return "unreadable"; }
    if (parsed.lines.some((l, i) => !parsed.understood.has(i) && l.trim().startsWith("***"))) return "unreadable";
    if (parsed.targets.some((x) => pathTouchesEngineState(x.path, strs))) return "state";
  }
  return null;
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
    const r = fileToolEngineState(n, p, { appFiles: APP_FILES_READ_TOOLS.has(n) ? appFilesRoots() : null });
    if (r === "unreadable") return { d: "deny", why: "a file tool call this policy cannot read (path or patch)" };
    return r ? read("engine state files (other conversations' transcripts)") : null;
  }
  if (PATH_READING_TOOLS.has(n)) {
    const r = fileToolEngineState(n, p, { bodies: false });
    if (r === "unreadable") return { d: "deny", why: `a ${n} call whose file path this policy cannot read` };
    return r ? read("engine state files (other conversations' transcripts)") : null;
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
