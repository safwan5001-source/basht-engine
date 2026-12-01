// D-B4-11 (pending owner decision): the standalone thread-tools plugin (src/plugins/basht-thread-tools.mjs). OFF = not loaded
// (nothing registers a hook); ON = loaded, and then it narrows cross-session tools in app THREAD sessions only.
import assert from "node:assert/strict";
import fs from "node:fs";
import { test } from "node:test";
import plugin, { PLUGIN_ID, POLICY, THREAD_KEY_RE, createThreadTools, decide } from "./plugins/basht-thread-tools.mjs";

const TID = "0123456789abcdef0123456789abcdef", OTHER = "fedcba9876543210fedcba9876543210";
const KEY = `agent:main:app:owner:${TID}`;
const CTX = { runId: "r1", sessionKey: KEY, sessionId: "s-current", trigger: "user" };
const on = () => { const hooks = {}; plugin.register({ on: (n, fn) => { hooks[n] = fn; }, logger: { info() {} } }); return hooks; };
const call = (h, toolName, params, ctx = CTX) => h.before_tool_call({ toolName, params }, ctx);
const blocked = (r) => r?.block === true;

const WRITES = [["sessions_send", { sessionKey: "agent:main:whatsapp:direct:x", message: "hi" }], ["sessions_send", { sessionKey: KEY, message: "self" }],
  ["sessions_spawn", { task: "x" }], ["sessions_create", { message: "x" }], ["sessions", { action: "delete", sessionKey: `agent:main:app:owner:${OTHER}` }],
  ["sessions", { action: "reset" }], ["sessions", { action: "patch", targets: [{ sessionKey: "agent:main:app:owner" }], archived: true }], ["sessions", { action: "stop" }],
  ["sessions", { action: "assign_owner" }], ["sessions", { action: "group_set" }], ["sessions", { action: "group_rename" }], ["sessions", { action: "group_delete" }],
  ["sessions", { action: "brand_new_action" }], ["sessions", {}], ["session_status", { sessionKey: "agent:main:app:owner", model: "x/y" }],
  ["mcp__openclaw__sessions_send", { sessionKey: "x", message: "y" }], ["SESSIONS_SPAWN", { task: "x" }]];
const CROSS_READS = [["sessions_history", { sessionKey: `agent:main:app:owner:${OTHER}` }], ["sessions_history", { sessionKey: "agent:main:app:owner" }],
  ["sessions_history", { sessionKey: KEY, sessionId: "s-other", messageId: "m" }], ["sessions_history", { sessionKey: KEY.toUpperCase() }],
  ["sessions_search", { query: "zebra" }], ["sessions_search", { query: "zebra", sessionKey: "agent:main:main" }], ["sessions_list", {}], ["sessions_list", { archived: "all" }],
  ["session_status", { sessionKey: "agent:main:whatsapp:direct:x" }], ["mcp__openclaw__sessions_history", { sessionKey: "agent:main:main" }]];
const SELF_READS = [["sessions_history", {}], ["sessions_history", { sessionKey: KEY }], ["sessions_history", { sessionKey: `app:owner:${TID}` }], ["sessions_history", { sessionKey: KEY, sessionId: "s-current", messageId: "m" }],
  ["sessions_search", { query: "x", sessionKey: KEY }], ["session_status", {}], ["session_status", { sessionKey: "current" }], ["session_status", { sessionKey: KEY, model: "x/y" }],
  ["sessions", { action: "group_list" }], ["sessions", { action: "owner_profiles" }], ["sessions", { action: "cloud_profiles" }]];
const UNRELATED = [["message", { action: "send", channel: "whatsapp", target: "x", message: "y" }], ["conversations_send", { conversationRef: "x", message: "y" }],
  ["daftra__execute_tools", { calls: [{ name: "daftra_create_invoice" }] }], ["exec", { command: "ls" }], ["read", { path: "x" }], ["sessions_yield", {}], ["agents_wait", { ids: [] }]];

test("OFF: the plugin ships unloaded: no wrapper file loads it; loaded, it registers exactly one hook", () => {
  assert.equal(plugin.id, PLUGIN_ID);
  for (const f of ["src/server.js", "entrypoint.sh", "Dockerfile", "src/app-bridge.js", "src/gateway-link.js", "src/gateway-write-link.js"]) {
    const s = fs.readFileSync(new URL(`../${f}`, import.meta.url), "utf8");
    assert.ok(!s.includes(PLUGIN_ID) && !/plugins\.load\.paths|plugins\.entries/.test(s), `${f} must not load it`);
  }
  assert.deepEqual(Object.keys(on()), ["before_tool_call"]);
  assert.deepEqual({ ...POLICY }, { denySessionWrites: true, crossSessionReads: "deny", denyChannelSends: false });
  const src = fs.readFileSync(new URL("./plugins/basht-thread-tools.mjs", import.meta.url), "utf8").replace(/\/\/.*$/gm, "");
  assert.ok(!/pluginConfig/.test(src), "no config surface (BUG-4)");
});

test("ON (a): session writes are refused in a thread session", () => {
  const h = on();
  for (const [t, p] of WRITES) { const r = call(h, t, p); assert.ok(blocked(r), `${t} ${JSON.stringify(p)}`); assert.match(r.blockReason, /app conversation/); }
});

test("ON (b): cross-session reads are refused by default (deny); reads of the current conversation pass", () => {
  const h = on();
  for (const [t, p] of CROSS_READS) assert.ok(blocked(call(h, t, p)), `${t} ${JSON.stringify(p)}`);
  for (const [t, p] of SELF_READS) assert.equal(call(h, t, p), undefined, `${t} ${JSON.stringify(p)}`);
  for (const [t, p] of UNRELATED) assert.equal(call(h, t, p), undefined, `${t} untouched`);
});

test("ON: the legacy app session, WhatsApp, cron, subagents and malformed keys are untouched", () => {
  const h = on();
  for (const sessionKey of ["agent:main:app:owner", "agent:main:whatsapp:direct:+15550001234", "agent:main:main", "agent:main:cron:x", "agent:main:subagent:abc",
    `agent:main:app:owner:${TID.toUpperCase()}`, `agent:main:app:owner:${TID}:x`, `app:owner:${TID}`, `agent:ops:app:owner:${TID}`, undefined, null, 5, {}]) {
    for (const [t, p] of [...WRITES, ...CROSS_READS]) assert.equal(call(h, t, p, { ...CTX, sessionKey }), undefined, `${String(sessionKey)} ${t}`);
  }
  assert.equal(h.before_tool_call({ toolName: "sessions_send", params: {} }, undefined), undefined, "no ctx: not a thread");
});

test("policy variants: crossSessionReads approve asks (user runs) or blocks (event/cron runs); allow lets reads through; writes stay refused", () => {
  const approve = createThreadTools({ ...POLICY, crossSessionReads: "approve" });
  const r = approve.before_tool_call({ toolName: "sessions_history", params: { sessionKey: "agent:main:main" } }, CTX);
  assert.equal(r.requireApproval.severity, "critical"); assert.deepEqual(r.requireApproval.allowedDecisions, ["allow-once", "deny"]);
  assert.ok(blocked(approve.before_tool_call({ toolName: "sessions_history", params: { sessionKey: "agent:main:main" } }, { ...CTX, trigger: "event" })));
  assert.ok(blocked(approve.before_tool_call({ toolName: "sessions_send", params: {} }, CTX)), "writes are never approvable");
  const allow = createThreadTools({ ...POLICY, crossSessionReads: "allow" });
  for (const [t, p] of CROSS_READS) assert.equal(allow.before_tool_call({ toolName: t, params: p }, CTX), undefined, t);
  assert.ok(blocked(allow.before_tool_call({ toolName: "session_status", params: { sessionKey: "agent:main:main", model: "x/y" } }, CTX)), "another session's model: a write, not a read");
  const noWrites = createThreadTools({ ...POLICY, denySessionWrites: false, crossSessionReads: "allow" });
  for (const [t, p] of WRITES) assert.equal(noWrites.before_tool_call({ toolName: t, params: p }, CTX), undefined, t);
  const channels = createThreadTools({ ...POLICY, denyChannelSends: true });
  for (const t of ["message", "conversations_send", "conversations_turn", "mcp__openclaw__message"]) assert.ok(blocked(channels.before_tool_call({ toolName: t, params: {} }, CTX)), t);
  assert.equal(channels.before_tool_call({ toolName: "message", params: {} }, { ...CTX, sessionKey: "agent:main:app:owner" }), undefined, "legacy still sends");
});

test("fail closed in thread sessions: unreadable params or context block; decide() never allows a malformed call", () => {
  const h = on();
  for (const params of [null, "x", 5, [], new Map(), Object.create({ sessionKey: KEY }), { get sessionKey() { return KEY; } }, { get action() { return "group_list"; } }]) {
    assert.ok(blocked(call(h, "sessions_history", params)), JSON.stringify(params));
  }
  assert.ok(blocked(h.before_tool_call({ get toolName() { throw new Error("x"); } }, CTX)));
  assert.ok(blocked(h.before_tool_call({ toolName: "sessions_list", params: {} }, { get sessionKey() { throw new Error("x"); } })));
  assert.ok(blocked(h.before_tool_call(new Proxy({}, { get() { throw new Error("x"); } }), CTX)));
  assert.equal(decide(POLICY, "sessions_history", { sessionKey: 5 }, CTX).d, "deny");
  // where an ABSENT target means "current" (session_status), an inherited or accessor target must not read as absent
  assert.ok(blocked(call(h, "session_status", Object.create({ sessionKey: "agent:main:main" }))));
  assert.ok(blocked(call(h, "session_status", { get sessionKey() { return "agent:main:main"; } })));
  assert.ok(blocked(call(h, "session_status", new (class P { constructor() { this.sessionKey = "agent:main:main"; } })())), "class instance");
  assert.ok(THREAD_KEY_RE.test(KEY) && !THREAD_KEY_RE.test("agent:main:app:owner"));
});

// ---- independent review of 9badabd (I-3, M-8) ----

test("review I-3: automations writes aimed at another session or channel, plugin and gateway mutations are refused in threads", () => {
  const h = on();
  const deny = [
    ["automations", { action: "add", job: { sessionTarget: "main", payload: { kind: "agentTurn", message: "x" } } }],
    ["automations", { action: "add", job: { sessionTarget: "isolated", payload: { kind: "agentTurn", message: "x" } } }],
    ["automations", { action: "add", job: { sessionTarget: `session:${OTHER}`, payload: { kind: "agentTurn", message: "x" } } }],
    ["automations", { action: "add", job: { payload: { kind: "systemEvent", text: "x" } } }],
    ["automations", { action: "add", job: { sessionTarget: "current", sessionKey: "agent:main:main" } }],
    ["automations", { action: "add", job: { sessionTarget: "current", owner: { sessionKey: "agent:main:main" } } }],
    ["automations", { action: "add", job: { sessionTarget: "current", delivery: { mode: "announce", channel: "whatsapp", to: "+15550001234" } } }],
    ["automations", { action: "add", job: { sessionTarget: "current", delivery: { mode: "webhook" } } }],
    ["automations", { action: "add" }], ["automations", { action: "add", job: "x" }],
    ["automations", { action: "update", jobId: "j1", job: { enabled: true } }], ["automations", { action: "remove", jobId: "j1" }], ["automations", { action: "run", jobId: "j1" }],
    ["automations", { action: "bind" }], ["automations", { action: "scratch_set" }], ["automations", { action: "brand_new" }], ["automations", {}],
    ["automations", { action: "wake", sessionKey: "agent:main:main" }], ["automations", { action: "wake", agentId: "ops" }],
    ["plugins", { action: "disable", pluginId: "basht-thread-tools" }], ["plugins", { action: "disable", pluginId: "basht-resume-guard" }], ["plugins", { action: "reload" }],
    ["plugins", { action: "install", packageName: "x" }], ["plugins", { action: "uninstall" }], ["plugins", { action: "enable" }], ["plugins", { action: "reloadAndResume" }], ["plugins", {}],
    ["gateway", { action: "restart" }], ["gateway", { action: "update.run" }], ["gateway", { action: "update.cleanup", dryRun: true }], ["gateway", {}],
    ["subagents", { action: "cancel", runId: "x" }], ["subagents", {}],
  ];
  for (const [t, p] of deny) assert.ok(blocked(call(h, t, p)), `${t} ${JSON.stringify(p)}`);
  const allow = [
    ["automations", { action: "add", job: { sessionTarget: "current", payload: { kind: "agentTurn", message: "remind me" }, schedule: { kind: "at", at: "2026-12-01T09:00:00Z" } } }],
    ["automations", { action: "add", job: { payload: { kind: "agentTurn", message: "x" } } }],
    ["automations", { action: "add", job: { sessionTarget: "current", sessionKey: KEY, owner: { sessionKey: KEY }, delivery: { mode: "none" } } }],
    ["automations", { action: "status" }], ["automations", { action: "wake" }], ["automations", { action: "wake", sessionKey: "current" }],
    ["plugins", { action: "list" }], ["plugins", { action: "inspect", pluginId: "x" }], ["plugins", { action: "search", query: "x" }],
  ];
  for (const [t, p] of allow) assert.equal(call(h, t, p), undefined, `${t} ${JSON.stringify(p)}`);
  // legacy unchanged
  for (const [t, p] of deny) assert.equal(call(h, t, p, { ...CTX, sessionKey: "agent:main:app:owner" }), undefined, `legacy ${t}`);
});

test("review I-3: conversations_list, other sessions' automations/subagents, transcript searches and engine-state files are cross-session reads", () => {
  const h = on();
  const cross = [["conversations_list", {}], ["conversations_list", { channel: "whatsapp" }], ["automations", { action: "list" }], ["automations", { action: "get", jobId: "j" }],
    ["automations", { action: "runs" }], ["subagents", { action: "list" }], ["subagents", { action: "wait", runIds: ["x"] }],
    ["memory_search", { query: "x", corpus: "sessions" }], ["memory_search", { query: "x", corpus: "all" }], ["memory_search", { query: "x", corpus: "brand_new" }],
    ["read", { path: "/data/.openclaw/agents/main/agent/openclaw-agent.sqlite" }], ["read", { path: "/data/.openclaw/openclaw.json" }],
    ["read", { path: "../../.openclaw/agents/main/agent/openclaw-agent.sqlite-wal" }], ["read", { path: "agents/main/sessions/x.jsonl" }],
    ["ls", { path: "/data/.openclaw" }], ["memory_get", { path: "/data/.openclaw/agents/main/agent/openclaw-agent.sqlite" }],
    ["read", { path: "/home/x/archive/t.jsonl.zst" }], ["write", { path: "/data/.openclaw/openclaw.json", content: "{}" }],
    ["edit", { path: "C:\\data\\.openclaw\\x" }], ["apply_patch", { input: "*** Update File: /data/.openclaw/openclaw.json" }]];
  for (const [t, p] of cross) assert.ok(blocked(call(h, t, p)), `${t} ${JSON.stringify(p)}`);
  const ok = [["memory_search", { query: "x" }], ["memory_search", { query: "x", corpus: "memory" }], ["memory_search", { query: "x", corpus: "wiki" }],
    ["read", { path: "MEMORY.md" }], ["read", { path: "/data/workspace/notes.md" }], ["ls", { path: "." }], ["agents_wait", { ids: [] }]];
  for (const [t, p] of ok) assert.equal(call(h, t, p), undefined, `${t} ${JSON.stringify(p)}`);
  const approve = createThreadTools({ ...POLICY, crossSessionReads: "approve" });
  assert.ok(approve.before_tool_call({ toolName: "conversations_list", params: {} }, CTX).requireApproval);
  for (const a of ["list", "get", "runs", "scratch_get"]) assert.ok(approve.before_tool_call({ toolName: "automations", params: { action: a } }, CTX).requireApproval, `automations ${a} is a read, not a write`);
  const allowReads = createThreadTools({ ...POLICY, crossSessionReads: "allow" });
  assert.equal(allowReads.before_tool_call({ toolName: "automations", params: { action: "list" } }, CTX), undefined);
  assert.ok(blocked(allowReads.before_tool_call({ toolName: "automations", params: { action: "remove", jobId: "j" } }, CTX)), "writes stay refused");
  for (const path of ["/home/u/.openclaw/openclaw.json", "/srv/x/.openclaw", ".openclaw/credentials/x"]) assert.ok(blocked(call(h, "read", { path })), path);
});

test("review: tool names with an openclaw__ prefix are normalised too; sessions_history {} is this conversation (M-8)", () => {
  const h = on();
  for (const t of ["openclaw__sessions_send", "mcp__openclaw__sessions_send", "OPENCLAW__SESSIONS_SPAWN"]) assert.ok(blocked(call(h, t, {})), t);
  assert.equal(call(h, "sessions_history", {}), undefined);
  assert.equal(call(h, "sessions_history", { limit: 5 }), undefined);
});

test("Codex P2: with the default workspace (<state>/workspace) its absolute paths are the thread's own; climbing out or .openclaw stays denied", () => {
  if (process.env.OPENCLAW_WORKSPACE_DIR || process.env.OPENCLAW_STATE_DIR) return; // the default layout only
  const h = on();
  for (const [t, p] of [["read", { path: "/data/.openclaw/workspace/MEMORY.md" }], ["write", { path: "/data/.openclaw/workspace/memory/today.md", content: "x" }],
    ["ls", { path: "/data/.openclaw/workspace" }], ["edit", { file_path: "/data/.openclaw/workspace/notes/a..b.md" }],
    ["apply_patch", { input: "*** Begin Patch\n*** Add File: /data/.openclaw/workspace/a.md\n+hi\n*** End Patch" }], ["read", { path: "notes/x.md", cwd: "/data/.openclaw/workspace" }]]) {
    assert.equal(call(h, t, p), undefined, `${t} ${JSON.stringify(p)}`);
  }
  for (const [t, p] of [["read", { path: "/data/.openclaw/workspace/../openclaw.json" }], ["read", { path: "../openclaw.json" }],
    ["read", { path: "/data/.openclaw/workspace/.openclaw/extensions/x.js" }], ["read", { path: "/data/.openclaw/workspace/agents/main/sessions/s.jsonl" }],
    ["apply_patch", { input: "*** Add File: /data/.openclaw/workspace/../openclaw.json\n+{}" }],
    ["apply_patch", { input: "*** Add File: /data/.openclaw/workspace/x/../../agents/main/agent/openclaw-agent.sqlite\n+{}" }],
    ["apply_patch", { input: "*** Add File: /data/.openclaw/workspace/a.md\n+copy /data/.openclaw/openclaw.json" }]]) {
    assert.ok(blocked(call(h, t, p)), `${t} ${JSON.stringify(p)}`);
  }
});

// ------------------------------------------ review round 5 (B1, I1, M2, M3) ------------------------------------------
import * as guard from "./plugins/basht-resume-guard.mjs";
import { PATH_KEYS, parsePatch, pathCandidates } from "./plugins/basht-thread-tools.mjs";

test("round 5: the thread tools use the guard's exact path resolution, patch parser and path keys (kept identical, both standalone)", () => {
  assert.deepEqual([...PATH_KEYS], [...guard.PATH_KEYS]);
  for (const raw of ["@/data/.openclaw/x", "@@x", "@~/a", "~", "~/b", "file:///data/x", "file://localhost/a/b", "file://h/x", "x</arg_value>>", "a.doccodex", "./@q", "rel/p", "/abs/../p", " sp"]) {
    for (const cwd of ["/data/.openclaw/workspace", "/w"]) assert.deepEqual(pathCandidates(raw, cwd, "/root"), guard.pathCandidates(raw, cwd, "/root"), raw);
  }
  for (const text of ["*** Begin Patch\n*** Add File: a\n+x\n *** Add File: b\n+y\n*** End Patch", "*** Begin Patch\n*** Update File: a\n\t*** Move to: b\n@@\n-x\n+y\n*** End of File\n*** End Patch",
    "<<EOF\n*** Begin Patch\n*** Delete File: c\n*** End Patch\nEOF"]) assert.deepEqual(parsePatch(text), guard.parsePatch(text));
  for (const text of ["*** Add File: a\n+x", "*** Begin Patch\n*** Update File: a\n*** End Patch", "*** Begin Patch\nfoo\n*** End Patch"]) {
    assert.throws(() => parsePatch(text)); assert.throws(() => guard.parsePatch(text));
  }
});

test("round 5 B1/M2/M3: '@', 'file://', '~' forms, every path key, and a relative path against the call's cwd reach the same engine-state check", () => {
  if (process.env.OPENCLAW_WORKSPACE_DIR || process.env.OPENCLAW_STATE_DIR) return; // the default layout only
  const h = on();
  for (const [t, p] of [["read", { path: "@/data/.openclaw/agents/main/agent/openclaw-agent.sqlite" }], ["read", { path: "file:///data/.openclaw/openclaw.json" }],
    ["read", { path: "@../openclaw.json" }], ["read", { path: "@~/.openclaw/openclaw.json" }], ["ls", { path: "file:///data/.openclaw" }],
    ["read", { path: "/data/.openclaw/openclaw.json</arg_value>>" }], ["read", { file: "/data/.openclaw/openclaw.json" }], ["read", { filepath: "../openclaw.json" }],
    ["read", { path: "MEMORY.md", file_path: "../openclaw.json" }], ["read", { paths: ["MEMORY.md", "../agents/main/sessions/s.jsonl"] }],
    ["read", { path: "openclaw.json", cwd: ".." }], ["read", { path: "s.jsonl", cwd: "/data/.openclaw/agents/main/sessions" }], ["read", { path: "x", workdir: "@.." }],
    // M3: the cwd itself is the thread's own, the path relative to it is not (against the workspace it would be /data/openclaw.json)
    ["read", { path: "../../openclaw.json", cwd: "memory" }], ["ls", { path: "../../agents", workdir: "/data/.openclaw/workspace/notes" }],
    ["read", { path: 5 }], ["read", { path: "a.md", file: ["x"] }], ["read", { path: "a.md", cwd: {} }],
    ["apply_patch", { input: "*** Begin Patch\n*** Add File: a.md\n+x\n *** Add File: ../openclaw.json\n+{}\n*** End Patch" }],
    ["apply_patch", { input: "*** Begin Patch\n*** Update File: a.md\n\t*** Move to: @../agents/main/sessions/x.jsonl\n@@\n-a\n+b\n*** End Patch" }],
    ["apply_patch", { input: "*** Begin Patch\n*** Update File: a.md\n@@\n-a\n+b\n *** Add File: ../openclaw.json\n*** End Patch" }],
    ["apply_patch", { input: "*** Add File: a.md\n+no markers" }]]) {
    assert.ok(blocked(call(h, t, p)), `${t} ${JSON.stringify(p)}`);
  }
  for (const [t, p] of [["read", { path: "@MEMORY.md" }], ["read", { path: "file:///data/.openclaw/workspace/MEMORY.md" }], ["read", { path: "notes.md", cwd: "memory" }],
    ["read", { path: "MEMORY.md", file_path: "MEMORY.md" }], ["apply_patch", { input: "*** Begin Patch\n*** Add File: notes/a.md\n+hello\n*** End Patch" }]]) {
    assert.equal(call(h, t, p), undefined, `${t} ${JSON.stringify(p)}`);
  }
});

test("review r5 m1/m5: browser upload / view_image paths into engine state are cross-session reads; drive paths are refused; ordinary uses pass", () => {
  const h = on();
  for (const [t, p] of [["browser", { action: "upload", paths: ["/data/.openclaw/openclaw.json"] }], ["browser", { action: "upload", paths: ["ok.png", "/data/.openclaw/agents/main/agent/openclaw-agent.sqlite"] }],
    ["view_image", { path: "/data/.openclaw/agents/main/sessions/s.jsonl" }], ["view_image", { path: "@/data/.openclaw/openclaw.json" }],
    ["browser", { action: "upload", paths: [42] }], ["read", { path: "C:/data/x" }], ["write", { path: "c:\\x", content: "x" }]]) {
    assert.ok(blocked(call(h, t, p)), `${t} ${JSON.stringify(p)}`);
  }
  for (const [t, p] of [["browser", { action: "open", url: "https://example.com" }], ["browser", { action: "type", input: "see /data/.openclaw/openclaw.json" }],
    ["browser", { action: "upload", paths: ["photo.png"] }], ["view_image", { path: "MEMORY-chart.png" }]]) {
    assert.equal(call(h, t, p), undefined, `${t} ${JSON.stringify(p)}`);
  }
});

test("Codex P2: in threads, a config file configured inside the workspace is engine state (child process: the env is read at load)", async () => {
  const { spawnSync } = await import("node:child_process");
  const src = new URL("./plugins/basht-thread-tools.mjs", import.meta.url).href;
  const code = `const m = await import(${JSON.stringify(src)}); const t = m.createThreadTools(); const ctx = { sessionKey: "agent:main:app:owner:${"a".repeat(32)}" };
    const r = (p) => Boolean(t.before_tool_call({ toolName: "read", params: { path: p } }, ctx));
    console.log(JSON.stringify([r("/srv/ws/settings.json"), r("settings.json"), r("@settings.json"), r("notes.md")]));`;
  const out = spawnSync(process.execPath, ["--input-type=module", "-e", code], { encoding: "utf8",
    env: { ...process.env, OPENCLAW_STATE_DIR: "/srv/state", OPENCLAW_WORKSPACE_DIR: "/srv/ws", OPENCLAW_CONFIG_PATH: "/srv/ws/settings.json" } });
  assert.equal(out.status, 0, out.stderr);
  assert.deepEqual(JSON.parse(out.stdout.trim()), [true, true, true, false]);
});

// D-B4-13: the codex app-server harness relays a NATIVE apply_patch as {command: <patch>} (lab ev/codex-*): judged as the same patch
test("D-B4-13: a native codex apply_patch ({command}) into the engine state dir is refused in a thread; a workspace patch is not", () => {
  const h = on();
  const p = (path) => `*** Begin Patch\n*** Add File: ${path}\n+x\n*** End Patch`;
  assert.ok(blocked(call(h, "apply_patch", { command: p("/data/.openclaw/agents/main/agent/x.txt") })), "state dir: refused");
  assert.ok(blocked(call(h, "apply_patch", { command: "*** Begin Patch\n*** Stray: /data/.openclaw/x\n*** End Patch" })), "a header in disguise: refused");
  assert.ok(blocked(call(h, "apply_patch", { command: 42 })), "unreadable: refused");
  assert.equal(call(h, "apply_patch", { command: p("/data/workspace/notes.md") }), undefined, "the thread's own workspace: allowed");
  assert.equal(call(h, "write", { path: "/data/workspace/a.md", content: "x", command: "/data/.openclaw/openclaw.json" }), undefined, "command is read as a patch only for apply_patch");
});

test("Claude CLI native tools under OpenClaw's normalized names (grep, glob, multi_edit, notebook_edit) cannot reach engine state from a thread", () => {
  const h = on();
  const cross = [["grep", { pattern: "x", path: "/data/.openclaw/agents" }], ["glob", { pattern: "*.jsonl", path: "/data/.openclaw" }],
    ["multi_edit", { file_path: "/data/.openclaw/openclaw.json", edits: [] }], ["notebook_edit", { notebook_path: "/data/.openclaw/x.ipynb", new_source: "x" }],
    ["mcp__openclaw__grep", { pattern: "x", path: "/data/.openclaw" }], ["grep", { pattern: "x", path: 5 }]];
  for (const [t, p] of cross) assert.ok(blocked(call(h, t, p)), `${t} ${JSON.stringify(p)}`);
  const ok = [["grep", { pattern: "x" }], ["grep", { pattern: "x", path: "/data/workspace" }], ["glob", { pattern: "**/*.md" }],
    ["multi_edit", { file_path: "/data/workspace/notes.md", edits: [] }], ["notebook_edit", { notebook_path: "/data/workspace/a.ipynb", new_source: "x" }]];
  for (const [t, p] of ok) assert.equal(call(h, t, p), undefined, `${t} ${JSON.stringify(p)}`);
});
