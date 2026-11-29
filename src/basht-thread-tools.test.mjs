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
  ["sessions_history", {}], ["sessions_history", { sessionKey: KEY, sessionId: "s-other", messageId: "m" }], ["sessions_history", { sessionKey: KEY.toUpperCase() }],
  ["sessions_search", { query: "zebra" }], ["sessions_search", { query: "zebra", sessionKey: "agent:main:main" }], ["sessions_list", {}], ["sessions_list", { archived: "all" }],
  ["session_status", { sessionKey: "agent:main:whatsapp:direct:x" }], ["mcp__openclaw__sessions_history", { sessionKey: "agent:main:main" }]];
const SELF_READS = [["sessions_history", { sessionKey: KEY }], ["sessions_history", { sessionKey: `app:owner:${TID}` }], ["sessions_history", { sessionKey: KEY, sessionId: "s-current", messageId: "m" }],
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
