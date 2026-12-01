// B6 (E1): POST /app/v1/threads/search with `include` (feature search.scope.v2): the owner's direct WhatsApp chat and the main
// session next to the app conversations. FAKE link, FAKE gateway (sessions.search is recorded and answers what the test says),
// FAKE gateway HTTP (sessions_list rows for the WhatsApp key); no OpenClaw.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import express from "express";
import { createAppBridge } from "./app-bridge.js";
import { SEARCH_BATCH_V2, SEARCH_LIMIT_V2, SEARCH_PER_MINUTE, SEARCH_PER_MINUTE_V2 } from "./app-bridge-threads.js";
import { SEARCH_SCOPE_FEATURES } from "./app-bridge-status.js";
import { hasContent, redactSnippet, safeSearchSnippet } from "./snippet-redact.js";
import { cleanSnippet } from "./app-bridge-convo.js";
import { THREAD_FEATURES } from "./thread-keys.js";

const APP_TOKEN = "synthetic-app-token-0123456789abcdef0123";
const keepAlive = setInterval(() => {}, 1000);
after(() => clearInterval(keepAlive));
const A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const C = "cccccccccccccccccccccccccccccccc";
const OWNER = "+966500000001";
const OWNER_DM = `agent:main:whatsapp:direct:${OWNER}`;
const MAIN = "agent:main:main";
const KEY = (tid) => `agent:main:app:owner:${tid}`;
const T0 = 1_800_000_000_000;
const tidN = (i) => i.toString(16).padStart(32, "0");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "b6-search-"));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

function fakeLink() {
  return {
    up: true, epoch: "a1b2c3d4e5f6", sessions: {}, threads: true,
    isUp() { return this.up; }, approvalsSynced() { return true; }, serverVersion: () => null, setDecorator() {},
    status() { return { state: "up", pendingApprovals: 0 }; },
    approvalDeadline: () => null, pendingKind: () => null, forgetApproval() {}, approvalThreadOf: () => "unknown",
    events: () => ({ epoch: "a1b2c3d4e5f6", latest: 0, oldest: null, truncated: false, events: [] }), waitForEvents: () => Promise.resolve(),
    async request(method) {
      if (method === "sessions.list") return { totalCount: 0, sessions: [] };
      if (method === "cron.list") return { jobs: [], hasMore: false };
      if (method.endsWith(".approval.list")) return [];
      if (method === "sessions.describe") return { session: null };
      return { messages: [] };
    },
  };
}
function fakeWriteLink() {
  return { epoch: "ffffffffffff", isUp: () => true, status: () => ({ state: "up" }), limits: () => ({ maxPayload: 26214400, maxBytes: 19464192, maxImageBytes: 6291456 }),
    onEvent: () => () => {}, async chatSend(p) { return { runId: p.idempotencyKey, status: "started" }; }, async chatAbort() { return { ok: true }; } };
}
const OPEN_GATE = Object.freeze({ isOpen: () => true, reason: () => null, status: () => ({ state: "verified", verified: true, reason: null, checks: [] }) });
let cfgN = 0;
/** config: the gateway config (owners + channels); rows: what sessions_list returns; searchReply(params, n): the sessions.search answer. */
async function bridge({ threads = true, config = { commands: { ownerAllowFrom: [`whatsapp:${OWNER}`] } }, rows = [], searchReply, now, log, failSearch, searchDeadlineMs, listDelayMs = 0, pages } = {}) {
  const configPath = path.join(tmp, `openclaw-${++cfgN}.json`);
  fs.writeFileSync(configPath, JSON.stringify(config));
  const searches = []; const listCalls = [];
  const gatewayCall = async (method, params) => {
    if (method !== "sessions.search") throw new Error(`unexpected ${method}`);
    searches.push(params);
    if (failSearch) throw failSearch;
    if (searchReply) return searchReply(params, searches.length - 1);
    return { results: params.sessionKeys.map((k, i) => ({ sessionKey: k, messageId: `msg-${String(i).padStart(4, "0")}-x`, role: "user", timestamp: T0 + i, snippet: "hello there" })) };
  };
  const fetchImpl = async (url, opts) => {
    const body = JSON.parse(opts.body);
    if (url.endsWith("/tools/invoke") && body.tool === "sessions_list") {
      listCalls.push(body.args);
      if (listDelayMs) await new Promise((r) => setTimeout(r, listDelayMs));
      const off = body.args?.offset ?? 0;
      if (pages) return Response.json({ ok: true, result: { details: { sessions: rows.slice(off, off + pages), hasMore: off + pages < rows.length, nextOffset: off + pages } } });
      return Response.json({ ok: true, result: { details: { sessions: rows, hasMore: false } } });
    }
    return Response.json({ ok: false, error: { type: "not_found" } }, { status: 404 });
  };
  const router = createAppBridge({ token: APP_TOKEN, gatewayUrl: "http://gw.invalid", gatewayToken: "synthetic-gateway-token-0123456789abcdef", configPath,
    fetchImpl, gatewayCall, link: fakeLink(), writeLink: fakeWriteLink(), env: threads ? { BASHT_THREADS: "on" } : {}, threadsGate: OPEN_GATE, ...(log ? { log } : {}), ...(now ? { now } : {}), ...(searchDeadlineMs !== undefined ? { searchDeadlineMs } : {}) });
  const app = express(); app.use("/app/v1", router);
  const server = http.createServer(app);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${server.address().port}/app/v1`;
  const call = async (method, p, body) => {
    const res = await fetch(base + p, { method, headers: { authorization: `Bearer ${APP_TOKEN}`, "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await res.text();
    let json = null; try { json = JSON.parse(text); } catch { /* raw */ }
    return { status: res.status, json, text };
  };
  const search = (body) => call("POST", "/threads/search", body);
  return { call, search, searches, listCalls, close: () => new Promise((r) => server.close(r)) };
}
const withBridge = (opts, fn) => async () => { const b = await bridge(opts); try { await fn(b); } finally { await b.close(); } };
const rowOf = (key) => ({ key });

// ---------------------------------------------------------------- the capability -----------------------------------------------------

test("status: search.scope.v2 is advertised with the thread routes (just before the thread ids), and absent with the flag off", async () => {
  const on = await bridge(); const off = await bridge({ threads: false });
  try {
    const f = (await on.call("GET", "/status")).json.features;
    assert.deepEqual([...SEARCH_SCOPE_FEATURES], ["search.scope.v2"]);
    assert.ok(f.includes("search.scope.v2"));
    assert.deepEqual(f.slice(-5), ["search.scope.v2", "history.around.v1", ...THREAD_FEATURES], "the thread ids stay last (history.around.v1, E2, sits between)");
    assert.equal(new Set(f).size, f.length);
    assert.ok(!(await off.call("GET", "/status")).json.features.includes("search.scope.v2"), "no thread routes: no capability");
    assert.equal((await off.search({ q: "x", tids: [A] })).status, 404);
  } finally { await on.close(); await off.close(); }
});

// ---------------------------------------------------------------- the scope matrix ---------------------------------------------------

const ROWS = [
  OWNER_DM, MAIN, "agent:main:app:owner", KEY(B), KEY(C),
  "agent:main:whatsapp:direct:+966511111111",              // another contact
  "agent:main:whatsapp:group:120363000000000000@g.us",     // a group
  "agent:main:whatsapp:group:direct:+966500000001",        // a group key dressed as a direct chat
  `agent:main:whatsapp:direct:+966511111111:${OWNER}`,     // extra segments
  `agent:other:whatsapp:direct:${OWNER}`,                  // another agent, the owner's number
  "agent:other:main", "agent:main:telegram:direct:123", "agent:main:cron:job1",
].map(rowOf);

test("scope matrix: only the owner's direct WhatsApp chat, main and the named app threads are queried; every other key is dropped", withBridge({ rows: ROWS,
  // the engine "answers" for every key it knows, including ones nobody asked for and spoofed ones
  searchReply: (p) => ({ results: [...new Set([...p.sessionKeys, ...ROWS.map((r) => r.key), KEY(A), KEY(B), "agent:main:app:owner:" + "d".repeat(32)])].map((k, i) => ({ sessionKey: k, messageId: `msg-${String(i).padStart(4, "0")}-x`, role: "assistant", timestamp: T0 + i, snippet: "found it" })) }),
}, async (b) => {
  const r = await b.search({ q: "found", tids: [A], include: ["whatsapp_owner", "main"] });
  assert.equal(r.status, 200, r.text);
  assert.deepEqual(b.searches.map((s) => s.sessionKeys), [[OWNER_DM, MAIN, KEY(A)]], "exactly the allowed set, owner side first");
  const seen = new Set(r.json.results.map((x) => `${x.source}:${x.tid}`));
  assert.deepEqual([...seen].sort(), [`app:${A}`, "main:null", "whatsapp_owner:null"].sort());
  assert.equal(r.json.results.length, 3, "the engine answered for 17 keys; only the 3 allowed ones got through");
  assert.ok(!r.text.includes("agent:"), "no session key leaves the bridge");
  assert.ok(!r.text.includes("@g.us") && !r.text.includes("966511111111"));
}));

test("scope matrix: include only 'whatsapp_owner' never queries main; only 'main' never queries WhatsApp", withBridge({ rows: ROWS }, async (b) => {
  await b.search({ q: "x", tids: [], include: ["whatsapp_owner"] });
  await b.search({ q: "x", include: ["main"] });
  assert.deepEqual(b.searches.map((s) => s.sessionKeys), [[OWNER_DM], [MAIN]]);
}));

test("scope: main is dropped while it is not provably the owner's alone (WhatsApp DMs from others merge into it)", withBridge({
  rows: ROWS, config: { commands: { ownerAllowFrom: [`whatsapp:${OWNER}`] }, channels: { whatsapp: { dmPolicy: "pairing" } } },
}, async (b) => {
  const r = await b.search({ q: "x", tids: [A], include: ["main", "whatsapp_owner"] });
  assert.equal(r.status, 200);
  assert.deepEqual(b.searches[0].sessionKeys, [OWNER_DM, KEY(A)], "main stays out under dmScope main + pairing");
  const r2 = await b.search({ q: "x", include: ["main"] });
  assert.deepEqual(r2.json, { ok: true, results: [], truncated: false }, "nothing to search is an empty answer, not a gateway call");
  assert.equal(b.searches.length, 1);
}));

test("scope: no configured owner (or an unreadable config) means no WhatsApp key at all", async () => {
  for (const config of [{}, { commands: { ownerAllowFrom: ["*"] } }, { commands: { ownerAllowFrom: ["whatsapp:+966522222222"] } }]) {
    const b = await bridge({ rows: ROWS, config });
    try {
      await b.search({ q: "x", tids: [A], include: ["whatsapp_owner"] });
      assert.deepEqual(b.searches[0].sessionKeys, [KEY(A)]);
      if (!config.commands?.ownerAllowFrom?.includes("whatsapp:+966522222222")) assert.equal(b.listCalls.length, 0, "no owner: the session list is not even read");
    } finally { await b.close(); }
  }
});

test("scope: a second WhatsApp account's direct chat of the SAME owner is readable; a key with another owner number is not", withBridge({
  rows: [`agent:main:whatsapp:work:direct:${OWNER}`, "agent:main:whatsapp:work:direct:+966599999999", OWNER_DM].map(rowOf),
}, async (b) => {
  await b.search({ q: "x", include: ["whatsapp_owner"] });
  assert.deepEqual(b.searches[0].sessionKeys, [`agent:main:whatsapp:work:direct:${OWNER}`, OWNER_DM]);
}));

test("spoofing: nothing the caller sends can name a session key; a result outside its own batch's keys is dropped", async () => {
  const b = await bridge({ rows: ROWS });
  try {
    for (const body of [
      { q: "x", include: [OWNER_DM] }, { q: "x", include: ["agent:main:main"] }, { q: "x", include: ["app"] }, { q: "x", include: ["whatsapp_owner", "group"] },
      { q: "x", include: "whatsapp_owner" }, { q: "x", include: { 0: "main" } }, { q: "x", include: [["main"]] }, { q: "x", include: [1] },
      { q: "x", include: ["main", "main", "main", "main", "main"] },
      { q: "x", tids: [OWNER_DM], include: ["main"] }, { q: "x", tids: [KEY(A)] }, { q: "x", tids: [`${A}:${B}`] }, { q: "x", tids: [A, "agent:main:main"] },
      { q: "x", tids: "not-an-array", include: ["main"] },
    ]) {
      const r = await b.search(body);
      assert.equal(r.status, 400, JSON.stringify(body));
    }
    assert.equal(b.searches.length, 0, "a refused body never reaches the gateway");
    // an extra property (a key the client tries to slip in) is simply never read
    const r = await b.search({ q: "x", tids: [A], include: ["whatsapp_owner"], sessionKeys: ["agent:main:whatsapp:group:1@g.us"], keys: [MAIN] });
    assert.equal(r.status, 200);
    assert.deepEqual(b.searches[0].sessionKeys, [OWNER_DM, KEY(A)]);
  } finally { await b.close(); }
});

test("spoofing: results naming a key that is not in THEIR batch (or has a wrong role/id) are dropped", async () => {
  const tids = Array.from({ length: 250 }, (_, i) => tidN(i));
  const b = await bridge({ rows: ROWS, searchReply: (p, n) => ({ results: n === 0
    ? [{ sessionKey: KEY(tids[240]), messageId: "msg-0000-x", role: "user", timestamp: T0, snippet: "from the next batch" }, // not in batch 0
      { sessionKey: OWNER_DM, messageId: "msg-0001-x", role: "toolResult", timestamp: T0, snippet: "tool row" },
      { sessionKey: OWNER_DM, messageId: "bad id", role: "user", timestamp: T0, snippet: "bad id" },
      { sessionKey: OWNER_DM, messageId: "msg-0002-x", role: "user", timestamp: T0, snippet: "kept" }]
    : [] }) });
  try {
    const r = await b.search({ q: "x", tids, include: ["whatsapp_owner"] });
    assert.deepEqual(r.json.results.map((x) => x.snippet), ["kept"]);
  } finally { await b.close(); }
});

// ---------------------------------------------------------------- backward compatibility ---------------------------------------------

test("old body: unchanged answer shape (no source), batches of 100, limit 20, tids required", withBridge({ rows: ROWS }, async (b) => {
  const tids = Array.from({ length: 150 }, (_, i) => tidN(i));
  const r = await b.search({ q: "hello", tids });
  assert.equal(r.status, 200);
  assert.equal(r.json.results.length, 20); assert.equal(r.json.truncated, true);
  assert.deepEqual(Object.keys(r.json.results[0]).sort(), ["at", "messageId", "role", "snippet", "tid"]);
  assert.deepEqual(Object.keys(r.json).sort(), ["ok", "results", "truncated"]);
  assert.equal(b.searches.length, 1); assert.equal(b.searches[0].sessionKeys.length, 100); assert.equal(b.searches[0].limit, 20);
  assert.equal(b.listCalls.length, 0, "the session list is not read for the old body");
  assert.equal((await b.search({ q: "x", tids: [] })).status, 400);
  assert.equal((await b.search({ q: "x" })).status, 400);
  assert.equal((await b.search({ q: "x", tids: [A, "BAD"] })).status, 400);
  assert.equal((await b.search({ q: "", tids: [A] })).status, 400);
  assert.equal((await b.search({ q: "x".repeat(201), tids: [A] })).status, 400);
  assert.equal((await b.search({ q: "x", tids: Array.from({ length: 501 }, (_, i) => tidN(i)) })).status, 400);
  // an empty include is the old body
  const r2 = await b.search({ q: "hello", tids: [A], include: [] });
  assert.deepEqual(Object.keys(r2.json.results[0]).sort(), ["at", "messageId", "role", "snippet", "tid"]);
  assert.deepEqual(b.searches.at(-1).sessionKeys, [KEY(A)]);
  assert.equal(b.listCalls.length, 0);
}));

test("include with empty tids (or none) is a valid search of the owner-side conversations only", withBridge({ rows: ROWS }, async (b) => {
  const r = await b.search({ q: "hello", include: ["whatsapp_owner", "main"] });
  assert.equal(r.status, 200, r.text);
  assert.deepEqual(r.json.results.map((x) => [x.source, x.tid]), [["main", null], ["whatsapp_owner", null]], "newest first; tid null off-app");
  assert.deepEqual(Object.keys(r.json.results[0]).sort(), ["at", "messageId", "role", "snippet", "source", "tid"]);
  const r2 = await b.search({ q: "hello", tids: [], include: ["main"] });
  assert.deepEqual(r2.json.results.map((x) => x.source), ["main"]);
  assert.equal(r.json.truncated, false); assert.ok(!("indexing" in r.json));
}));

// ---------------------------------------------------------------- order, limit, truncated, indexing -----------------------------------

test("mixed sources: newest first across sources, 25 at most, truncated when cut; app rows carry their tid", async () => {
  const b = await bridge({ rows: ROWS, searchReply: (p) => ({ results: [
    ...p.sessionKeys.flatMap((k, i) => Array.from({ length: 10 }, (_, j) => ({ sessionKey: k, messageId: `m-${i}-${j}-xxxx`, role: j % 2 ? "user" : "assistant", timestamp: T0 + i * 100 + j, snippet: `hit ${i} ${j}` }))),
  ] }) });
  try {
    const r = await b.search({ q: "hit", tids: [A, B], include: ["whatsapp_owner", "main"] }); // 4 keys x 10 = 40 rows
    assert.equal(r.status, 200);
    assert.equal(SEARCH_LIMIT_V2, 25);
    assert.equal(r.json.results.length, 25); assert.equal(r.json.truncated, true);
    const ats = r.json.results.map((x) => x.at);
    assert.deepEqual(ats, [...ats].sort((x, y) => y - x), "newest first");
    // keys in query order: WhatsApp (i=0), main (1), A (2), B (3); row times grow with i*100 + j: B's rows are the newest
    assert.deepEqual([r.json.results[0].source, r.json.results[0].tid], ["app", B]);
    assert.deepEqual(new Set(r.json.results.map((x) => x.source)), new Set(["app", "main"]), "the oldest rows (WhatsApp, then A's) fell off the cut");
    assert.equal(b.searches[0].limit, 25);
    // under the limit: not truncated
    const small = await bridge({ rows: ROWS });
    try {
      const s = await small.search({ q: "hello", tids: [A, B], include: ["whatsapp_owner", "main"] });
      assert.equal(s.json.results.length, 4); assert.equal(s.json.truncated, false);
    } finally { await small.close(); }
  } finally { await b.close(); }
});

test("a call that returned its full limit may have had more: truncated, even with fewer than limit kept", async () => {
  const b = await bridge({ rows: ROWS, searchReply: (p) => ({ results: Array.from({ length: 25 }, (_, i) => ({ sessionKey: p.sessionKeys[0], messageId: `m-${i}-xxxxxx`, role: "user", timestamp: T0 + i, snippet: i < 10 ? "ok" : "/data/x/y" })) }) });
  try {
    const r = await b.search({ q: "x", tids: [A], include: ["main"] });
    assert.equal(r.json.results.length, 10); assert.equal(r.json.truncated, true);
  } finally { await b.close(); }
});

test("indexing: passed through when the engine says its index is still being built, absent otherwise", async () => {
  const b = await bridge({ rows: ROWS, searchReply: (p, n) => ({ indexing: n === 0, results: [] }) });
  try {
    assert.equal((await b.search({ q: "x", tids: [A], include: ["main"] })).json.indexing, true);
    assert.ok(!("indexing" in (await b.search({ q: "x", tids: [A], include: ["main"] })).json));
  } finally { await b.close(); }
});

// ---------------------------------------------------------------- batching ---------------------------------------------------------

test("batches: at most 200 keys per sessions.search call (200 -> 1 call, 201 -> 2, 450 -> 3), each key once, order kept", async () => {
  assert.equal(SEARCH_BATCH_V2, 200);
  for (const [total, expected] of [[200, [200]], [201, [200, 1]], [450, [200, 200, 50]], [2, [2]]]) {
    const b = await bridge({ rows: ROWS });
    try {
      const tids = Array.from({ length: total - 2 }, (_, i) => tidN(i)); // + the WhatsApp chat and main
      const r = await b.search({ q: "x", tids, include: ["whatsapp_owner", "main"] });
      assert.equal(r.status, 200, r.text);
      assert.deepEqual(b.searches.map((s) => s.sessionKeys.length), expected, `${total} keys`);
      const all = b.searches.flatMap((s) => s.sessionKeys);
      assert.equal(new Set(all).size, total, "no key twice");
      assert.deepEqual(all.slice(0, 2), [OWNER_DM, MAIN]);
      if (total > 2) assert.equal(all[2], KEY(tidN(0)));
      assert.ok(b.searches.every((s) => s.limit === 25 && s.query === "x"));
    } finally { await b.close(); }
  }
});

test("batches: 500 app tids without include use the old size (100) and stop at 20 results", async () => {
  const b = await bridge();
  try {
    const r = await b.search({ q: "x", tids: Array.from({ length: 500 }, (_, i) => tidN(i)) });
    assert.equal(r.json.results.length, 20); assert.equal(r.json.truncated, true);
    assert.deepEqual(b.searches.map((s) => s.sessionKeys.length), [100]);
  } finally { await b.close(); }
});

test("the same tid twice, and the legacy tid, are one key each", withBridge({ rows: ROWS }, async (b) => {
  await b.search({ q: "x", tids: [A, A, "legacy"], include: ["main"] });
  assert.deepEqual(b.searches[0].sessionKeys, [MAIN, KEY(A), "agent:main:app:owner"]);
}));

// ---------------------------------------------------------------- snippets ---------------------------------------------------------

const REDACTION = [
  ["plain text is untouched", "see you at 5 pm, bring the report", "see you at 5 pm, bring the report"],
  ["arabic is untouched", "اجتماع الساعة الخامسة مع العميل", "اجتماع الساعة الخامسة مع العميل"],
  ["container path /data", "saved to /data/workspace/notes.md ok", "saved to … ok"],
  ["container path /app", "run (/app/src/server.js) now", "run (…) now"],
  ["quoted /tmp", 'cp "/tmp/out/x.png" y', 'cp "…" y'],
  ["assignment path", "FILE=/data/secret.txt next", "FILE=… next"],
  ["file url", "open file:///data/x/y.txt please", "open … please"],
  ["home path", "see ~/notes/plan.md today", "see … today"],
  ["a normal URL path is kept", "see https://example.com/app/v1/status for it", "see https://example.com/app/v1/status for it"],
  ["a relative path is kept", "edit src/app/x.js", "edit src/app/x.js"],
  ["Bearer token", "Authorization: Bearer abcDEF123456.ghi-jkl_mno~pqr+stu=", "Authorization: Bearer •••"],
  ["Basic credentials", "Authorization: Basic dXNlcjpwYXNzd29yZA==", "Authorization: Basic •••"],
  ["prose that starts with Basic is kept", "Basic authentication is old", "Basic authentication is old"],
  ["prose with bearer is kept", "the bearer of news", "the bearer of news"],
  ["sk key", "my key sk-proj-abcdefghijklmnop1234 ok", "my key ••• ok"],
  ["anthropic key", "sk-ant-api03-AbCdEf_123456789xyz", "•••"],
  ["github token", "ghp_abcdefghijklmnopqrstuvwxyz0123456789 and more", "••• and more"],
  ["github pat", "github_pat_11ABCDEFG0abcdefghijklmnopqrstuv", "•••"],
  ["slack token", "xoxb-123456789012-abcdefghijkl", "•••"],
  ["aws key id", ["AKIA", "ABCDEFGHIJKLMNOP"].join(""), "•••"],  // built at run time: secret scanners flag literal key-shaped fixtures
  ["google key", ["AIza", "SyA1234567890abcdefghijklmnopqrstuvw"].join(""), "•••"],
  ["jwt", "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.abc123def456 end", "token ••• end"],
  ["NAME=value", "OPENAI_API_KEY=abc123 and DB_PASSWORD='p w' ok", "OPENAI_API_KEY=••• and DB_PASSWORD=••• ok"],
  ["lowercase name", "api_token = hello-world ok", "api_token = ••• ok"],
  ["secret name", "CLIENT_SECRET=xyz", "CLIENT_SECRET=•••"],
  ["url query key", "GET /x?api_key=abc123&page=2", "GET /x?api_key=•••&page=2"],
  ["json pair", '{"password": "hunter2", "user": "ali"}', '{"password": "•••", "user": "ali"}'],
  ["name without a secret word is kept", "USER=ali PATH_MODE=fast", "USER=ali PATH_MODE=fast"],
  ["url credentials", "postgres://admin:s3cret@db.example.com:5432/app", "postgres://•••@db.example.com:5432/app"],
  ["url without credentials is kept", "https://example.com:8080/a", "https://example.com:8080/a"],
  ["hex run", "hash 0123456789abcdef0123456789abcdef0123 done", "hash ••• done"],
  ["base64 run", "blob QWxhZGRpbjpvcGVuIHNlc2FtZTEyMzQ1Njc4OTBhYmM= end", "blob ••• end"],
  ["23 hex characters are kept", "id 0123456789abcdef0123456 ok", "id 0123456789abcdef0123456 ok"],
  ["a 31-hex tail cut by the gateway window is hidden", "tail of key 3f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5 end", "tail of key ••• end"],
  ["31 base64-ish characters are kept", "id 0a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5 ok".replace("0a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5", "0a1B2c3D4e5F6g7H8i9J0k1L2m3N4o"), "id 0a1B2c3D4e5F6g7H8i9J0k1L2m3N4o ok"],
  ["a long hyphenated slug is kept", "see the-very-long-slug-with-lots-of-dashes-words-here ok", "see the-very-long-slug-with-lots-of-dashes-words-here ok"],
  ["a uuid is kept", "run 11111111-1111-4111-8111-111111111111 ok", "run 11111111-1111-4111-8111-111111111111 ok"],
  // B6 review: container paths after ANY non-word character, and zero-width characters
  ["path after colon", "path:/data/.openclaw/openclaw.json", "path:…"],
  ["path after >", "see>/app/server.js", "see>…"],
  ["path after pipe", "x|/root/.ssh/id_rsa", "x|…"],
  ["path after arabic comma", "المسار،/data/secret/x", "المسار،…"],
  ["path after zero-width space", "\u200b/data/x/y", "…"],
  ["path after zero-width space and word", "file\u200b /data/x/y", "file …"],
  ["path after fullwidth solidus", "／data／x／y", "…"],
  ["path after parenthesis and brace", "({/etc/passwd})", "({…})"],
  ["two paths in a row", "/data/a/b /tmp/c/d", "… …"],
  ["a path-like tail of a word is kept", "foo/data/x and a.b/app/c and -/tmp/z and ./root/y", "foo/data/x and a.b/app/c and -/tmp/z and ./root/y"],
  ["colon: password", "password: hunter2pass", "password: •••"],
  ["colon: spaced", "api_key : abcd1234efgh", "api_key : •••"],
  ["colon: apikey, api-key", "apikey: a1 and api-key: b2", "apikey: ••• and api-key: •••"],
  ["colon: secret, pwd, passwd, credential", "secret: s1 pwd: p2 passwd: p3 credential: c4", "secret: ••• pwd: ••• passwd: ••• credential: •••"],
  ["colon: env-style names", "OPENAI_API_KEY: sk1x CLIENT_SECRET: zz", "OPENAI_API_KEY: ••• CLIENT_SECRET: •••"],
  ["colon: quoted value", 'token: "a b c" ok', 'token: ••• ok'],
  ["colon: two-word names", "api key: abc123 and private key = xyz9", "api key: ••• and private key = •••"],
  ["colon: authorization token", "Authorization: Token abcdef123456", "Authorization: Token •••"],
  ["colon: authorization bearer", "authorization: Bearer abc.def-ghi", "authorization: Bearer •••"],
  ["colon: authorization basic and digest", "Authorization: Basic dXNlcjpwYXNz Authorization: Digest user=\"x\"", "Authorization: Basic ••• Authorization: Digest •••"],
  ["colon: authorization with no scheme", "Authorization: abc123", "Authorization: •••"],
  ["colon: plain words are kept", "note: remember the milk. key: lime", "note: remember the milk. key: lime"],
  ["arabic: password name with =", "كلمة السر=Abc12345", "كلمة السر=•••"],
  ["arabic: password name with colon", "كلمة المرور: Abc12345 تمام", "كلمة المرور: ••• تمام"],
  ["arabic: key, token, code names", "مفتاح: k9x2 توكن = t8 رمز: r7", "مفتاح: ••• توكن = ••• رمز: •••"],
  ["arabic prose is kept", "كلمة طيبة صدقة، والمفتاح تحت السجادة يا أحمد", "كلمة طيبة صدقة، والمفتاح تحت السجادة يا أحمد"],
  ["arabic prose with a colon is kept", "الوقت: غدا الساعة ٥ والمكان: المكتب", "الوقت: غدا الساعة ٥ والمكان: المكتب"],
  ["private key block", "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----", "•••"],
];
for (const [name, input, expected] of REDACTION) {
  test(`redaction: ${name}`, () => {
    assert.equal(redactSnippet(input), expected);
    assert.equal(redactSnippet(redactSnippet(input)), expected, "idempotent");
  });
}

test("redaction: a secret that the 300-character cut would split is gone before the cut", () => {
  const raw = `${"a ".repeat(140)}sk-abcdefghijklmnopqrstuvwxyz0123456789 tail`;
  const out = safeSearchSnippet(raw, cleanSnippet);
  assert.ok(!/sk-/.test(out) && !/abcdefghijkl/.test(out), out);
  assert.ok(out.length <= 300);
});

test("redaction: snippets are cleaned with cleanSnippet AND redacted; one that is empty afterwards has no content", () => {
  assert.equal(safeSearchSnippet("hello MEDIA:/data/x.png world", cleanSnippet), "hello 📎 world");
  for (const raw of ["", "   ", "/data/a/b", "sk-abcdefghijklmnop", "MEDIA:/data/a.png", "…", "•••", "(/tmp/x/y)", null, undefined]) {
    assert.equal(safeSearchSnippet(raw, cleanSnippet), "", JSON.stringify(raw));
  }
  assert.equal(hasContent("…"), false); assert.equal(hasContent("a"), true); assert.equal(hasContent("٣"), true);
  assert.equal(redactSnippet(undefined), "");
});

test("route: snippets reach the browser redacted; a result with nothing left is dropped (not kept empty)", async () => {
  const snippets = ["token is Bearer abcDEF1234567890xyz here", "/data/workspace/a.txt", "see /app/src/x.js and MEDIA:/data/y.png please", "plain", "sk-abcdefghijklmnopqrst", "  "];
  const b = await bridge({ rows: ROWS, searchReply: (p) => ({ results: snippets.map((s, i) => ({ sessionKey: p.sessionKeys[0], messageId: `m-${i}-xxxxxx`, role: "user", timestamp: T0 + i, snippet: s })) }) });
  try {
    for (const body of [{ q: "x", tids: [A], include: ["main"] }, { q: "x", tids: [A] }]) {
      const r = await b.search(body);
      assert.deepEqual(r.json.results.map((x) => x.snippet).sort(), ["plain", "see … and 📎 please", "token is Bearer •••  here".replace("  ", " ")].sort(), JSON.stringify(body));
      assert.ok(!/\/data|\/app|sk-|abcDEF/.test(r.text));
    }
  } finally { await b.close(); }
});

// ---------------------------------------------------------------- rate limit, logs, failures -------------------------------------------

test("rate limit: the old body keeps 30 a minute, the extended body has its own 120, refused ones are 429, the window slides, bad bodies do not count", async () => {
  let t = T0;
  const b = await bridge({ rows: ROWS, now: () => t });
  try {
    assert.equal(SEARCH_PER_MINUTE, 30); assert.equal(SEARCH_PER_MINUTE_V2, 120);
    for (let i = 0; i < 5; i++) assert.equal((await b.search({ q: "", tids: [A] })).status, 400); // refused before the limiter
    for (let i = 0; i < 30; i++) assert.equal((await b.search({ q: "x", tids: [A] })).status, 200, `old body ${i + 1}`);
    const r = await b.search({ q: "x", tids: [A] });
    assert.equal(r.status, 429); assert.equal(r.json.error, "rate_limited");
    assert.equal(b.searches.length, 30, "the limited request never reached the gateway");
    // the extended body is a separate window: 120 more are fine, the 121st is not (and the old body stays limited)
    for (let i = 0; i < 120; i++) assert.equal((await b.search({ q: "x", tids: [A], include: ["main"] })).status, 200, `extended ${i + 1}`);
    assert.equal((await b.search({ q: "x", tids: [A], include: ["main"] })).status, 429);
    assert.equal((await b.search({ q: "x", tids: [A] })).status, 429);
    t += 61_000;
    assert.equal((await b.search({ q: "x", tids: [A] })).status, 200);
    assert.equal((await b.search({ q: "x", tids: [A], include: ["main"] })).status, 200);
  } finally { await b.close(); }
});

// ---------------------------------------------------------------- deadline ---------------------------------------------------------

test("deadline: a slow gateway ends the extended search between batches with what was gathered, truncated:true, never an error", async () => {
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const b = await bridge({ rows: ROWS, searchDeadlineMs: 120, searchReply: async (p, n) => { await sleep(80); return { results: [{ sessionKey: p.sessionKeys[0], messageId: `m-${n}-xxxxxx`, role: "user", timestamp: T0 + n, snippet: `batch ${n}` }] }; } });
  try {
    const tids = Array.from({ length: 500 }, (_, i) => tidN(i)); // + the WhatsApp key: 3 batches of 200 at most
    const t = Date.now();
    const r = await b.search({ q: "x", tids, include: ["whatsapp_owner"] });
    assert.equal(r.status, 200, r.text);
    assert.equal(r.json.truncated, true);
    assert.ok(b.searches.length >= 1 && b.searches.length < 3, `calls: ${b.searches.length}`);
    assert.equal(r.json.results.length, b.searches.length);
    assert.ok(Date.now() - t < 1500);
    assert.ok(r.json.results.every((x) => ["app", "whatsapp_owner"].includes(x.source)));
  } finally { await b.close(); }
});

test("deadline: a later batch failing keeps what was gathered (truncated); the first one failing is the usual error", async () => {
  const b = await bridge({ rows: ROWS, searchReply: (p, n) => { if (n > 0) throw Object.assign(new Error("late"), { code: "timeout" }); return { results: [{ sessionKey: p.sessionKeys[0], messageId: "m-0-xxxxxx", role: "user", timestamp: T0, snippet: "first" }] }; } });
  try {
    const r = await b.search({ q: "x", tids: Array.from({ length: 300 }, (_, i) => tidN(i)), include: ["main"] });
    assert.equal(r.status, 200); assert.equal(r.json.truncated, true); assert.deepEqual(r.json.results.map((x) => x.snippet), ["first"]);
  } finally { await b.close(); }
  const b2 = await bridge({ rows: ROWS, failSearch: Object.assign(new Error("down"), { code: "timeout" }) });
  try { assert.equal((await b2.search({ q: "x", tids: Array.from({ length: 300 }, (_, i) => tidN(i)), include: ["main"] })).status, 502); } finally { await b2.close(); }
});

test("deadline: the session-list paging stops at the deadline: the pages read are used, the answer is truncated, never widened", async () => {
  const many = [...Array.from({ length: 250 }, (_, i) => rowOf(`agent:main:cron:job${i}`)), rowOf(OWNER_DM)]; // the WhatsApp row is on the last page
  const b = await bridge({ rows: many, pages: 100, listDelayMs: 80, searchDeadlineMs: 100 });
  try {
    const r = await b.search({ q: "hello", tids: [A], include: ["whatsapp_owner"] });
    assert.equal(r.status, 200, r.text);
    assert.equal(r.json.truncated, true);
    assert.ok(b.listCalls.length < 3, `pages read: ${b.listCalls.length}`);
    assert.deepEqual(b.searches[0].sessionKeys, [KEY(A)], "a key not read in time is simply absent, nothing else is added");
  } finally { await b.close(); }
  const full = await bridge({ rows: many, pages: 100 });
  try {
    const r = await full.search({ q: "hello", tids: [A], include: ["whatsapp_owner"] });
    assert.deepEqual(full.searches[0].sessionKeys, [OWNER_DM, KEY(A)]); assert.equal(r.json.truncated, false);
    assert.equal(full.listCalls.length, 3);
  } finally { await full.close(); }
});

test("deadline: nothing readable in time and no app keys is truncated:true, never a definitive empty answer (Codex P2)", async () => {
  const many = [...Array.from({ length: 250 }, (_, i) => rowOf(`agent:main:cron:job${i}`)), rowOf(OWNER_DM)]; // the WhatsApp row is on the last page
  const b = await bridge({ rows: many, pages: 100, listDelayMs: 80, searchDeadlineMs: 100 });
  try {
    const r = await b.search({ q: "hello", tids: [], include: ["whatsapp_owner"] });
    assert.equal(r.status, 200, r.text);
    assert.deepEqual(r.json.results, []);
    assert.equal(r.json.truncated, true, "an unfinished session list is never a complete 'no matches'");
    assert.equal(b.searches.length, 0, "no search call without a key");
  } finally { await b.close(); }
  const full = await bridge({ rows: many, pages: 100 });
  try {
    const r = await full.search({ q: "hello", tids: [], include: ["whatsapp_owner"] });
    assert.equal(r.json.truncated, false); assert.deepEqual(full.searches[0].sessionKeys, [OWNER_DM]);
  } finally { await full.close(); }
});

test("page cap: more sessions than MAX_LIST_PAGES pages and no key found is truncated:true, never a definitive empty answer (Codex P2)", async () => {
  const many = [...Array.from({ length: 2100 }, (_, i) => rowOf(`agent:main:cron:job${i}`)), rowOf(OWNER_DM)]; // the WhatsApp row lies beyond 20 pages of 100
  const b = await bridge({ rows: many, pages: 100 });
  try {
    const r = await b.search({ q: "hello", tids: [], include: ["whatsapp_owner"] });
    assert.equal(r.status, 200, r.text);
    assert.deepEqual(r.json.results, []);
    assert.equal(r.json.truncated, true, "an unread tail of the session list is never a complete 'no matches'");
    assert.equal(b.searches.length, 0, "no search call without a key");
  } finally { await b.close(); }
  const small = await bridge({ rows: [...Array.from({ length: 1500 }, (_, i) => rowOf(`agent:main:cron:job${i}`)), rowOf(OWNER_DM)], pages: 100 });
  try {
    const r = await small.search({ q: "hello", tids: [], include: ["whatsapp_owner"] });
    assert.equal(r.json.truncated, false); assert.deepEqual(small.searches[0].sessionKeys, [OWNER_DM]);
  } finally { await small.close(); }
});

// ---------------------------------------------------------------- redaction cost ---------------------------------------------------

test("redaction cost: 200 KB adversarial strings are handled in under 50 ms each (input capped at 4096 characters, patterns linear)", () => {
  const N = 200_000;
  const cases = {
    "a.": "a.".repeat(N / 2), "a-": "a-".repeat(N / 2), "key-": "key-".repeat(N / 4), "a": "a".repeat(N), "x:": "x:".repeat(N / 2), "a=": "a=".repeat(N / 2),
    "Bearer ": "Bearer ".repeat(N / 7), "json": '"key": '.repeat(N / 7), "ab1": "ab1".repeat(N / 3), "sk-": "sk-".repeat(N / 3), "paths": " /data/".repeat(N / 7),
    "keyA_": "keyA_".repeat(N / 5), "url": "a://a:".repeat(N / 6), "jwt": "eyJaaaaa.".repeat(N / 9), "pem": "-----BEGIN PRIVATE KEY-----".repeat(N / 27),
    "arabic": "مرحبا بك ".repeat(N / 9), "KEY": "KEY".repeat(N / 3), "key=": "key=".repeat(N / 4), "token:": "token: ".repeat(N / 7), "Authorization": "Authorization: Token ".repeat(N / 20),
    "b64url": crypto.randomBytes(150_000).toString("base64url"), "dotted ips": Array.from({ length: 20_000 }, (_, i) => `10.0.${i % 255}.${i % 7}`).join("."),
    "dotted": "a.b-c.d_e-".repeat(N / 10), "colon run": ":".repeat(N), "eq run": "=".repeat(N), "spaces": "key" + " ".repeat(N) + "=x", "quotes": '"'.repeat(N), "api key": "api key ".repeat(N / 8),
  };
  for (const [name, input] of Object.entries(cases)) {
    redactSnippet(input); // warm
    const t = performance.now();
    const out = redactSnippet(input);
    const ms = performance.now() - t;
    assert.ok(ms < 50, `${name}: ${ms.toFixed(1)} ms`);
    assert.ok(out.length <= 4096);
    const t2 = performance.now(); safeSearchSnippet(input, cleanSnippet); assert.ok(performance.now() - t2 < 50, `${name} (safeSearchSnippet)`);
  }
});

test("failures: an engine error is a clean 502, a refused call 400, no gateway at all 503; nothing about the query or conversations is logged", async () => {
  const lines = [];
  const log = { warn: (_c, m) => lines.push(String(m)), info: (_c, m) => lines.push(String(m)), error: (_c, m) => lines.push(String(m)) };
  const q = "needle-q-1234";
  const b = await bridge({ rows: ROWS, log, failSearch: Object.assign(new Error(`boom for ${q} ${A}`), { code: "timeout" }) });
  try {
    const r = await b.search({ q, tids: [A], include: ["whatsapp_owner"] });
    assert.equal(r.status, 502); assert.equal(r.json.error, "engine_unavailable");
    assert.ok(lines.length > 0);
    assert.ok(lines.every((l) => !l.includes(q) && !l.includes(A) && !l.includes(OWNER)), lines.join("|"));
  } finally { await b.close(); }
  const refused = await bridge({ rows: ROWS, failSearch: Object.assign(new Error("bad"), { refused: true }) });
  try { assert.equal((await refused.search({ q: "x", tids: [A], include: ["main"] })).status, 400); } finally { await refused.close(); }
});

test("failures: the session list failing for the WhatsApp key is a clean 502, never a partial answer", async () => {
  const down = await (async () => { // an unreachable gateway HTTP side
    const configPath = path.join(tmp, "down.json"); fs.writeFileSync(configPath, JSON.stringify({ commands: { ownerAllowFrom: [`whatsapp:${OWNER}`] } }));
    const router = createAppBridge({ token: APP_TOKEN, gatewayUrl: "http://gw.invalid", gatewayToken: "synthetic-gateway-token-0123456789abcdef", configPath,
      fetchImpl: async () => { throw new Error("offline"); }, gatewayCall: async () => ({ results: [] }), link: fakeLink(), writeLink: fakeWriteLink(), env: { BASHT_THREADS: "on" }, threadsGate: OPEN_GATE });
    const app = express(); app.use("/app/v1", router);
    const server = http.createServer(app); await new Promise((r) => server.listen(0, "127.0.0.1", r));
    const res = await fetch(`http://127.0.0.1:${server.address().port}/app/v1/threads/search`, { method: "POST", headers: { authorization: `Bearer ${APP_TOKEN}`, "content-type": "application/json" }, body: JSON.stringify({ q: "x", tids: [A], include: ["whatsapp_owner"] }) });
    const out = { status: res.status, json: await res.json() };
    await new Promise((r) => server.close(r));
    return out;
  })();
  assert.equal(down.status, 502); assert.equal(down.json.error, "engine_unavailable");
});
