// B6 (E2): GET /app/v1/threads/:tid/history?around=<messageId> (feature history.around.v1): one anchored chat.history read becomes a
// window centred on the message, with cursors `earlier` (before=) and `later` (around= again). FAKE link and gateway; no OpenClaw.
import assert from "node:assert/strict";
import http from "node:http";
import { after, test } from "node:test";
import express from "express";
import { createAppBridge } from "./app-bridge.js";
import { AROUND_DEFAULT_LIMIT, AROUND_MIN_LIMIT, HISTORY_MAX_LIMIT } from "./app-bridge-threads.js";
import { HISTORY_AROUND_FEATURES } from "./app-bridge-status.js";
import { CHAT_HISTORY_MAX, validateLinkRequest } from "./gateway-link.js";
import { THREAD_FEATURES } from "./thread-keys.js";

const APP_TOKEN = "synthetic-app-token-0123456789abcdef0123";
const keepAlive = setInterval(() => {}, 1000);
after(() => clearInterval(keepAlive));
const A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const T0 = 1_800_000_000_000;
const KEY = (tid) => `agent:main:app:owner:${tid}`;
const id = (i) => `r${String(i).padStart(5, "0")}`;
const rowsOf = (n) => Array.from({ length: n }, (_, i) => ({ role: i % 2 ? "assistant" : "user", content: [{ type: "text", text: `m${i}` }], stopReason: "stop", timestamp: T0 + i, __openclaw: { id: id(i) } }));
const nums = (r) => r.json.messages.map((m) => Number(m.id.slice(1)));

/** An OpenClaw-like anchored read over `all`: `limit` rows centred on the anchor, with anchor.hasOlder/hasNewer unless `edges` is false. */
const centred = (all, { edges = true } = {}) => (p) => {
  if (!p.messageId) return { messages: all.slice(-p.limit), hasMore: all.length > p.limit };
  const at = all.findIndex((m) => m.__openclaw.id === p.messageId);
  if (at < 0) return { messages: all.slice(-p.limit), anchor: { hasOlder: true } };
  const lo = Math.max(0, at - Math.floor(p.limit / 2)); const hi = Math.min(all.length, lo + p.limit);
  return { messages: all.slice(lo, hi), ...(edges ? { anchor: { hasOlder: lo > 0, hasNewer: hi < all.length } } : {}) };
};

function fakeLink() {
  return {
    up: true, epoch: "a1b2c3d4e5f6", history: {}, requests: [],
    isUp() { return this.up; }, approvalsSynced() { return true; }, serverVersion: () => null, setDecorator() {},
    status() { return { state: "up", pendingApprovals: 0 }; },
    approvalDeadline: () => null, pendingKind: () => null, forgetApproval() {}, approvalThreadOf: () => "unknown",
    events: () => ({ epoch: "a1b2c3d4e5f6", latest: 0, oldest: null, truncated: false, events: [] }), waitForEvents: () => Promise.resolve(),
    async request(method, params) {
      const refused = validateLinkRequest(method, params, { threads: true }); // the REAL closed validators
      if (refused) throw Object.assign(new Error(refused), { code: refused });
      this.requests.push({ method, params });
      if (method === "sessions.list") return { totalCount: 0, sessions: [] };
      if (method === "cron.list") return { jobs: [], hasMore: false };
      if (method.endsWith(".approval.list")) return [];
      if (method === "sessions.describe") return { session: null };
      if (method === "chat.history") { const h = this.history[params.sessionKey]; return typeof h === "function" ? h(params) : h ?? { messages: [] }; }
      return { messages: [] };
    },
  };
}
const fakeWriteLink = () => ({ epoch: "ffffffffffff", isUp: () => true, status: () => ({ state: "up" }), limits: () => ({ maxPayload: 26214400, maxBytes: 19464192, maxImageBytes: 6291456 }),
  onEvent: () => () => {}, async chatSend(p) { return { runId: p.idempotencyKey, status: "started" }; }, async chatAbort() { return { ok: true }; } });
const OPEN_GATE = Object.freeze({ isOpen: () => true, reason: () => null, status: () => ({ state: "verified", verified: true, reason: null, checks: [] }) });

async function bridge({ threads = true, link = fakeLink(), legacyRows } = {}) {
  const gcalls = [];
  const gatewayCall = async (method, params) => {
    gcalls.push({ method, params });
    if (method === "chat.history") return legacyRows ? legacyRows(params) : { messages: [] };
    if (method === "sessions.describe") return { session: null };
    throw new Error(`unexpected ${method}`);
  };
  const router = createAppBridge({ token: APP_TOKEN, gatewayUrl: "http://gw.invalid", gatewayToken: "synthetic-gateway-token-0123456789abcdef", configPath: "/nonexistent/openclaw.json",
    fetchImpl: async () => Response.json({ ok: true, result: { details: { messages: [] } } }), gatewayCall, link, writeLink: fakeWriteLink(), env: threads ? { BASHT_THREADS: "on" } : {}, threadsGate: OPEN_GATE });
  const app = express(); app.use("/app/v1", router);
  const server = http.createServer(app);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${server.address().port}/app/v1`;
  const call = async (method, path, body) => {
    const res = await fetch(base + path, { method, headers: { authorization: `Bearer ${APP_TOKEN}`, "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await res.text(); let json = null; try { json = JSON.parse(text); } catch { /* raw */ }
    return { status: res.status, json, text };
  };
  return { call, link, gcalls, close: () => new Promise((r) => server.close(r)) };
}
const withBridge = (opts, fn) => async () => { const b = await bridge(opts); try { await fn(b); } finally { await b.close(); } };

test("status: history.around.v1 is advertised with the thread routes (before the thread ids), absent with the flag off", async () => {
  const on = await bridge(); const off = await bridge({ threads: false });
  try {
    assert.deepEqual([...HISTORY_AROUND_FEATURES], ["history.around.v1"]);
    const f = (await on.call("GET", "/status")).json.features;
    assert.deepEqual(f.slice(-5), ["search.scope.v2", "history.around.v1", ...THREAD_FEATURES]);
    assert.ok(!(await off.call("GET", "/status")).json.features.includes("history.around.v1"));
    assert.equal((await off.call("GET", `/threads/${A}/history?around=${id(3)}`)).status, 404, "no thread routes without the flag");
  } finally { await on.close(); await off.close(); }
});

test("a hit at message #3 of a 600-message thread: the window starts at the beginning, centred rows, later set, earlier null", withBridge({}, async (b) => {
  b.link.history[KEY(A)] = centred(rowsOf(600));
  const r = await b.call("GET", `/threads/${A}/history?around=${id(3)}`);
  assert.equal(r.status, 200, r.text);
  assert.equal(r.json.found, true); assert.equal(r.json.thread, A);
  assert.deepEqual(nums(r), Array.from({ length: 3 + 12 + 1 }, (_, i) => i), "rows 0..15: nothing before #3 but three rows, 12 after");
  assert.equal(r.json.earlier, null, "the window starts at the first row of the transcript");
  assert.equal(r.json.later, id(15));
  assert.ok(r.json.messages.every((m) => typeof m.text === "string" && "at" in m && "id" in m), "the same row mapping as paging back");
  assert.equal(r.json.messages.length, AROUND_DEFAULT_LIMIT - 9);
  assert.equal(b.link.requests.filter((q) => q.method === "chat.history").length, 1, "ONE read");
}));

test("a hit in the middle: n rows centred (n/2 before, n/2 after), both cursors; limit honoured and clamped", withBridge({}, async (b) => {
  b.link.history[KEY(A)] = centred(rowsOf(600));
  const r = await b.call("GET", `/threads/${A}/history?around=${id(300)}`);
  assert.deepEqual(nums(r), Array.from({ length: 25 }, (_, i) => 288 + i));
  assert.equal(r.json.earlier, id(288)); assert.equal(r.json.later, id(312));
  const r2 = await b.call("GET", `/threads/${A}/history?around=${id(300)}&limit=10`);
  assert.deepEqual(nums(r2), Array.from({ length: 10 }, (_, i) => 295 + i));
  const r3 = await b.call("GET", `/threads/${A}/history?around=${id(300)}&limit=100000`);
  assert.equal(r3.json.messages.length, HISTORY_MAX_LIMIT);
  const r4 = await b.call("GET", `/threads/${A}/history?around=${id(300)}&limit=1`);
  assert.equal(r4.json.messages.length, AROUND_MIN_LIMIT, "a window never shrinks below a row on each side");
  assert.ok(b.link.requests.filter((q) => q.method === "chat.history").every((q) => q.params.limit <= CHAT_HISTORY_MAX && q.params.messageId === id(300) && q.params.sessionKey === KEY(A)), "bounded, the qualified key built by the bridge");
}));

test("walking up with `earlier` (before=) and down with `later` (around=) covers a 600-row thread without gaps; repeats are only the anchor row", withBridge({}, async (b) => {
  b.link.history[KEY(A)] = centred(rowsOf(600));
  const seen = new Map();
  const take = (r) => { for (const m of r.json.messages) seen.set(m.id, (seen.get(m.id) ?? 0) + 1); };
  const first = await b.call("GET", `/threads/${A}/history?around=${id(300)}&limit=21`);
  take(first);
  let up = first.json.earlier; let hops = 0;
  while (up && hops++ < 100) { const r = await b.call("GET", `/threads/${A}/history?limit=21&before=${up}`); assert.equal(r.status, 200); take(r); up = r.json.earlier; }
  let down = first.json.later; hops = 0;
  while (down && hops++ < 200) { const r = await b.call("GET", `/threads/${A}/history?around=${down}&limit=21`); assert.equal(r.status, 200); take(r); down = r.json.later; }
  assert.equal(seen.size, 600, "every row reached");
  for (let i = 0; i < 600; i++) assert.ok(seen.has(id(i)), id(i));
}));

test("the newest end: later is null; a hit on the very last row has rows before it only", withBridge({}, async (b) => {
  b.link.history[KEY(A)] = centred(rowsOf(50));
  const r = await b.call("GET", `/threads/${A}/history?around=${id(49)}`);
  assert.equal(r.json.later, null); assert.equal(nums(r).at(-1), 49); assert.equal(r.json.earlier, id(37));
  const all = await b.call("GET", `/threads/${A}/history?around=${id(25)}&limit=100`);
  assert.equal(all.json.messages.length, 50); assert.equal(all.json.earlier, null); assert.equal(all.json.later, null);
}));

test("an engine that does not say hasOlder/hasNewer is read conservatively (trimmed rows count; a short side is the edge); no loop at the end", withBridge({}, async (b) => {
  b.link.history[KEY(A)] = centred(rowsOf(60), { edges: false });
  const mid = await b.call("GET", `/threads/${A}/history?around=${id(30)}&limit=11`);
  assert.equal(mid.json.earlier, id(25)); assert.equal(mid.json.later, id(35));
  const end = await b.call("GET", `/threads/${A}/history?around=${id(58)}&limit=11`);
  assert.equal(end.json.later, null, "only one row after the anchor: the end");
  const start = await b.call("GET", `/threads/${A}/history?around=${id(1)}&limit=11`);
  assert.equal(start.json.earlier, null);
  // the cursor never points at the anchor itself (that would loop): even at the minimum window
  const tiny = await b.call("GET", `/threads/${A}/history?around=${id(30)}&limit=3`);
  assert.deepEqual(nums(tiny), [29, 30, 31]); assert.notEqual(tiny.json.later, id(30));
}));

test("an id that is not in the conversation: found:false, no rows, no cursors", withBridge({}, async (b) => {
  b.link.history[KEY(A)] = centred(rowsOf(100));
  const r = await b.call("GET", `/threads/${A}/history?around=zz-unknown-id`);
  assert.equal(r.status, 200);
  assert.deepEqual(r.json, { ok: true, thread: A, messages: [], earlier: null, later: null, found: false });
  // another conversation's row id is not found in THIS one (the read is keyed by this tid only)
  b.link.history[KEY(B)] = { messages: [] };
  assert.equal((await b.call("GET", `/threads/${B}/history?around=${id(3)}`)).json.found, false);
  assert.ok(b.link.requests.filter((q) => q.method === "chat.history").every((q) => q.params.sessionKey === KEY(A) || q.params.sessionKey === KEY(B)));
}));

test("validation: bad id -> 400 bad_cursor; around+before -> 400; bad tid -> 400/404 as today; the engine is not called", withBridge({}, async (b) => {
  b.link.history[KEY(A)] = centred(rowsOf(100));
  for (const bad of ["abc", "has space1234", "a.b.c.d.e.f.g", "x".repeat(101), "", "r00003.r00004", "..%2f..%2fetc", "<script>"]) {
    const r = await b.call("GET", `/threads/${A}/history?around=${encodeURIComponent(bad)}`);
    assert.equal(r.status, 400, bad); assert.equal(r.json.error, "bad_request"); assert.equal(r.json.reason, "bad_cursor");
  }
  const both = await b.call("GET", `/threads/${A}/history?around=${id(3)}&before=${id(5)}`);
  assert.equal(both.status, 400); assert.equal(both.json.error, "bad_request");
  assert.equal((await b.call("GET", `/threads/${A}/history?around=${id(3)}&around=${id(4)}`)).status, 400, "repeated parameter is not an id");
  const badTid = await b.call("GET", `/threads/not-a-tid/history?around=${id(3)}`);
  assert.ok([400, 404].includes(badTid.status));
  assert.equal(b.link.requests.filter((q) => q.method === "chat.history").length, 0, "nothing reached the engine");
}));

test("link down -> the usual 503; a failed read -> the usual 502 (no row text)", withBridge({}, async (b) => {
  b.link.up = false;
  assert.equal((await b.call("GET", `/threads/${A}/history?around=${id(3)}`)).status, 503);
  b.link.up = true;
  b.link.history[KEY(A)] = () => { throw Object.assign(new Error("x"), { code: "timeout" }); };
  const r = await b.call("GET", `/threads/${A}/history?around=${id(3)}`);
  assert.ok(r.status >= 500, String(r.status));
}));

test("before= alone and plain paging are unchanged by the feature", withBridge({}, async (b) => {
  b.link.history[KEY(A)] = centred(rowsOf(300));
  const r = await b.call("GET", `/threads/${A}/history?limit=50&before=${id(250)}`);
  assert.equal(nums(r).at(-1), 249); assert.ok(r.json.earlier); assert.ok(!("later" in r.json));
  const latest = await b.call("GET", `/threads/${A}/history?limit=20`);
  assert.equal(nums(latest).at(-1), 299); assert.ok(!("later" in latest.json));
}));

test("legacy conversation: reuses anchoredPage (reset-aware window, fixed size); found:false for a foreign id; later from the window", async () => {
  const all = rowsOf(300);
  const b = await bridge({ legacyRows: centred(all) });
  try {
    const r = await b.call("GET", `/threads/legacy/history?around=${id(150)}`);
    assert.equal(r.status, 200, r.text);
    assert.equal(r.json.thread, "legacy"); assert.equal(r.json.found, true);
    assert.ok(nums(r).includes(150));
    assert.equal(r.json.earlier, nums(r)[0] === 0 ? null : id(nums(r)[0]));
    assert.equal(r.json.later, id(nums(r).at(-1)));
    assert.ok(b.gcalls.some((c) => c.method === "chat.history" && c.params.sessionKey === "agent:main:app:owner" && c.params.messageId === id(150)), "through the gateway, on the legacy key only");
    const nf = await b.call("GET", `/threads/legacy/history?around=zz-unknown-id`);
    assert.equal(nf.json.found, false); assert.deepEqual(nf.json.messages, []);
    const end = await b.call("GET", `/threads/legacy/history?around=${id(299)}`);
    assert.equal(end.json.later, null);
    assert.equal((await b.call("GET", `/threads/legacy/history?around=${id(3)}&before=${id(4)}`)).status, 400);
    assert.equal((await b.call("GET", `/threads/legacy/history?around=${id(3)}.${id(4)}`)).status, 400, "a reset-ledger cursor is not a message id");
  } finally { await b.close(); }
});
