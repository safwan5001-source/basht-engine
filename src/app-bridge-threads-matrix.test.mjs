// B4 (P2-B4-1): GET /threads/:tid/runs/:K over the FULL scenario cross-product (coordinator brief, fix round 2), through the real
// route, runOutcome(), the bounded paging and the REAL link validators (validateLinkRequest). The expected outcome of every row
// is the decision table of docs/BASHT_APP_BRIDGE.md "Run outcome", written out below independently of the implementation.
//   cached: a live record (sent through this bridge, one streamed delta, no final event) | uncached (fresh bridge)
//   wait:   agent.wait ok | timeout | error | unavailable (no answer)
//   seg:    K's turn within the newest 50 rows | beyond 50 rows (located by paging) | unreachable (paging cannot tell)
//   conts:  0 | 1 | 2 restart continuations inside K's turn
//   notice: a trailing engine status notice yes | no
//   final:  K's final row present | only a toolUse preamble
//   later:  a later user turn (with its OWN continuation) exists | not
import assert from "node:assert/strict";
import http from "node:http";
import { after, test } from "node:test";
import express from "express";
import { createAppBridge } from "./app-bridge.js";
import { validateLinkRequest } from "./gateway-link.js";

const APP_TOKEN = "synthetic-app-token-0123456789abcdef0123";
const keepAlive = setInterval(() => {}, 1000);
after(() => clearInterval(keepAlive));
const A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const KEY = `agent:main:app:owner:${A}`;
const K = "11111111-1111-4111-8111-111111111111";
const KL = "22222222-2222-4222-8222-222222222222";
const T0 = Date.now(); // engine row times are wall-clock ms

function fakeLink() {
  return {
    up: true, epoch: "a1b2c3d4e5f6", sessions: {}, all: [], unreachable: false, wait: undefined, failWait: false, threads: true,
    isUp() { return this.up; }, approvalsSynced: () => true, serverVersion: () => null, setDecorator() {},
    status() { return { state: "up", pendingApprovals: 0 }; }, approvalDeadline: () => null, pendingKind: () => null, forgetApproval() {},
    approvalThreadOf: () => "unknown", events: () => ({ epoch: "a1b2c3d4e5f6", latest: 0, oldest: null, truncated: false, events: [] }), waitForEvents: () => Promise.resolve(),
    async request(method, p) {
      const refused = validateLinkRequest(method, p, { threads: this.threads });
      if (refused) throw Object.assign(new Error(refused), { code: refused });
      if (method === "sessions.list") return { totalCount: 0, sessions: [] };
      if (method === "sessions.describe") return { session: this.sessions[p.key] ?? null };
      if (method === "agent.wait") {
        if (this.failWait) throw Object.assign(new Error("timeout"), { code: "timeout" });
        return { status: this.wait ?? "timeout" };
      }
      if (method === "chat.history") {
        if (!p.messageId) return { messages: this.all.slice(-p.limit), hasMore: this.all.length > p.limit };
        const at = this.all.findIndex((m) => m.__openclaw?.id === p.messageId);
        if (this.unreachable) return { messages: this.all.slice(Math.max(0, at - 19), at + 1) }; // no anchor.hasOlder: cannot tell
        const lo = Math.max(0, at - p.limit + 1);
        return { messages: this.all.slice(lo, at + 1), anchor: { hasOlder: lo > 0 } };
      }
      if (method.endsWith(".approval.list")) return [];
      throw new Error(`unexpected ${method}`);
    },
  };
}
function fakeWriteLink(link) {
  return {
    epoch: "ffffffffffff", listeners: new Set(), isUp: () => true, status: () => ({ state: "up" }),
    onEvent(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); },
    emit(name, p) { for (const fn of this.listeners) fn(name, p); },
    async chatSend(p) { const q = `agent:main:${p.sessionKey}`; link.sessions[q] ??= { key: q, sessionId: "sid-1" }; return { runId: p.idempotencyKey, status: "started" }; },
  };
}
async function bridge(link, writeLink) {
  const router = createAppBridge({ token: APP_TOKEN, gatewayUrl: "http://gw.invalid", gatewayToken: "synthetic-gateway-token-0123456789abcdef",
    configPath: "/nonexistent/openclaw.json", fetchImpl: async () => { throw new Error("no http"); }, gatewayCall: async () => { throw new Error("no cli"); },
    link, writeLink, env: { BASHT_THREADS: "on" }, recentAcceptMs: 1,
    threadsGate: { isOpen: () => true, reason: () => null, status: () => ({ state: "verified", verified: true, reason: null, checks: [] }) } });
  const app = express(); app.use("/app/v1", router);
  const server = http.createServer(app);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${server.address().port}/app/v1`;
  const call = async (method, path, body) => {
    const res = await fetch(base + path, { method, headers: { authorization: `Bearer ${APP_TOKEN}`, "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: res.status, json: await res.json() };
  };
  return { call, close: () => new Promise((r) => server.close(r)) };
}

let seq = 0;
const id = (p) => `${p}${String(++seq).padStart(6, "0")}`;
const asst = (runId, text, stopReason, extra = {}) => ({ role: "assistant", content: [{ type: "text", text }], stopReason, timestamp: T0 + seq, __openclaw: { id: id("a"), runId, ...extra } });

/** The conversation's rows for one scenario (oldest first). */
function rowsFor(c) {
  const rows = [{ role: "user", content: "older", timestamp: T0 + 0, __openclaw: { id: id("o") } }, asst("older-run", "older answer", "stop")];
  rows.push({ role: "user", idempotencyKey: `${K}:user`, content: "the question", timestamp: T0 + 1, __openclaw: { id: id("k") } });
  const tools = c.seg === "within" ? 0 : c.seg === "beyond" ? 60 : 230;
  for (let i = 0; i < tools; i++) rows.push({ role: "toolResult", toolCallId: `t${i}`, content: [{ type: "text", text: "x" }], timestamp: T0 + 2, __openclaw: { id: id("t") } });
  rows.push({ role: "assistant", content: [{ type: "text", text: "Let me check" }, { type: "toolCall", id: "c1", name: "read" }], stopReason: "toolUse", timestamp: T0 + 3, __openclaw: { id: id("p"), runId: K } });
  if (c.final) rows.push(asst(K, "K FINAL", "stop"));
  for (let n = 1; n <= c.conts; n++) {
    rows.push(asst(`R${n}`, `partial ${n}`, "toolUse", { turnBoundary: true, continuation: { source: "restart" } })); // a continuation's partial
    rows.push(asst(`R${n}`, `final ${n}`, "stop"));
  }
  // the engine's notice row carries a stop reason too (integration BUG-2: the notice final has stopReason): only the notice flag excludes it
  if (c.notice) rows.push({ role: "assistant", content: [{ type: "text", text: "↪️ Model Fallback: x", openclawStatusNotice: true }], stopReason: "stop", timestamp: T0 + 9, __openclaw: { id: id("n"), runId: c.conts ? `R${c.conts}` : K } });
  if (c.later) {
    rows.push({ role: "user", idempotencyKey: `${KL}:user`, content: "a later question", timestamp: T0 + 10, __openclaw: { id: id("l") } });
    rows.push(asst("RL", "LATER partial", "toolUse", { continuation: { source: "restart" } }));
    rows.push(asst("RL", "LATER FINAL", "stop"));
  }
  return rows;
}

/** The decision table, written out per scenario. */
function expected(c) {
  if (c.seg === "unreachable") return { status: "unknown", text: "", textPending: false, interrupted: false, resumed: null };
  const resumed = c.conts ? { runId: `R${c.conts}`, text: `final ${c.conts}`, textPending: false } : null;
  const w = c.wait === "unavailable" ? "timeout" : c.wait;
  let status; let text = ""; let textPending = false;
  if (c.final) { status = w === "error" ? "error" : "done"; text = "K FINAL"; }
  else if (w === "ok") { status = "done"; textPending = true; }
  else if (w === "error") { status = "error"; text = c.cached ? "streamed" : ""; } // F2b: an errored run settles with what it produced
  else if (c.conts) status = "unknown";
  else if (c.cached) { status = "running"; text = "streamed"; }
  else status = "unknown";
  return { status, text, textPending, interrupted: c.conts > 0, resumed };
}

const cases = [];
for (const cached of [true, false]) for (const wait of ["ok", "timeout", "error", "unavailable"]) for (const seg of ["within", "beyond", "unreachable"])
  for (const conts of [0, 1, 2]) for (const notice of [true, false]) for (const final of [true, false]) for (const later of [true, false])
    cases.push({ cached, wait, seg, conts, notice, final, later });

test(`run outcome matrix: ${cases.length} scenarios (cached × wait × segment × continuations × notice × final × later turn)`, async () => {
  assert.equal(cases.length, 576);
  const failures = [];
  for (const c of cases) {
    const link = fakeLink();
    const w = fakeWriteLink(link);
    const b = await bridge(link, w);
    try {
      if (c.cached) {
        const s = await b.call("POST", `/threads/${A}/send`, { message: "the question", clientMsgId: K });
        assert.equal(s.status, 202, JSON.stringify(s.json));
        w.emit("chat", { runId: K, sessionKey: KEY, seq: 1, state: "delta", deltaText: "streamed" });
      }
      link.all = rowsFor(c);
      link.unreachable = c.seg === "unreachable";
      if (c.wait === "unavailable") link.failWait = true; else link.wait = c.wait;
      const r = await b.call("GET", `/threads/${A}/runs/${K}`);
      const got = { status: r.json.status, text: r.json.text, textPending: r.json.textPending === true, interrupted: r.json.interrupted, resumed: r.json.resumed };
      const want = expected(c);
      try {
        assert.deepEqual(got, want);
        if (c.seg === "unreachable") assert.equal(r.json.located, false);
        assert.ok(!JSON.stringify(got).includes("LATER"), "a later turn is never attributed to K");
        assert.ok(!JSON.stringify(got).includes("Model Fallback") && !JSON.stringify(got).includes("Let me check"), "never a notice or a preamble as text");
      } catch (e) { failures.push(`${JSON.stringify(c)}\n   got  ${JSON.stringify(got)}\n   want ${JSON.stringify(want)}`); }
    } finally { await b.close(); }
  }
  assert.equal(failures.length, 0, `${failures.length} of ${cases.length} scenarios differ:\n${failures.slice(0, 8).join("\n")}`);
});

test("run outcome decision table (pure function): every row, incl. F1-F4, stop classes, notices, #42, #32b", async () => {
  const { runOutcome, ACCEPT_EVIDENCE_MS, TEXT_PENDING_MAX_MS, ENGINE_NOTICE_RULES, STOP_CLASS } = await import("./app-bridge-threads.js");
  const NOW = 1_800_000_000_000;
  const mt = (m) => m.content[0].text;
  const row = (stopReason, text = "T", extra = {}) => ({ role: "assistant", content: [{ type: "text", text }], stopReason, timestamp: NOW - 1000, __openclaw: { runId: K }, ...extra });
  const found = (...rows) => ({ state: "found", rows, userAt: NOW - 2000 });
  const run = (live, wait, seg, now = NOW) => { const o = runOutcome({ live, wait, seg, K, messageText: mt, now }); return o.notFound ? "404" : [o.status, o.text, o.textPending]; };
  const running = (startedAt = NOW - 1000, text = "s") => ({ status: "running", text, finalText: false, startedAt });
  const settled = { status: "done", text: "from event", finalText: true, startedAt: NOW - 5000 };
  // 1 settled: the event wins everywhere
  for (const seg of [found(row("stop", "K")), { state: "absent" }, { state: "unreachable" }]) for (const wait of ["ok", "error", "timeout", "pending", null]) {
    assert.deepEqual(run(settled, wait, seg), ["done", "from event", false]);
  }
  // 2 / F4 uncached + absent: 404, but a queued run (pending) is "queued"
  assert.equal(run(null, "ok", { state: "absent" }), "404");
  assert.equal(run(null, "timeout", { state: "absent" }), "404");
  assert.deepEqual(run(null, "pending", { state: "absent" }), ["queued", "", false]);
  // 3 unreachable
  assert.deepEqual(run(running(), "ok", { state: "unreachable" }), ["unknown", "", false]);
  assert.deepEqual(run(null, "ok", { state: "unreachable" }), ["unknown", "", false]);
  assert.deepEqual(run({ status: "done", text: "", finalText: false, startedAt: NOW }, "timeout", { state: "unreachable" }), ["done", "", true]);
  assert.deepEqual(run({ status: "stopped", text: "part", finalText: false, startedAt: NOW }, "timeout", { state: "unreachable" }), ["stopped", "part", false]);
  // 4/5 cached + absent (just sent), and F1: no evidence of acceptance after the window -> unknown (never not_written)
  assert.deepEqual(run(running(), "ok", { state: "absent" }), ["done", "", true]);
  assert.deepEqual(run(running(), "error", { state: "absent" }), ["error", "", false]);
  assert.deepEqual(run(running(), "pending", { state: "absent" }), ["queued", "s", false]);
  assert.deepEqual(run(running(), "timeout", { state: "absent" }), ["running", "s", false]);
  assert.deepEqual(run(running(NOW - ACCEPT_EVIDENCE_MS - 1), "timeout", { state: "absent" }), ["unknown", "", false], "F1");
  assert.deepEqual(run(running(NOW - ACCEPT_EVIDENCE_MS - 1), null, { state: "absent" }), ["unknown", "", false], "F1, agent.wait unanswered");
  assert.deepEqual(run(running(NOW - ACCEPT_EVIDENCE_MS - 1), "pending", { state: "absent" }), ["queued", "s", false], "pending is evidence");
  assert.deepEqual(run(running(NOW - ACCEPT_EVIDENCE_MS - 1), "ok", { state: "absent" }), ["done", "", true]);
  // stop classes of K's last row (F2a): every OpenClaw 2026.11.10 stop reason has an honest outcome
  const want = { stop: "done", end_turn: "done", length: "done", max_tokens: "done", error: "error", timeout: "error", blocked: "error",
    aborted: "stopped", rpc: "stopped", cancelled: "stopped", superseded: "stopped" };
  assert.deepEqual({ ...STOP_CLASS }, want);
  for (const [sr, status] of Object.entries(want)) for (const wait of ["ok", "timeout", null]) {
    const o = runOutcome({ live: null, wait, seg: found(row(sr, `T-${sr}`)), K, messageText: mt, now: NOW });
    assert.deepEqual([o.status, o.text, o.textPending], [status, `T-${sr}`, false], `${sr}/${wait}`);
    assert.equal(o.truncated === true, sr === "length" || sr === "max_tokens", `truncated ${sr}`);
  }
  // non-final last rows with wait ok: pending while fresh, then settles (bounded) with incomplete text; never pending forever
  for (const sr of ["toolUse", "restart", undefined, "other"]) {
    assert.deepEqual(run(null, "ok", found(row(sr, "pre"))), ["done", "", true], `fresh ${sr}`);
    const late = runOutcome({ live: null, wait: "ok", seg: found(row(sr, "pre")), K, messageText: mt, now: NOW + TEXT_PENDING_MAX_MS + 2000 });
    assert.deepEqual([late.status, late.text, late.textPending, late.incomplete], ["done", "pre", false, true], `late ${sr}`);
  }
  // F2b: a stopped / errored run with no final row settles, never pending
  assert.deepEqual(run({ status: "stopped", text: "part", finalText: false, startedAt: NOW }, "timeout", found(row("toolUse"))), ["stopped", "part", false]);
  assert.deepEqual(run({ status: "error", text: "", finalText: false, startedAt: NOW }, "timeout", found()), ["error", "", false]);
  assert.deepEqual(run(null, "error", found(row("toolUse"))), ["error", "", false]);
  // F3: an aborted run read without a live record: the injected partial (gateway-injected, openclawAbort, stopReason stop) -> stopped
  const abortPartial = { role: "assistant", content: [{ type: "text", text: "PARTIAL" }], stopReason: "stop", provider: "openclaw", model: "gateway-injected", idempotencyKey: K, openclawAbort: { aborted: true, origin: "rpc" }, timestamp: NOW };
  assert.deepEqual(run(null, "timeout", found(row("toolUse", "pre"), abortPartial)), ["stopped", "PARTIAL", false]);
  // NEW-2: the gateway-injected exec-failure notice (same run's idempotency key, stopReason stop) never ends or names the run
  const execFailed = { role: "assistant", content: [{ type: "text", text: "⚠️ Exec failed" }], stopReason: "stop", provider: "openclaw", model: "gateway-injected", idempotencyKey: K, openclawDelivery: { replyToId: K }, timestamp: NOW };
  assert.deepEqual(run(null, "ok", found(row("stop", "TOOL_RESULT: Exec denied"), execFailed)), ["done", "TOOL_RESULT: Exec denied", false]);
  assert.deepEqual(run(null, "ok", found(execFailed)), ["done", "", true]);
  assert.deepEqual(ENGINE_NOTICE_RULES.map((r) => r.id), ["status-notice", "gateway-injected", "delivery-mirror"]);
  // #42: a final-looking row (stopReason stop) with a tool call still pending is NOT final
  const withCall = { ...row("stop", "calling"), content: [{ type: "text", text: "calling" }, { type: "toolCall", id: "c", name: "read" }] };
  assert.deepEqual(run(null, "timeout", found(withCall)), ["unknown", "", false]);
  assert.deepEqual(run(running(), "timeout", found(withCall)), ["running", "s", false]);
  // row 9: K's user row is there, no reply yet, agent.wait pending: queued (cached or not)
  assert.deepEqual(run(null, "pending", found()), ["queued", "", false]);
  assert.deepEqual(run(running(), "pending", found(row("toolUse", "pre"))), ["queued", "s", false]);
  // #32b: a continuation without a final row: resumed.text "" + textPending, never its partial
  const cont = { role: "assistant", content: [{ type: "text", text: "cont partial" }], stopReason: "toolUse", timestamp: NOW, __openclaw: { runId: "R1", continuation: { source: "restart" } } };
  const o = runOutcome({ live: null, wait: "timeout", seg: found(row("toolUse", "pre"), cont), K, messageText: mt, now: NOW });
  assert.deepEqual([o.status, o.interrupted, o.resumed], ["unknown", true, { runId: "R1", text: "", textPending: true }]);
});
