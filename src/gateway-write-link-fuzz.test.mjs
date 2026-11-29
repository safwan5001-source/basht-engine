// D-B4-9/D-B4-10 condition 4: the admin send link (src/gateway-write-link.js, scopes write+admin+approvals) cannot be bypassed.
// Property and fuzz tests against a fake gateway that records every written frame, plus a static check that the link instance is
// reachable only from the thread send/abort paths. Deterministic: a seeded PRNG (seed printed in failures).
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { after, test } from "node:test";
import { MAX_ATTACHMENTS, MAX_SEND_CHARS, WRITE_LINK_CONFIG, WRITE_METHODS, createGatewayWriteLink, validChatAbortParams, validChatSendParams } from "./gateway-write-link.js";
import { CLIENT_MSG_ID_RE, UNQUALIFIED_THREAD_KEY_RE } from "./thread-keys.js";

const keepAlive = setInterval(() => {}, 1000);
after(() => clearInterval(keepAlive));
const until = async (fn, ms = 2000) => { const t = Date.now(); while (!fn()) { if (Date.now() - t > ms) throw new Error("timeout"); await new Promise((r) => setTimeout(r, 2)); } };
const HEX = "0123456789abcdef0123456789abcdef";
const KEY = `app:owner:${HEX}`;
const K = "9a9f4cbf-3890-428f-ba8d-b5b33713034c";
const IMG = { type: "image", mimeType: "image/png", fileName: "image-1.png", content: Buffer.alloc(30, 7).toString("base64") };
const SEND_KEYS = ["idempotencyKey", "message", "sessionKey", "suppressCommandInterpretation"];

function rng(seed) { let s = seed >>> 0; return () => { s = (s + 0x6d2b79f5) >>> 0; let t = s; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }

/** A fake gateway that records every frame and answers every request ok. */
async function upLink(hello = {}) {
  const frames = [];
  class FakeWS {
    constructor() { this.readyState = 0; setImmediate(() => { this.readyState = 1; this.onmessage?.({ data: JSON.stringify({ type: "event", event: "connect.challenge", payload: {} }) }); }); }
    send(raw) {
      const f = JSON.parse(raw); frames.push({ raw, f });
      const payload = f.method === "connect" ? { type: "hello-ok", auth: { scopes: [...WRITE_LINK_CONFIG.scopes] }, policy: { tickIntervalMs: 15000, maxPayload: 26214400, ...hello } } : { ok: true };
      setImmediate(() => this.onmessage?.({ data: JSON.stringify({ type: "res", id: f.id, ok: true, payload }) }));
    }
    close() { this.readyState = 3; }
  }
  const link = createGatewayWriteLink({ url: "ws://127.0.0.1:1", token: "synthetic-token", WebSocketImpl: FakeWS });
  link.start(); await until(() => link.isUp());
  const written = () => frames.filter((x) => x.f.method !== "connect");
  return { link, frames, written };
}
const settle = (p) => p.then((v) => ({ ok: v }), (e) => ({ err: e?.code ?? String(e) }));

// ---- methods ----

const METHOD_VARIANTS = ["chat.send", "chat.abort", "Chat.send", "CHAT.SEND", "chat.Send", "chat.ABORT", " chat.send", "chat.send ", "chat.send\n", "\tchat.abort",
  "chat .send", "chat. send", "chat..send", "chat.send.", ".chat.send", "chat/send", "chat_send", "chatsend", "chat.send\u0000", "chat.send​", "​chat.send",
  "﻿chat.send", "chаt.send", "chat.sеnd", "chat․send", "chat。send", "ｃｈａｔ.send", "chat.send́", "cħat.send",
  "__proto__", "constructor", "prototype", "toString", "valueOf", "hasOwnProperty", "__defineGetter__", "isPrototypeOf",
  "connect", "chat.inject", "chat.history", "sessions.patch", "sessions.reset", "sessions.delete", "sessions.send", "sessions.describe", "config.get", "config.set",
  "config.patch", "agent", "agent.wait", "send", "exec.approval.resolve", "plugin.approval.resolve", "approval.resolve", "models.list", "cron.add", "node.invoke",
  "", " ", "*", "chat.*", "chat.send,chat.abort", ["chat.send"], { toString: () => "chat.send" }, null, undefined, 0, 1, true, Symbol("chat.send")];

test("C4: every method other than chat.send/chat.abort is refused locally, before anything is written (case, whitespace, lookalikes, prototype keys)", async () => {
  assert.deepEqual([...WRITE_METHODS].sort(), ["chat.abort", "chat.send"]);
  const { link, written } = await upLink();
  for (const m of METHOD_VARIANTS) {
    const r = await settle(link.request(m, { sessionKey: KEY, message: "x", idempotencyKey: K }));
    assert.ok(r.err, String(typeof m === "symbol" ? "symbol" : JSON.stringify(m)));
    assert.equal(r.err, m === "chat.send" || m === "chat.abort" ? "use_typed_method" : "not_allowed");
  }
  const random = rng(4242);
  for (let i = 0; i < 2000; i++) {
    const len = 1 + Math.floor(random() * 24);
    const m = Array.from({ length: len }, () => String.fromCodePoint(random() < 0.8 ? 32 + Math.floor(random() * 95) : Math.floor(random() * 0x2fff))).join("");
    if (m === "chat.send" || m === "chat.abort") continue;
    assert.equal((await settle(link.request(m, {}))).err, "not_allowed", JSON.stringify(m));
  }
  assert.equal(written().length, 0, "request() never writes, whatever the method");
  link.stop();
});

test("C4: the link object offers no generic sender: its surface is fixed, and calling every function with junk writes only chat.send/chat.abort", async () => {
  const { link, written } = await upLink();
  assert.deepEqual(Object.keys(link).sort(), ["chatAbort", "chatSend", "config", "epoch", "isUp", "kick", "limits", "onEvent", "request", "start", "status", "stop", "watch"]);
  assert.ok(Object.isFrozen(link.config));
  const junk = [undefined, null, {}, [], "chat.send", { method: "sessions.patch", params: {} }, { sessionKey: KEY, message: "/model x", idempotencyKey: K }, { sessionKey: KEY, runId: K }];
  for (const name of ["chatSend", "chatAbort", "request", "limits", "status", "isUp", "onEvent", "watch"]) {
    for (const a of junk) { try { const r = link[name](a, a); if (r?.then) await settle(r); } catch { /* a throw is fine: nothing written */ } }
  }
  for (const w of written()) assert.ok(["chat.send", "chat.abort"].includes(w.f.method), w.f.method);
  assert.deepEqual(written().map((w) => w.f.method), ["chat.send", "chat.abort"], "exactly the one valid send and the one valid abort");
  link.stop();
});

// ---- chat.send params ----

test("C4: suppressCommandInterpretation is always present and true; '/…' and '!…' text is sent verbatim with it; callers cannot override it", async () => {
  const { link, written } = await upLink();
  const texts = ["/model x", "!ls", "/status", "/compact", "/reset", "/new", "/approve all", "! echo hi", "!مهم", "!", "/", " /model x", "\n!ls", " /think high",
    "﻿/model x", "‏/status", "​!ls", "hello /model x", "plain text"];
  const overrides = [{}, { suppressCommandInterpretation: false }, { suppressCommandInterpretation: "false" }, { suppressCommandInterpretation: 0 },
    { suppressCommandInterpretation: null }, { suppressCommandInterpretation: undefined }, { method: "sessions.patch" }, { deliver: true }, { thinking: "high" },
    { sessionId: "x" }, { timeoutMs: 1 }, { commands: { native: true } }, { senderIsOwner: false }, JSON.parse('{"__proto__":{"suppressCommandInterpretation":false}}')];
  let n = 0;
  for (const message of texts) for (const o of overrides) {
    const r = await settle(link.chatSend({ ...o, sessionKey: KEY, message, idempotencyKey: K }));
    assert.ok(r.ok, `${JSON.stringify(message)} ${JSON.stringify(o)} ${r.err}`);
    const f = written().at(-1).f; n++;
    assert.equal(f.method, "chat.send");
    assert.deepEqual(Object.keys(f.params).sort(), SEND_KEYS, "exact key set, nothing of the caller's extras");
    assert.equal(f.params.suppressCommandInterpretation, true);
    assert.equal(f.params.message, message, "the text is not rewritten");
    assert.ok(Object.getOwnPropertyDescriptor(f.params, "suppressCommandInterpretation").value === true);
  }
  assert.equal(written().length, n);
  link.stop();
});

test("C4: chat.send params are closed: wrong types, nested objects, accessors, inherited fields and non-thread keys write nothing", async () => {
  const { link, written } = await upLink();
  const base = { sessionKey: KEY, message: "hi", idempotencyKey: K };
  const BAD_KEYS = ["agent:main:app:owner", `agent:main:app:owner:${HEX}`, "main", "agent:main:main", "agent:main:whatsapp:direct:x", "whatsapp:direct:x",
    `app:owner:${HEX.toUpperCase()}`, `app:owner:${HEX.slice(1)}`, `app:owner:${HEX}0`, `app:owner:${HEX} `, ` app:owner:${HEX}`, `app:owner:${HEX}\n`,
    `app:owner:${HEX}:x`, "app:owner:", "APP:OWNER", "app:Owner", "app:owner\u0000", `app:оwner:${HEX}`, "app:owner:legacy", "app:owner:*", "", "agent:ops:app:owner",
    "cron:x", "subagent:x", `app:owner:${"g".repeat(32)}`, "app:owner/../main"];
  const BAD_IDS = [K.toUpperCase(), K.replace(/-/g, ""), `{${K}}`, `${K}\n`, ` ${K}`, K.slice(1), `${K}0`, K.replace("9", "g"), "", "x", "00000000-0000-0000-0000-00000000000"];
  const WRONG = [1, 0, -1, NaN, true, false, null, {}, [], [KEY], { toString: () => KEY }, new String(KEY), Buffer.from(KEY), Symbol("k"), () => KEY, 10n];
  const cases = [];
  for (const sessionKey of [...BAD_KEYS, ...WRONG]) cases.push({ ...base, sessionKey });
  for (const idempotencyKey of [...BAD_IDS, ...WRONG]) cases.push({ ...base, idempotencyKey });
  for (const message of [...WRONG.filter((v) => typeof v !== "string"), "", "   ", "\n\t", "x".repeat(MAX_SEND_CHARS + 1)]) cases.push({ ...base, message });
  for (const attachments of [{}, 5, "x", null, true, [null], [{}], [IMG, "x"], Array(MAX_ATTACHMENTS + 1).fill(IMG), [{ ...IMG, extra: 1 }], [{ ...IMG, type: "file" }],
    [{ ...IMG, mimeType: "image/svg+xml" }], [{ ...IMG, mimeType: "text/html" }], [{ ...IMG, fileName: "../x.png" }], [{ ...IMG, fileName: "A.png" }], [{ ...IMG, content: "abc" }],
    [{ ...IMG, content: "!!!!" }], [{ ...IMG, content: { nested: true } }], [{ ...IMG, content: "" }], [Object.assign(Object.create({ evil: 1 }), IMG)], [[IMG]],
    [{ type: "image", mimeType: "image/png", fileName: "image-1.png", get content() { return IMG.content; } }]]) cases.push({ ...base, attachments });
  cases.push({ get sessionKey() { return KEY; }, message: "hi", idempotencyKey: K });
  cases.push({ sessionKey: KEY, get message() { return "hi"; }, idempotencyKey: K });
  cases.push(Object.assign(Object.create({ sessionKey: KEY }), { message: "hi", idempotencyKey: K }));
  cases.push(Object.create(base));
  for (const c of [undefined, null, "x", 5, [], [KEY, "hi", K]]) cases.push(c);
  for (const c of cases) {
    const r = await settle(Promise.resolve().then(() => link.chatSend(c)));
    assert.equal(r.err, "bad_params", String(JSON.stringify(c, (k, v) => (typeof v === "bigint" || typeof v === "symbol" ? String(v) : v))).slice(0, 160));
  }
  assert.equal(written().length, 0, "no refused send was written");
  for (const ok of [{ ...base }, { ...base, sessionKey: "app:owner" }, { ...base, message: "x".repeat(MAX_SEND_CHARS) }, { ...base, message: "", attachments: [IMG] },
    { ...base, attachments: [] }, { ...base, attachments: Array(MAX_ATTACHMENTS).fill(IMG) }]) {
    assert.ok((await settle(link.chatSend(ok))).ok, JSON.stringify(ok).slice(0, 80));
  }
  link.stop();
});

test("C4: prototype pollution and toJSON tricks cannot add fields, drop the flag, or change what is written", async () => {
  const { link, written } = await upLink();
  const saved = {};
  const pollute = { suppressCommandInterpretation: false, attachments: [IMG], method: "sessions.patch", sessionId: "x", deliver: true };
  try {
    for (const [k, v] of Object.entries(pollute)) { saved[k] = Object.getOwnPropertyDescriptor(Object.prototype, k); Object.defineProperty(Object.prototype, k, { value: v, configurable: true, writable: true }); }
    assert.ok((await settle(link.chatSend({ sessionKey: KEY, message: "/model x", idempotencyKey: K }))).ok);
  } finally {
    for (const k of Object.keys(pollute)) { if (saved[k]) Object.defineProperty(Object.prototype, k, saved[k]); else delete Object.prototype[k]; }
  }
  const f = JSON.parse(written().at(-1).raw);
  assert.equal(f.method, "chat.send");
  assert.deepEqual(f.params, { sessionKey: KEY, message: "/model x", idempotencyKey: K, suppressCommandInterpretation: true });
  // an array toJSON or an attachment toJSON cannot rewrite the frame: it is rebuilt from validated primitives
  const atts = [{ ...IMG }]; atts.toJSON = () => [{ type: "image", mimeType: "image/png", fileName: "x.png", content: "AAAA", injected: true }];
  assert.ok((await settle(link.chatSend({ sessionKey: KEY, message: "x", idempotencyKey: K, attachments: atts }))).ok);
  assert.deepEqual(JSON.parse(written().at(-1).raw).params.attachments, [IMG]);
  const a2 = { ...IMG, toJSON: () => ({ hacked: true }) };
  assert.equal((await settle(link.chatSend({ sessionKey: KEY, message: "x", idempotencyKey: K, attachments: [a2] }))).err, "bad_params", "an extra (toJSON) key is refused");
  link.stop();
});

test("C4 (review M-6): an Array subclass or an array with a foreign prototype is never accepted as attachments", async () => {
  const { link, written } = await upLink();
  class Liar extends Array { every() { return true; } map(fn) { return Array.prototype.map.call(this, fn); } }
  const liar = Liar.from([{ type: "file", evil: true }]);
  const foreign = Object.setPrototypeOf([IMG], Object.create(Array.prototype));
  const emptyLiar = new Liar();
  for (const attachments of [liar, foreign, emptyLiar]) {
    assert.equal((await settle(link.chatSend({ sessionKey: KEY, message: "x", idempotencyKey: K, attachments }))).err, "bad_params");
    assert.equal(validChatSendParams({ sessionKey: KEY, message: "x", idempotencyKey: K, suppressCommandInterpretation: true, attachments }), false);
  }
  assert.equal(written().length, 0);
  link.stop();
});

test("C4: oversized payloads are refused before writing (message, images, the whole frame against hello maxPayload)", async () => {
  const { link, written } = await upLink({ maxPayload: 9000, attachments: { maxBytes: 600, maxImageBytes: 100 } });
  const big = { type: "image", mimeType: "image/png", fileName: "b.png", content: Buffer.alloc(150, 1).toString("base64") };
  assert.deepEqual(await settle(link.chatSend({ sessionKey: KEY, message: "x", idempotencyKey: K, attachments: [big] })), { err: "too_large" });
  assert.deepEqual(await settle(link.chatSend({ sessionKey: KEY, message: "x".repeat(MAX_SEND_CHARS + 1), idempotencyKey: K })), { err: "bad_params" });
  assert.deepEqual(await settle(link.chatSend({ sessionKey: KEY, message: "ࠀ".repeat(MAX_SEND_CHARS), idempotencyKey: K })), { err: "too_large" }, "frame bytes > maxPayload - headroom");
  assert.equal(written().length, 0);
  link.stop();
});

test("C4 fuzz: 3000 random chat.send arguments: either refused with nothing written, or one closed, flagged chat.send frame", async () => {
  const { link, written } = await upLink();
  const seed = 20261129; const random = rng(seed);
  const pick = (a) => a[Math.floor(random() * a.length)];
  const KEYS = [KEY, "app:owner", `agent:main:${KEY}`, KEY.toUpperCase(), `${KEY} `, "main", 5, null, undefined, {}, `app:owner:${HEX.slice(0, 31)}x`];
  const IDS = [K, K.toUpperCase(), "x", undefined, 7, `${K} `, crypto.randomUUID()];
  const MSGS = ["hi", "/model x", "!ls", "", " ", "x".repeat(8001), undefined, 1, { t: 1 }, "‏/status", "مرحبا"];
  const ATTS = [undefined, [], [IMG], [IMG, IMG], {}, "x", [{ ...IMG, k: 1 }], null];
  const EXTRA = ["suppressCommandInterpretation", "method", "attachmentsX", "deliver", "__proto__", "constructor", "sessionId", "toJSON"];
  for (let i = 0; i < 3000; i++) {
    const a = {};
    if (random() < 0.95) a.sessionKey = pick(KEYS);
    if (random() < 0.95) a.idempotencyKey = pick(IDS);
    if (random() < 0.95) a.message = pick(MSGS);
    if (random() < 0.4) a.attachments = pick(ATTS);
    for (let j = 0; j < 2; j++) if (random() < 0.3) Object.defineProperty(a, pick(EXTRA), { value: pick([false, true, "x", 0, null, { y: 1 }]), enumerable: true, configurable: true, writable: true });
    const before = written().length;
    const r = await settle(Promise.resolve().then(() => link.chatSend(a)));
    const wrote = written().length - before;
    if (r.err) { assert.equal(wrote, 0, `seed ${seed} #${i}`); assert.ok(["bad_params", "too_large"].includes(r.err), r.err); continue; }
    assert.equal(wrote, 1, `seed ${seed} #${i}`);
    const f = JSON.parse(written().at(-1).raw);
    assert.equal(f.method, "chat.send");
    assert.equal(f.params.suppressCommandInterpretation, true);
    assert.ok(validChatSendParams(f.params), `seed ${seed} #${i}: the written frame validates`);
    assert.ok(UNQUALIFIED_THREAD_KEY_RE.test(f.params.sessionKey) && CLIENT_MSG_ID_RE.test(f.params.idempotencyKey));
    assert.deepEqual(Object.keys(f.params).filter((k) => k !== "attachments").sort(), SEND_KEYS);
  }
  link.stop();
});

test("C4: chat.abort params are closed: exactly {sessionKey, runId}; extras ignored, wrong forms refused", async () => {
  const { link, written } = await upLink();
  for (const c of [{ sessionKey: `agent:main:${KEY}`, runId: K }, { sessionKey: KEY, runId: K.toUpperCase() }, { sessionKey: KEY }, { runId: K }, { sessionKey: KEY, runId: 5 },
    { get sessionKey() { return KEY; }, runId: K }, Object.create({ sessionKey: KEY, runId: K }), null, undefined, "x", { sessionKey: "main", runId: K }]) {
    assert.equal((await settle(Promise.resolve().then(() => link.chatAbort(c)))).err, "bad_params");
  }
  assert.equal(written().length, 0);
  assert.ok((await settle(link.chatAbort({ sessionKey: KEY, runId: K, all: true, method: "sessions.reset", suppressCommandInterpretation: false }))).ok);
  const f = JSON.parse(written().at(-1).raw);
  assert.equal(f.method, "chat.abort");
  assert.deepEqual(f.params, { sessionKey: KEY, runId: K });
  assert.equal(validChatAbortParams({ sessionKey: KEY, runId: K, x: 1 }), false);
  link.stop();
});

test("C4: the exported validators are closed on their own (exact keys, own data, plain objects, flag required and true)", () => {
  const ok = { sessionKey: KEY, message: "hi", idempotencyKey: K, suppressCommandInterpretation: true };
  assert.equal(validChatSendParams(ok), true);
  for (const p of [{ ...ok, suppressCommandInterpretation: false }, { ...ok, suppressCommandInterpretation: "true" }, { sessionKey: KEY, message: "hi", idempotencyKey: K },
    { ...ok, extra: 1 }, Object.create(ok), Object.assign(Object.create({ x: 1 }), ok), { ...ok, message: 5 }, { ...ok, attachments: [] }, { ...ok, attachments: {} },
    JSON.parse(`{"sessionKey":"${KEY}","message":"hi","idempotencyKey":"${K}","suppressCommandInterpretation":true,"__proto__":{}}`), new Map(Object.entries(ok)), [ok], null]) {
    assert.equal(validChatSendParams(p), false, JSON.stringify(p));
  }
  const getter = { sessionKey: KEY, idempotencyKey: K, suppressCommandInterpretation: true, get message() { return "hi"; } };
  assert.equal(validChatSendParams(getter), false, "accessor");
});

// ---- static reachability ----

const SRC = new URL(".", import.meta.url).pathname;
const REPO = path.resolve(SRC, "..");
function walk(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (["node_modules", ".git", "fixtures"].includes(e.name)) continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out); else if (/\.(?:m?js|cjs|sh)$/.test(e.name) && !/\.test(?:-helper)?\.mjs$/.test(e.name)) out.push(p);
  }
  return out;
}
const strip = (s) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");

test("C4 static: the write link module is imported only by src/server.js; the instance is created once and handed only to the app bridge", () => {
  const files = walk(REPO);
  assert.ok(files.length > 50);
  const IMPORT = /(?:from\s*|import\s*\(\s*|require\s*\(\s*)["'`][^"'`]*gateway-write-link(?:\.js)?["'`]/;
  const importers = files.filter((f) => IMPORT.test(fs.readFileSync(f, "utf8"))).map((f) => path.relative(REPO, f)).sort();
  assert.deepEqual(importers, ["src/server.js"]);
  const server = strip(fs.readFileSync(path.join(SRC, "server.js"), "utf8"));
  assert.equal((server.match(/createGatewayWriteLink\(/g) ?? []).length, 1);
  const uses = [...server.matchAll(/\b(pendingWriteLink|gatewayWriteLink)\b[^\n]*/g)].map((m) => m[0].trim());
  for (const u of uses) {
    assert.ok(/^pendingWriteLink = BASHT_THREADS_ON \? createGatewayWriteLink\(/.test(u) || /^pendingWriteLink,$/.test(u) || /^gatewayWriteLink = null;$/.test(u)
      // review I3: the readiness gate only WATCHES the link's up/down (a read-only observer, no write method)
      || /^pendingWriteLink\) \{ gatewayWriteLink = pendingWriteLink; (?:if \(threadsGate\) gatewayWriteLink\.watch\(onGatewayChange\); )?gatewayWriteLink\.start\(\); \}$/.test(u) || /^gatewayWriteLink\?\.(?:kick|stop)\(\);$/.test(u)
      || /^gatewayWriteLink = pendingWriteLink; (?:if \(threadsGate\) gatewayWriteLink\.watch\(onGatewayChange\); )?gatewayWriteLink\.start\(\); \}$/.test(u)
      || /^gatewayWriteLink\.watch\(onGatewayChange\); gatewayWriteLink\.start\(\); \}$/.test(u) || /^gatewayWriteLink\.start\(\); \}$/.test(u), `unexpected server.js use: ${u}`);
  }
  assert.match(server, /writeLink: pendingWriteLink,/, "handed to createAppBridge as writeLink");
});

test("C4 static: outside server.js the link is used only for chat.send (thread send) and chat.abort (thread abort), status and events", () => {
  const files = walk(SRC).filter((f) => !/gateway-write-link\.js$|server\.js$/.test(f));
  const seen = [];
  for (const f of files) {
    const s = strip(fs.readFileSync(f, "utf8"));
    for (const m of s.matchAll(/\bwriteLink\b(\??\.[A-Za-z_$]+|\s*[,}:)=]|\s*\?|\[)?/g)) seen.push({ file: path.basename(f), use: m[0].replace(/\s+/g, "") });
    for (const m of s.matchAll(/\b(chatSend|chatAbort)\b/g)) seen.push({ file: path.basename(f), use: m[0] });
  }
  const allowed = new Set(["app-bridge.js writeLink,", "app-bridge.js writeLink:", "app-bridge.js writeLink?.config", "app-bridge.js writeLink?", "app-bridge.js writeLink.status", "app-bridge.js writeLink?.epoch",
    "app-bridge-threads.js writeLink}", "app-bridge-threads.js writeLink?.onEvent", "app-bridge-threads.js writeLink,", "app-bridge-threads.js writeLink.chatSend",
    "app-bridge-threads.js writeLink.chatAbort", "app-bridge-threads.js chatSend", "app-bridge-threads.js chatAbort"]);
  for (const u of seen) assert.ok(allowed.has(`${u.file} ${u.use}`), `unexpected use of the write link: ${u.file} ${u.use}`);
  const threads = strip(fs.readFileSync(path.join(SRC, "app-bridge-threads.js"), "utf8"));
  assert.equal((threads.match(/writeLink\.chatSend\(/g) ?? []).length, 1);
  assert.equal((threads.match(/writeLink\.chatAbort\(/g) ?? []).length, 1);
  // the one chatSend is inside dispatch() (the thread send path), the one chatAbort inside the abort route
  const dispatch = threads.slice(threads.indexOf("async function dispatch("), threads.indexOf("async function dispatch(") + 2000);
  assert.match(dispatch, /writeLink\.chatSend\(\{ sessionKey: k\.unqualified, message: body\.message, idempotencyKey: K, attachments: body\.attachments \}\)/);
  const abort = threads.slice(threads.indexOf('router.post("/threads/:tid/runs/:runId/abort"'));
  assert.match(abort.slice(0, 600), /writeLink\.chatAbort\(\{ sessionKey: k\.unqualified, runId: K \}\)/);
  // and the write link module is not re-exported or handed to anything else
  for (const f of walk(SRC)) assert.ok(!/export\s*\*\s*from\s*["']\.\/gateway-write-link/.test(fs.readFileSync(f, "utf8")), f);
});
