// B8-3: the voice link. A FAKE WebSocket stands in for the gateway (shapes from the B8-1 lab and OpenClaw 2026.11.10): no network.
import assert from "node:assert/strict";
import fs from "node:fs";
import { after, test } from "node:test";
import { VOICE_CALL_FIXED, VOICE_LINK_CONFIG, VOICE_METHODS, checkGrantedScopes, checkHello, connectFailureCode, connectVoiceLink, validateVoiceRequest } from "./gateway-voice-link.js";
import { APP_SESSION_KEY, LINK_METHODS, LINK_SCOPES } from "./gateway-link.js";
import { WRITE_LINK_CONFIG } from "./gateway-write-link.js";
import { SYNTHETIC_DEVICE_TOKEN, TEST_DEVICE, fakeVoiceGateway, makeTestDevice } from "./fixtures/voice-call-fixtures.mjs";

const TOKEN = "synthetic-gateway-token-0123456789abcdef";
const keepAlive = setInterval(() => {}, 1000);
after(() => clearInterval(keepAlive));
const until = async (fn, ms = 2000) => { const t = Date.now(); while (!fn()) { if (Date.now() - t > ms) throw new Error("timeout"); await new Promise((r) => setTimeout(r, 5)); } };

const CREATE = { sessionKey: APP_SESSION_KEY, provider: "openai", model: "gpt-realtime-2.1", voice: "cedar", mode: "realtime", transport: "webrtc", brain: "agent-consult" };
const open = (gw, o = {}) => connectVoiceLink({ url: "ws://127.0.0.1:1", token: TOKEN, device: TEST_DEVICE, WebSocketImpl: gw.FakeWS, ...o });

test("config: ONE frozen named config, read + talk only, no caps, never the admin or the write link's scopes", async () => {
  assert.deepEqual([...VOICE_LINK_CONFIG.scopes], ["operator.read", "operator.talk"]);
  assert.deepEqual([...VOICE_LINK_CONFIG.caps], []);
  assert.ok(Object.isFrozen(VOICE_LINK_CONFIG) && Object.isFrozen(VOICE_LINK_CONFIG.scopes) && Object.isFrozen(VOICE_LINK_CONFIG.caps) && Object.isFrozen(VOICE_CALL_FIXED));
  for (const forbidden of ["operator.write", "operator.admin", "operator.approvals", "operator.pairing"]) assert.ok(!VOICE_LINK_CONFIG.scopes.includes(forbidden), forbidden);
  assert.ok(!LINK_SCOPES.every((s) => VOICE_LINK_CONFIG.scopes.includes(s)), "not the admin link's scopes");
  assert.ok(!WRITE_LINK_CONFIG.scopes.some((s) => VOICE_LINK_CONFIG.scopes.includes(s) && s !== "operator.read"), "nothing shared with the write link beyond read");
  assert.equal(VOICE_CALL_FIXED.sessionKey, APP_SESSION_KEY, "the owner's app session, the engine's one constant");
  assert.equal(APP_SESSION_KEY, "agent:main:app:owner");
});

test("source guard: the voice modules never import the admin / write link's scopes or request a forbidden scope", () => {
  for (const f of ["gateway-voice-link.js", "app-bridge-voice-call.js"]) {
    const src = fs.readFileSync(new URL(`./${f}`, import.meta.url), "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
    assert.ok(!/LINK_SCOPES|WRITE_LINK_CONFIG|gateway-write-link/.test(src), `${f} must not touch the admin/write link configs`);
    assert.ok(!/["']operator\.(write|admin|approvals|pairing)["']/.test(src), `${f} must not name a forbidden scope as a value`);
  }
});

test("connect frame: protocol 4, gateway-client/backend, scopes EXACTLY read+talk, no caps, the token; granted scopes are exposed", async () => {
  const gw = fakeVoiceGateway();
  const link = await open(gw);
  const c = gw.last().sent.find((f) => f.method === "connect").params;
  assert.deepEqual(c.client, { id: "gateway-client", version: "basht-bridge-voice/1", platform: process.platform, mode: "backend" });
  assert.deepEqual(c.scopes, ["operator.read", "operator.talk"]);
  assert.deepEqual(c.caps, []);
  assert.deepEqual(c.auth, { token: TOKEN });
  assert.equal(c.role, "operator"); assert.equal(c.minProtocol, 4); assert.equal(c.maxProtocol, 4);
  assert.deepEqual(link.granted, ["operator.read", "operator.talk"]);
  link.close();
});

test("NEGATIVE: a gateway that grants write / admin / approvals / any extra scope is refused (fail closed), nothing else is sent, the socket is closed", async () => {
  for (const extra of ["operator.write", "operator.admin", "operator.approvals", "operator.pairing", "operator.future"]) {
    const gw = fakeVoiceGateway({ scopes: ["operator.read", "operator.talk", extra] });
    await assert.rejects(open(gw), { code: "scopes_too_broad" }, extra);
    await until(() => gw.last().closed);
    assert.deepEqual(gw.last().sent.map((f) => f.method), ["connect"], `${extra}: only the handshake was ever written`);
  }
  // write instead of talk, or write only: too broad (and talk missing), never used
  for (const scopes of [["operator.write"], ["operator.read", "operator.write"], ["operator.admin"]]) {
    const gw = fakeVoiceGateway({ scopes });
    await assert.rejects(open(gw), (e) => ["scopes_too_broad", "scopes_not_granted"].includes(e.code), JSON.stringify(scopes));
    assert.deepEqual(gw.last().sent.map((f) => f.method), ["connect"]);
  }
});

test("NEGATIVE: missing scopes, a missing list or a wrong role in hello-ok are refused", async () => {
  for (const scopes of [["operator.read"], ["operator.talk"], [], null, "operator.read operator.talk", [1, 2]]) {
    const gw = fakeVoiceGateway({ scopes });
    await assert.rejects(open(gw), { code: "scopes_not_granted" }, JSON.stringify(scopes));
  }
  await assert.rejects(open(fakeVoiceGateway({ auth: { role: "admin" } })), { code: "scopes_too_broad" });
  assert.equal(checkGrantedScopes(["operator.talk", "operator.read"]), null, "order does not matter");
  assert.equal(checkGrantedScopes(["operator.read", "operator.talk", "operator.write"]), "scopes_too_broad");
  assert.equal(checkHello({ auth: { role: "operator", scopes: ["operator.read", "operator.talk"] } }), null);
  assert.equal(checkHello({}), "scopes_not_granted");
});

test("connect failures: refused, starting, no socket, timeout", async () => {
  class Refuse { constructor() { setImmediate(() => { this.onmessage?.({ data: JSON.stringify({ type: "event", event: "connect.challenge", payload: { nonce: "n1", ts: 1700000000000 } }) }); }); }
    send(raw) { const f = JSON.parse(raw); setImmediate(() => this.onmessage?.({ data: JSON.stringify({ type: "res", id: f.id, ok: false, error: { code: "UNAVAILABLE", message: "x" } }) })); }
    close() { setImmediate(() => this.onclose?.({})); } }
  await assert.rejects(connectVoiceLink({ url: "ws://x", token: TOKEN, device: TEST_DEVICE, WebSocketImpl: Refuse }), { code: "gateway_starting" });
  class Deny extends Refuse { send(raw) { const f = JSON.parse(raw); setImmediate(() => this.onmessage?.({ data: JSON.stringify({ type: "res", id: f.id, ok: false, error: { code: "AUTH", message: "no" } }) })); } }
  await assert.rejects(connectVoiceLink({ url: "ws://x", token: TOKEN, device: TEST_DEVICE, WebSocketImpl: Deny }), { code: "connect_refused" });
  await assert.rejects(connectVoiceLink({ url: "ws://x", token: TOKEN, device: TEST_DEVICE, WebSocketImpl: null }), { code: "no_websocket" });
  await assert.rejects(connectVoiceLink({ url: "ws://x", token: TOKEN, device: TEST_DEVICE, WebSocketImpl: class { constructor() { throw new Error("nope"); } } }), { code: "connect_failed" });
  const silent = fakeVoiceGateway({ silent: true });
  await assert.rejects(open(silent, { connectTimeoutMs: 30 }), { code: "connect_timeout" });
});

test("closed methods and params: only talk.client.create / toolCall / close, exact shapes; nothing else is ever written", async () => {
  assert.deepEqual([...VOICE_METHODS].sort(), ["talk.client.close", "talk.client.create", "talk.client.toolCall"]);
  for (const m of [...LINK_METHODS, "chat.send", "chat.abort", "sessions.patch", "config.set", "exec.approval.resolve", "approval.resolve", "talk.session.create", "talk.client.transcript", "talk.client.steer", "talk.client.say", "talk.config"]) {
    assert.equal(validateVoiceRequest(m, {}), "not_allowed", m);
  }
  const gw = fakeVoiceGateway();
  const link = await open(gw);
  const before = gw.last().sent.length;
  for (const m of ["chat.send", "sessions.patch", "talk.session.create", "exec.approval.resolve"]) await assert.rejects(link.request(m, {}), { code: "not_allowed" });
  // the create params are fixed: no provider/model/voice/transport/brain of the caller's choosing, no capabilities, no language, no ttl
  assert.equal(validateVoiceRequest("talk.client.create", CREATE), null);
  for (const bad of [{ ...CREATE, provider: "google" }, { ...CREATE, model: "gpt-live-1-codex" }, { ...CREATE, voice: "alloy" }, { ...CREATE, transport: "gateway-relay" }, { ...CREATE, brain: "direct-tools" },
    { ...CREATE, brain: "none" }, { ...CREATE, sessionKey: "agent:main:main" }, { ...CREATE, sessionKey: "agent:main:app:owner:x" }, { ...CREATE, capabilities: ["gateway-control-v1"] },
    { ...CREATE, capabilities: ["camera-frame"] }, { ...CREATE, language: "ar" }, { ...CREATE, ttlMs: 900000 }, { ...CREATE, extra: 1 }, { ...CREATE, mode: "stt-tts" }, {}, null, "x"]) {
    assert.equal(validateVoiceRequest("talk.client.create", bad), "bad_params", JSON.stringify(bad));
    await assert.rejects(link.request("talk.client.create", bad), { code: "bad_params" });
  }
  const TOOL = { sessionKey: APP_SESSION_KEY, voiceSessionId: "vs_1", callId: "call_1", name: "openclaw_agent_consult", args: { question: "q" } };
  assert.equal(validateVoiceRequest("talk.client.toolCall", TOOL), null);
  assert.equal(validateVoiceRequest("talk.client.toolCall", { ...TOOL, args: { question: "q", context: "c", responseStyle: "s" } }), null);
  for (const bad of [{ ...TOOL, name: "openclaw_agent_control" }, { ...TOOL, name: "exec" }, { ...TOOL, name: "apply_patch" }, { ...TOOL, sessionKey: "agent:main:main" }, { ...TOOL, relaySessionId: "r" },
    { ...TOOL, args: { question: "q", tools: ["exec"] } }, { ...TOOL, args: { question: "" } }, { ...TOOL, args: [] }, { ...TOOL, args: { question: 1 } }, { ...TOOL, callId: "bad id" },
    { ...TOOL, voiceSessionId: "../x" }, { ...TOOL, extra: 1 }]) {
    assert.equal(validateVoiceRequest("talk.client.toolCall", bad), "bad_params", JSON.stringify(bad));
  }
  assert.equal(validateVoiceRequest("talk.client.close", { sessionKey: APP_SESSION_KEY, voiceSessionId: "vs_1" }), null);
  assert.equal(validateVoiceRequest("talk.client.close", { sessionKey: APP_SESSION_KEY, voiceSessionId: "vs_1", disposition: "abort" }), "bad_params", "talk.client.close takes no disposition in 2026.11.10");
  assert.equal(gw.last().sent.length, before, "every refusal was local: nothing was written");
  link.close();
});

test("request / answer: a gateway refusal carries its code; a timeout only stops waiting; the link closing fails what is in flight", async () => {
  const gw = fakeVoiceGateway({ onReq: (f, reply) => {
    if (f.method === "talk.client.create") { reply(false, undefined, { code: "INVALID_REQUEST", message: "nope", details: { reason: "x" } }); return true; }
    if (f.method === "talk.client.close") return true; // never answered
    return false;
  } });
  const link = await open(gw);
  await assert.rejects(link.request("talk.client.create", CREATE), (e) => e.refused === true && e.code === "INVALID_REQUEST");
  await assert.rejects(link.request("talk.client.close", { sessionKey: APP_SESSION_KEY, voiceSessionId: "vs_1" }, { timeoutMs: 20 }), { code: "timeout" });
  const p = link.request("talk.client.close", { sessionKey: APP_SESSION_KEY, voiceSessionId: "vs_2" }, { timeoutMs: 5000 });
  link.close();
  await assert.rejects(p, { code: "link_down" });
  await assert.rejects(link.request("talk.client.close", { sessionKey: APP_SESSION_KEY, voiceSessionId: "vs_3" }), { code: "link_down" });
  assert.equal(link.isOpen(), false);
});

test("awaitRun: the final chat event of the run (also one that arrived before the wait), the first terminal event wins, error/aborted/timeout/link_down", async () => {
  const gw = fakeVoiceGateway();
  const link = await open(gw);
  const s = gw.last();
  const wait = link.awaitRun("run-1", { timeoutMs: 2000 });
  s.event("chat", { runId: "run-1", sessionKey: APP_SESSION_KEY, state: "delta", message: { text: "par" } });
  s.event("chat", { runId: "run-other", state: "final", message: { text: "not mine" } });
  s.event("chat", { runId: "run-1", sessionKey: APP_SESSION_KEY, state: "final", message: { content: [{ type: "text", text: "الجواب" }, { type: "text", text: "كامل" }] } });
  s.event("chat", { runId: "run-1", state: "final", message: { text: "second final (status notice)" } });
  assert.deepEqual(await wait, { state: "final", text: "الجواب\nكامل" });
  s.event("chat", { runId: "early", state: "final", message: { text: "before the wait" } });
  assert.deepEqual(await link.awaitRun("early"), { state: "final", text: "before the wait" });
  s.event("chat", { runId: "bad", state: "error", errorMessage: "SECRET-LOOKING-DETAIL" });
  assert.deepEqual(await link.awaitRun("bad"), { state: "error", text: "" }, "an error never carries text or its message");
  s.event("chat", { runId: "ab", state: "aborted" });
  assert.deepEqual(await link.awaitRun("ab"), { state: "aborted", text: "" });
  assert.deepEqual(await link.awaitRun("never", { timeoutMs: 20 }), { state: "timeout", text: "" });
  const pending = link.awaitRun("later", { timeoutMs: 5000 });
  link.close();
  assert.deepEqual(await pending, { state: "link_down", text: "" });
  assert.deepEqual(await link.awaitRun("after-close"), { state: "link_down", text: "" });
});

test("onClose fires once when an open link drops (the slot's release), not for a link the bridge refused", async () => {
  const gw = fakeVoiceGateway();
  const closes = [];
  const link = await open(gw, { onClose: (why) => closes.push(why) });
  gw.last().close();
  await until(() => closes.length === 1);
  assert.equal(link.isOpen(), false);
  const gw2 = fakeVoiceGateway({ scopes: ["operator.read", "operator.talk", "operator.write"] });
  const closes2 = [];
  await assert.rejects(open(gw2, { onClose: (why) => closes2.push(why) }));
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual(closes2, []);
});

// ---------------------------------------------------------------- device-token credential (gateway-enforced read + talk) ----------------------------------------------------

const DEV = { token: SYNTHETIC_DEVICE_TOKEN, deviceId: TEST_DEVICE.deviceId, approvedScopes: ["operator.read", "operator.talk"] };
const openDev = (gw, o = {}) => connectVoiceLink({ url: "ws://x", token: SYNTHETIC_DEVICE_TOKEN, device: TEST_DEVICE, WebSocketImpl: gw.FakeWS, ...o });

test("device auth: the connect frame carries the signed v3 device block over the server's challenge; the gateway (fake, real rules) accepts exactly read + talk", async () => {
  const gw = fakeVoiceGateway({ deviceAuth: DEV });
  const link = await openDev(gw);
  const c = gw.last().sent.find((f) => f.method === "connect").params;
  assert.deepEqual(c.auth, { token: SYNTHETIC_DEVICE_TOKEN });
  assert.equal(c.device.id, TEST_DEVICE.deviceId); assert.equal(c.device.publicKey, TEST_DEVICE.publicKeyRaw);
  assert.equal(c.device.nonce, gw.last().challenge.nonce); assert.equal(c.device.signedAt, gw.last().challenge.ts);
  assert.deepEqual(link.granted, ["operator.read", "operator.talk"]);
  assert.deepEqual(await link.request("talk.client.close", { sessionKey: APP_SESSION_KEY, voiceSessionId: "vs_1" }), { ok: true });
  link.close();
});

test("NEGATIVE device auth: the gateway's own refusals map to closed reasons and the socket is closed", async () => {
  const cases = [
    ["a token that is not the device's", { token: "dt_other-token-0123456789abcdef" }, "voice_auth_failed"],
    ["a device the gateway does not know (not paired)", { deviceId: "a".repeat(64) }, "voice_auth_failed"],
    ["a device approved for read only (talk is not covered)", { approvedScopes: ["operator.read"] }, "scopes_not_granted"],
    ["a device approved for talk only", { approvedScopes: ["operator.talk"] }, "scopes_not_granted"],
  ];
  for (const [why, over, code] of cases) {
    const gw = fakeVoiceGateway({ deviceAuth: { ...DEV, ...over } });
    await assert.rejects(openDev(gw), { code }, why);
    await until(() => gw.last().closed);
    assert.deepEqual(gw.last().sent.map((f) => f.method), ["connect"], `${why}: only the handshake was sent`);
  }
});

test("NEGATIVE device auth: an identity claiming another's device id, scopes that were not signed, and a replayed nonce are refused by the gateway rules", async () => {
  const gw = fakeVoiceGateway({ deviceAuth: DEV });
  const impostor = { ...makeTestDevice() }; // its own key, claiming TEST_DEVICE's id
  await assert.rejects(openDev(gw, { device: { ...impostor, deviceId: TEST_DEVICE.deviceId } }), { code: "voice_auth_failed" });
  // a device that signs read+talk but sends more: the signature covers the scope list, so the gateway cannot accept it
  const Tamper = class extends gw.FakeWS { send(raw) { const f = JSON.parse(raw); if (f.method === "connect") f.params.scopes = ["operator.read", "operator.talk", "operator.write"]; super.send(JSON.stringify(f)); } };
  await assert.rejects(openDev(gw, { WebSocketImpl: Tamper }), { code: "voice_auth_failed" }, "scopes that were not signed: never connected");
  const Replay = class extends gw.FakeWS { send(raw) { const f = JSON.parse(raw); if (f.method === "connect") f.params.device.nonce = "replayed-nonce"; super.send(JSON.stringify(f)); } };
  await assert.rejects(openDev(gw, { WebSocketImpl: Replay }), { code: "voice_auth_failed" });
});

test("NEGATIVE: a gateway that grants MORE than read + talk to the device connection is still refused locally (the scope guard is unchanged)", async () => {
  const gw = fakeVoiceGateway({ deviceAuth: DEV, auth: { scopes: ["operator.read", "operator.talk", "operator.write"] } });
  await assert.rejects(openDev(gw), { code: "scopes_too_broad" });
  await until(() => gw.last().closed);
});

test("NEGATIVE: no credential, no connection: a missing token, a missing identity or a half identity opens NO socket", async () => {
  const gw = fakeVoiceGateway({ deviceAuth: DEV });
  for (const o of [{ token: "" }, { token: undefined }, { device: undefined }, { device: null }, { device: { deviceId: TEST_DEVICE.deviceId } }, { device: { ...TEST_DEVICE, privateKeyPem: undefined } }]) {
    await assert.rejects(openDev(gw, o), { code: "no_credential" }, JSON.stringify(Object.keys(o)));
  }
  assert.equal(gw.sockets.length, 0, "no socket was ever opened");
});

test("NEGATIVE: a challenge without a usable nonce / ts is never answered (nothing is sent)", async () => {
  class Odd { constructor(payload) { this.p = payload; setImmediate(() => this.onmessage?.({ data: JSON.stringify({ type: "event", event: "connect.challenge", payload: this.p }) })); } send() { throw new Error("must not send"); } close() { setImmediate(() => this.onclose?.({})); } }
  for (const payload of [{}, { nonce: "n" }, { ts: 1 }, { nonce: "", ts: 1 }, { nonce: "n", ts: -5 }]) {
    await assert.rejects(connectVoiceLink({ url: "ws://x", token: SYNTHETIC_DEVICE_TOKEN, device: TEST_DEVICE, WebSocketImpl: class extends Odd { constructor() { super(payload); } } }), { code: "voice_auth_failed" }, JSON.stringify(payload));
  }
});

test("connectFailureCode: the gateway's refusal codes map to closed reasons only (nothing it says is relayed)", () => {
  const e = (code, detail) => ({ code, detail });
  assert.equal(connectFailureCode(e("UNAVAILABLE")), "gateway_starting");
  assert.equal(connectFailureCode(e("INVALID_REQUEST", "AUTH_SCOPE_MISMATCH")), "scopes_not_granted");
  for (const d of ["AUTH_TOKEN_MISMATCH", "AUTH_TOKEN_MISSING", "AUTH_DEVICE_TOKEN_MISMATCH", "DEVICE_AUTH_SIGNATURE_INVALID", "DEVICE_AUTH_NONCE_MISMATCH", "PAIRING_REQUIRED"]) assert.equal(connectFailureCode(e("INVALID_REQUEST", d)), "voice_auth_failed", d);
  assert.equal(connectFailureCode(e("NOT_PAIRED")), "voice_auth_failed");
  assert.equal(connectFailureCode(e("AUTH", undefined)), "connect_refused");
  assert.equal(connectFailureCode(undefined), "connect_refused");
});

test("the voice link never sees the shared gateway token: its source has no such parameter or reference", () => {
  const src = fs.readFileSync(new URL("./gateway-voice-link.js", import.meta.url), "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
  assert.ok(!/OPENCLAW_GATEWAY_TOKEN|sharedToken|gatewayToken/.test(src));
  for (const f of ["voice-device.js"]) assert.ok(!/OPENCLAW_GATEWAY_TOKEN|sharedToken|gatewayToken/.test(fs.readFileSync(new URL(`./${f}`, import.meta.url), "utf8").replace(/\/\/.*$/gm, "")), f);
});
