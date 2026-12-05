// B8-3: the one-time pairing of the voice device (src/voice-pairing.js) against the fake gateway's device rules. Synthetic only.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import { pairVoiceDevice } from "./voice-pairing.js";
import { loadOrCreateVoiceDevice, readVoiceTokenFile, voiceTokenPath } from "./voice-device.js";
import { SYNTHETIC_DEVICE_TOKEN, fakeVoiceGateway } from "./fixtures/voice-call-fixtures.mjs";

const keepAlive = setInterval(() => {}, 1000); // the pairing timer is unref'd (like every timer here)
after(() => clearInterval(keepAlive));
const SHARED = "synthetic-shared-gateway-token-0123456789";
const setup = () => { const dir = fs.mkdtempSync(path.join(os.tmpdir(), "voice-pair-test-")); return { dir, device: loadOrCreateVoiceDevice(dir) }; };
const pair = (gw, { dir, device }, o = {}) => pairVoiceDevice({ url: "ws://x", sharedToken: SHARED, device, stateDir: dir, WebSocketImpl: gw.FakeWS, ...o });
const fileExists = (dir) => fs.existsSync(voiceTokenPath(dir));

test("unapproved device: the gateway holds the request pending: state pending + requestId, nothing stored", async () => {
  const s = setup();
  // the gateway knows another device only: ours is not paired
  const gw = fakeVoiceGateway({ deviceAuth: { loopbackBypass: true, token: SHARED, deviceId: "f".repeat(64), approvedScopes: ["operator.read", "operator.talk"] } });
  const r = await pair(gw, s);
  assert.deepEqual(r, { state: "pending", requestId: "req-synthetic-0001" });
  assert.equal(fileExists(s.dir), false);
  const c = gw.last().sent.find((f) => f.method === "connect").params;
  assert.deepEqual(c.scopes, ["operator.read", "operator.talk"], "the pairing asks for exactly read + talk");
  assert.deepEqual(c.caps, []);
});

test("approved for exactly read + talk: state paired, the device token is stored 0600 and never returned", async () => {
  const s = setup();
  const gw = fakeVoiceGateway({ deviceAuth: { loopbackBypass: true, token: SHARED, deviceId: s.device.deviceId, approvedScopes: ["operator.read", "operator.talk"] }, auth: { deviceToken: SYNTHETIC_DEVICE_TOKEN } });
  const r = await pair(gw, s);
  assert.deepEqual(r, { state: "paired", scopes: ["operator.read", "operator.talk"] });
  assert.ok(!JSON.stringify(r).includes(SYNTHETIC_DEVICE_TOKEN));
  assert.equal(readVoiceTokenFile(voiceTokenPath(s.dir)), SYNTHETIC_DEVICE_TOKEN);
  assert.equal(fs.statSync(voiceTokenPath(s.dir)).mode & 0o777, 0o600);
});

test("NEGATIVE: a device approved for MORE than read + talk is refused (scopes_too_broad) and NOTHING is stored", async () => {
  for (const extra of ["operator.write", "operator.admin", "operator.approvals", "operator.pairing"]) {
    const s = setup();
    // the fake grants what is asked; force a wider grant in hello-ok like a device approved with a wider ceiling would get
    const gw = fakeVoiceGateway({ deviceAuth: { loopbackBypass: true, token: SHARED, deviceId: s.device.deviceId, approvedScopes: ["operator.read", "operator.talk"] }, auth: { scopes: ["operator.read", "operator.talk", extra], deviceToken: SYNTHETIC_DEVICE_TOKEN } });
    const r = await pair(gw, s);
    assert.deepEqual(r, { state: "refused", code: "scopes_too_broad" }, extra);
    assert.equal(fileExists(s.dir), false, `${extra}: no token stored`);
  }
});

test("NEGATIVE: a grant that lacks read or talk, no scopes, or no device token is refused and nothing is stored", async () => {
  for (const auth of [{ scopes: ["operator.read"] }, { scopes: ["operator.talk"] }, { scopes: [] }, { scopes: undefined }, { deviceToken: undefined }, { deviceToken: "" }, { deviceToken: "has space in it 0123456789" }]) {
    const s = setup();
    const gw = fakeVoiceGateway({ deviceAuth: { loopbackBypass: true, token: SHARED, deviceId: s.device.deviceId, approvedScopes: ["operator.read", "operator.talk"] }, auth: { deviceToken: SYNTHETIC_DEVICE_TOKEN, ...auth } });
    const r = await pair(gw, s);
    assert.equal(r.state, "refused", JSON.stringify(auth));
    assert.equal(fileExists(s.dir), false, JSON.stringify(auth));
  }
});

test("NEGATIVE: a pending request for another device or for wider scopes is never offered for approval", async () => {
  const s = setup();
  const wide = class extends fakeVoiceGateway().FakeWS {
    send(raw) { const f = JSON.parse(raw); setImmediate(() => this.emit({ type: "res", id: f.id, ok: false, error: { code: "NOT_PAIRED", message: "x", details: { code: "PAIRING_REQUIRED", requestId: "req-synthetic-0002", deviceId: s.device.deviceId, requestedScopes: ["operator.read", "operator.talk", "operator.admin"] } } })); }
  };
  assert.deepEqual(await pair({ FakeWS: wide }, s), { state: "refused", code: "pairing_failed", detail: "pending_request_not_read_talk_only" });
  const other = class extends wide { send(raw) { const f = JSON.parse(raw); setImmediate(() => this.emit({ type: "res", id: f.id, ok: false, error: { code: "NOT_PAIRED", message: "x", details: { code: "PAIRING_REQUIRED", requestId: "req-synthetic-0003", deviceId: "e".repeat(64), requestedScopes: ["operator.read", "operator.talk"] } } })); } };
  assert.deepEqual(await pair({ FakeWS: other }, s), { state: "refused", code: "pairing_failed", detail: "PAIRING_REQUIRED" });
  const badId = class extends wide { send(raw) { const f = JSON.parse(raw); setImmediate(() => this.emit({ type: "res", id: f.id, ok: false, error: { code: "NOT_PAIRED", message: "x", details: { code: "PAIRING_REQUIRED", requestId: "bad id!", deviceId: s.device.deviceId, requestedScopes: ["operator.read", "operator.talk"] } } })); } };
  assert.deepEqual(await pair({ FakeWS: badId }, s), { state: "refused", code: "pairing_failed", detail: "PAIRING_REQUIRED" });
});

test("failures: refused by the gateway, no websocket, no credential, no usable challenge, link down, timeout: all refused, nothing stored", async () => {
  const s = setup();
  const gw = fakeVoiceGateway({ deviceAuth: { token: "another-shared-token-0123456789", deviceId: s.device.deviceId, approvedScopes: ["operator.read", "operator.talk"] } });
  assert.deepEqual(await pair(gw, s), { state: "refused", code: "pairing_failed", detail: "AUTH_TOKEN_MISMATCH" }, "wrong shared token: the gateway's own code is reported for the operator");
  assert.deepEqual(await pair(gw, s, { WebSocketImpl: null }), { state: "refused", code: "no_websocket" });
  assert.deepEqual(await pair(gw, s, { sharedToken: "" }), { state: "refused", code: "pairing_failed" });
  assert.deepEqual(await pair(gw, s, { device: null }), { state: "refused", code: "pairing_failed" });
  class NoNonce { constructor() { setImmediate(() => this.onmessage?.({ data: JSON.stringify({ type: "event", event: "connect.challenge", payload: {} }) })); } send() { throw new Error("must not send"); } close() {} }
  assert.deepEqual(await pair(gw, s, { WebSocketImpl: NoNonce }), { state: "refused", code: "pairing_failed", detail: "challenge_unusable" });
  class Down { constructor() { setImmediate(() => this.onclose?.({})); } close() {} }
  assert.deepEqual(await pair(gw, s, { WebSocketImpl: Down }), { state: "refused", code: "link_down" });
  class Silent { constructor() {} close() {} }
  assert.deepEqual(await pair(gw, s, { WebSocketImpl: Silent, timeoutMs: 20 }), { state: "refused", code: "timeout" });
  assert.equal(fileExists(s.dir), false);
});

test("the shared token goes only to the gateway handshake: it is never written to disk or into a result", async () => {
  const s = setup();
  const gw = fakeVoiceGateway({ deviceAuth: { loopbackBypass: true, token: SHARED, deviceId: s.device.deviceId, approvedScopes: ["operator.read", "operator.talk"] }, auth: { deviceToken: SYNTHETIC_DEVICE_TOKEN } });
  const r = await pair(gw, s);
  assert.ok(!JSON.stringify(r).includes(SHARED));
  for (const f of fs.readdirSync(path.dirname(voiceTokenPath(s.dir)))) assert.ok(!fs.readFileSync(path.join(path.dirname(voiceTokenPath(s.dir)), f), "utf8").includes(SHARED), f);
});

test("the pairing handshake carries a loopback Origin: without it the gateway skips device auth (found live on the preview), so nothing is paired", async () => {
  const s = setup();
  const gw = fakeVoiceGateway({ deviceAuth: { loopbackBypass: true, token: SHARED, deviceId: "f".repeat(64), approvedScopes: ["operator.read", "operator.talk"] } });
  const r = await pair(gw, s, { url: "ws://127.0.0.1:18789" });
  assert.equal(r.state, "pending", "with the Origin the gateway enforced pairing");
  assert.equal(gw.last().opts.headers.origin, "http://127.0.0.1:18789");
  // the bypass outcome (hello-ok without a device token) is refused, never stored as a credential
  const noOrigin = class extends gw.FakeWS { constructor(url) { super(url); } };
  const r2 = await pair({ FakeWS: noOrigin }, s);
  assert.deepEqual(r2, { state: "refused", code: "pairing_failed", detail: "no_device_token_in_hello" });
  assert.equal(fileExists(s.dir), false);
});
