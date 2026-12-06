// Test fixtures for B8-3 (no network): a fake gateway WebSocket that speaks the voice link's protocol (shapes from the B8-1 lab and
// OpenClaw 2026.11.10: hello-ok, talk.client.create / toolCall / close, `chat` events). Synthetic values only; nothing here is a real secret.
import crypto from "node:crypto";
import { VOICE_LINK_CONFIG } from "../gateway-voice-link.js";
import { buildDevicePayloadV3, loadOrCreateVoiceDevice } from "../voice-device.js";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

/** A synthetic voice identity (a throwaway state dir): tests never touch a real one. */
export const makeTestDevice = () => loadOrCreateVoiceDevice(fs.mkdtempSync(path.join(os.tmpdir(), "voice-dev-")));
export const TEST_DEVICE = makeTestDevice();
export const SYNTHETIC_DEVICE_TOKEN = "dt_synthetic-device-token-0123456789abcdef";
const SPKI = Buffer.from("302a300506032b6570032100", "hex");

export const SYNTHETIC_SECRET = "ek_synthetic-client-secret-0123456789abcdefSECRETMARK";
export const SYNTHETIC_SESSION = "vs_synthetic0001";

/** onReq(frame, reply, sock) returns true when handled. `hello` overrides the hello-ok `auth`. */
export const createAnswer = (over = {}) => ({ provider: "openai", transport: "webrtc", voiceSessionId: SYNTHETIC_SESSION, clientSecret: SYNTHETIC_SECRET,
  offerUrl: "https://api.openai.com/v1/realtime/calls", offerResponseMaxBytes: 262144, model: "gpt-realtime-2.1", voice: "cedar", expiresAt: 1_900_000_000, ...over });

/**
 * onReq(frame, reply, sock) returns true when handled. `auth` overrides fields of hello-ok.auth.
 * deviceAuth: { token, deviceId, approvedScopes } makes the fake enforce the real gateway's device-token rules (observed on OpenClaw 2026.11.10):
 *   no device block / wrong token => AUTH_TOKEN_MISMATCH; bad signature or nonce => DEVICE_AUTH_*; unknown device or token => NOT_PAIRED (PAIRING_REQUIRED);
 *   `loopbackBypass: true` also emulates the shared-token/no-Origin bypass (hello-ok with the asked scopes, no device token, nothing paired).
 *   requested scopes beyond `approvedScopes` => AUTH_SCOPE_MISMATCH; otherwise hello-ok with exactly the requested scopes.
 * Defaults: talk.client.create answers `create` (an object, or a function of the frame); talk.client.toolCall answers { runId } and, after
 * `final(frame)` (a string = the final text, null = never, or { state, text }), emits the run's `chat` event; talk.client.close answers { ok: true }.
 */
export function fakeVoiceGateway({ scopes = [...VOICE_LINK_CONFIG.scopes], auth = {}, deviceAuth = null, onReq, silent = false, create = createAnswer(), final = () => "جواب الوكيل", closeAnswer = true } = {}) {
  const sockets = [];
  let runSeq = 0;
  class FakeWS {
    constructor(url, opts) {
      this.url = url; this.opts = opts ?? {}; this.sent = []; this.closed = false; this.readyState = 0; sockets.push(this);
      this.challenge = { nonce: crypto.randomBytes(8).toString("hex"), ts: Date.now() };
      setImmediate(() => { this.readyState = 1; if (!silent) this.emit({ type: "event", event: "connect.challenge", payload: this.challenge }); });
    }
    emit(f) { if (!this.closed) this.onmessage?.({ data: JSON.stringify(f) }); }
    send(raw) {
      if (this.readyState !== 1) throw new Error("InvalidStateError");
      const f = JSON.parse(raw); this.sent.push(f);
      const reply = (ok, payload, error) => setImmediate(() => this.emit({ type: "res", id: f.id, ok, payload, error }));
      if (f.method === "connect" && deviceAuth) {
        const p = f.params ?? {};
        const err = (code, detail, extra = {}) => reply(false, undefined, { code, message: detail, details: { code: detail, ...extra } });
        // observed on OpenClaw 2026.11.10: the SHARED token from a loopback backend WITHOUT an Origin header skips device auth (any scopes, nothing paired, no device token)
        if (deviceAuth.loopbackBypass && p.auth?.token === deviceAuth.token && !this.opts?.headers?.origin) return reply(true, { type: "hello-ok", protocol: 4, auth: { role: "operator", scopes: [...p.scopes], ...auth } });
        if (!p.device || p.auth?.token !== deviceAuth.token) return err("INVALID_REQUEST", "AUTH_TOKEN_MISMATCH");
        if (p.device.id !== deviceAuth.deviceId) return err("NOT_PAIRED", "PAIRING_REQUIRED", { reason: "not-paired", requestId: "req-synthetic-0001", deviceId: p.device.id, requestedScopes: p.scopes });
        if (crypto.createHash("sha256").update(Buffer.from(String(p.device.publicKey), "base64url")).digest("hex") !== p.device.id) return err("INVALID_REQUEST", "DEVICE_AUTH_DEVICE_ID_MISMATCH");
        if (p.device.nonce !== this.challenge.nonce || p.device.signedAt !== this.challenge.ts) return err("INVALID_REQUEST", "DEVICE_AUTH_NONCE_MISMATCH");
        let okSig = false;
        try {
          const payload = buildDevicePayloadV3({ deviceId: p.device.id, clientId: p.client.id, clientMode: p.client.mode, role: p.role, scopes: p.scopes, signedAtMs: p.device.signedAt, token: p.auth.token, nonce: p.device.nonce, platform: p.client.platform, deviceFamily: "" });
          const key = crypto.createPublicKey({ key: Buffer.concat([SPKI, Buffer.from(p.device.publicKey, "base64url")]), type: "spki", format: "der" });
          okSig = crypto.verify(null, Buffer.from(payload), key, Buffer.from(p.device.signature, "base64url"));
        } catch { okSig = false; }
        if (!okSig) return err("INVALID_REQUEST", "DEVICE_AUTH_SIGNATURE_INVALID");
        if (!Array.isArray(p.scopes) || p.scopes.some((x) => !deviceAuth.approvedScopes.includes(x))) return err("INVALID_REQUEST", "AUTH_SCOPE_MISMATCH");
        return reply(true, { type: "hello-ok", protocol: 4, auth: { role: "operator", scopes: [...p.scopes], deviceToken: deviceAuth.token, ...auth } });
      }
      if (f.method === "connect") return reply(true, { type: "hello-ok", protocol: 4, auth: { role: "operator", scopes: typeof scopes === "function" ? scopes() : scopes, ...auth } });
      if (onReq?.(f, reply, this)) return undefined;
      if (f.method === "talk.client.create") return reply(true, typeof create === "function" ? create(f) : create);
      if (f.method === "talk.client.close") return closeAnswer ? reply(true, { ok: true }) : undefined;
      if (f.method === "talk.client.toolCall") {
        const runId = `run-${++runSeq}`;
        reply(true, { runId, idempotencyKey: `talk-${runId}`, agentId: "main", agentSessionKey: f.params.sessionKey });
        const out = final(f, runId);
        if (out !== null && out !== undefined) {
          const o = typeof out === "string" ? { state: "final", text: out } : out;
          setTimeout(() => this.emit({ type: "event", event: "chat", payload: { runId, sessionKey: f.params.sessionKey, state: o.state, ...(o.text !== undefined ? { message: { content: [{ type: "text", text: o.text }] } } : {}) } }), 5);
        }
        return undefined;
      }
      return reply(true, {});
    }
    close() { if (this.closed) return; this.closed = true; this.readyState = 3; setImmediate(() => this.onclose?.({ code: 1000 })); }
    event(name, payload) { this.emit({ type: "event", event: name, payload }); }
  }
  return { FakeWS, sockets, last: () => sockets.at(-1) };
}

