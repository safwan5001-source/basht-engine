// Test fixtures for B8-3 (no network): a fake gateway WebSocket that speaks the voice link's protocol (shapes from the B8-1 lab and
// OpenClaw 2026.11.10: hello-ok, talk.client.create / toolCall / close, `chat` events). Synthetic values only; nothing here is a real secret.
import { VOICE_LINK_CONFIG } from "../gateway-voice-link.js";

export const SYNTHETIC_SECRET = "ek_synthetic-client-secret-0123456789abcdefSECRETMARK";
export const SYNTHETIC_SESSION = "vs_synthetic0001";

/** onReq(frame, reply, sock) returns true when handled. `hello` overrides the hello-ok `auth`. */
export const createAnswer = (over = {}) => ({ provider: "openai", transport: "webrtc", voiceSessionId: SYNTHETIC_SESSION, clientSecret: SYNTHETIC_SECRET,
  offerUrl: "https://api.openai.com/v1/realtime/calls", offerResponseMaxBytes: 262144, model: "gpt-realtime-2.1", voice: "cedar", expiresAt: 1_900_000_000, ...over });

/**
 * onReq(frame, reply, sock) returns true when handled. `auth` overrides fields of hello-ok.auth.
 * Defaults: talk.client.create answers `create` (an object, or a function of the frame); talk.client.toolCall answers { runId } and, after
 * `final(frame)` (a string = the final text, null = never, or { state, text }), emits the run's `chat` event; talk.client.close answers { ok: true }.
 */
export function fakeVoiceGateway({ scopes = [...VOICE_LINK_CONFIG.scopes], auth = {}, onReq, silent = false, create = createAnswer(), final = () => "جواب الوكيل", closeAnswer = true } = {}) {
  const sockets = [];
  let runSeq = 0;
  class FakeWS {
    constructor(url) {
      this.url = url; this.sent = []; this.closed = false; this.readyState = 0; sockets.push(this);
      setImmediate(() => { this.readyState = 1; if (!silent) this.emit({ type: "event", event: "connect.challenge", payload: { nonce: "n" } }); });
    }
    emit(f) { if (!this.closed) this.onmessage?.({ data: JSON.stringify(f) }); }
    send(raw) {
      if (this.readyState !== 1) throw new Error("InvalidStateError");
      const f = JSON.parse(raw); this.sent.push(f);
      const reply = (ok, payload, error) => setImmediate(() => this.emit({ type: "res", id: f.id, ok, payload, error }));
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

