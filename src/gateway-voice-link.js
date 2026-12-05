// BASHT voice link (B8-3): ONE short-lived loopback WebSocket from the wrapper to its own OpenClaw gateway, opened for the duration of
// ONE realtime voice call and closed with it. It exists for exactly three RPCs (talk.client.create / .toolCall / .close) and for
// waiting on the final `chat` event of the consult run those calls start.
//
// WHY A SEPARATE CONNECTION (never the admin link, never the write link). OpenClaw 2026.11.10 decides what a realtime Talk consult may
// do from the scopes the CONNECTION asked for (src/gateway/talk/client-tool-authority.ts, resolveTalkAgentConsultAuthority):
//   - admin or write scope  -> `toolsAllow` is NOT applied: the consult runs with the owner's full tool set (exec, write, approvals…);
//   - read + talk only      -> senderIsOwner=false and toolsAllow = resolveRealtimeVoiceAgentConsultToolsAllow("safe-read-only")
//                              = read, web_search, web_fetch, x_search, memory_search, memory_get. No exec, no write, no approvals.
// The persistent admin link (src/gateway-link.js, LINK_SCOPES) and the write link (src/gateway-write-link.js) are owner links: a voice
// call through either would silently lift the read-only allowlist. So the voice call gets its own connection that asks for
// `operator.read` + `operator.talk` and NOTHING else, and that is refused (fail closed) when the gateway grants anything more.
//
// The gateway ties a browser voice session to the connection that created it (the consult callbacks need `connId`), and tears the
// session down when that connection closes. One socket per call therefore also means: no call can outlive its owner, and closing the
// socket is the last-resort release if `talk.client.close` cannot be sent.
//
// Connection (verified against OpenClaw 2026.11.10, lab + preview): gateway protocol v4, `connect.challenge` -> `connect` -> `hello-ok`;
// `client { id: "gateway-client", mode: "backend" }`. The credential is a PAIRED DEVICE (src/voice-device.js): `auth.token` is the device
// token and `device` carries the voice identity's signature over the server's challenge (payload v3). The gateway itself limits such a
// device to the scopes approved at pairing (read + talk): a connect that asks for more is refused with AUTH_SCOPE_MISMATCH, and the token
// without the device's private key is refused too. The SHARED gateway token is never given to this module (the bridge closes the feature
// with `no_voice_token` when the voice token is missing or equals it). On top of that the granted scopes are verified (checkHello).
//
// Nothing secret is kept or logged here: the ephemeral client secret only passes through `request()`'s promise to the caller.
import { APP_SESSION_KEY } from "./gateway-link.js";
import { signedDeviceBlock } from "./voice-device.js";

/** ONE named configuration (like WRITE_LINK_CONFIG): the voice link never asks for more than read + talk, and never for caps. */
export const VOICE_LINK_CONFIG = Object.freeze({
  decision: "B8-3",
  role: "operator",
  client: Object.freeze({ id: "gateway-client", mode: "backend" }),
  scopes: Object.freeze(["operator.read", "operator.talk"]),
  caps: Object.freeze([]),
});

/** Fixed server-side parameters of the call (the caller of the bridge route never chooses any of them). */
export const VOICE_CALL_FIXED = Object.freeze({
  sessionKey: APP_SESSION_KEY,
  provider: "openai",
  model: "gpt-realtime-2.1",
  voice: "cedar",
  language: "ar", // not accepted by talk.client.create (closed schema): documented, reported back, enforced by the gateway's talk.realtime config
  mode: "realtime",
  transport: "webrtc",
  brain: "agent-consult",
  tool: "openclaw_agent_consult",
});

export const VOICE_METHODS = Object.freeze(new Set(["talk.client.create", "talk.client.toolCall", "talk.client.close"]));
const ALLOWED_SCOPES = new Set(VOICE_LINK_CONFIG.scopes);
const PROTOCOL = 4;
const REQUEST_TIMEOUT_MS = 20_000;
// must cover the longest tool deadline the bridge supports (BASHT_VOICE_CALL_TOOL_TIMEOUT_SEC <= 300): the service computes the real bound
const MAX_REQUEST_TIMEOUT_MS = 330_000;
const TERMINAL_BUFFER = 32; // terminal chat events kept in case one arrives before the caller starts waiting for its run
const MAX_FINAL_CHARS = 20_000;
const CALL_ID_RE = /^[A-Za-z0-9_.:-]{1,128}$/;
export const VOICE_SESSION_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

const isPlain = (v) => v !== null && typeof v === "object" && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
const ownData = (p) => Object.values(Object.getOwnPropertyDescriptors(p)).every((d) => "value" in d);
const exactKeys = (p, keys) => isPlain(p) && ownData(p) && Object.keys(p).length === keys.length && keys.every((k) => Object.hasOwn(p, k));
const str = (v, max = 200) => {
  if (typeof v !== "string") return null;
  const s = v.replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/\s+/g, " ").trim();
  return s ? s.slice(0, max) : null;
};
const fail = (code, extra = {}) => Object.assign(new Error(code), { code, ...extra });

/**
 * The scopes a connection was GRANTED, judged against what a voice call may run with. null = acceptable (exactly read + talk).
 *   scopes_not_granted  the list is missing / malformed, or read or talk is absent
 *   scopes_too_broad    anything beyond read + talk (write, admin, approvals, pairing, …): the consult allowlist would not apply
 */
export function checkGrantedScopes(granted) {
  if (!Array.isArray(granted) || !granted.every((s) => typeof s === "string")) return "scopes_not_granted";
  if (granted.some((s) => !ALLOWED_SCOPES.has(s))) return "scopes_too_broad";
  return VOICE_LINK_CONFIG.scopes.every((s) => granted.includes(s)) ? null : "scopes_not_granted";
}

/**
 * Why the gateway refused `connect` (codes are the gateway's own; nothing it says is relayed):
 *   scopes_not_granted  AUTH_SCOPE_MISMATCH: the paired device's approved scopes do not cover read + talk
 *   voice_auth_failed   the device credential is wrong, revoked, not paired, or its signature was refused (AUTH_* / DEVICE_AUTH_* / PAIRING_REQUIRED / NOT_PAIRED)
 *   gateway_starting    UNAVAILABLE;   connect_refused  anything else
 */
export function connectFailureCode(err) {
  const detail = String(err?.detail ?? "");
  if (err?.code === "UNAVAILABLE") return "gateway_starting";
  if (detail === "AUTH_SCOPE_MISMATCH") return "scopes_not_granted";
  if (/^(AUTH_|DEVICE_|PAIRING_)/.test(detail) || err?.code === "NOT_PAIRED") return "voice_auth_failed";
  return "connect_refused";
}

/** The hello-ok of the connection judged as a whole: its granted scopes or a non-operator role fail closed. */
export function checkHello(hello) {
  const a = hello?.auth;
  const bad = checkGrantedScopes(a?.scopes);
  if (bad) return bad;
  if (a?.role !== undefined && a.role !== VOICE_LINK_CONFIG.role) return "scopes_too_broad";
  // NOTE: hello-ok carries no owner field. Whether this client is an OWNER client is decided by the gateway from `commands.ownerAllowFrom`
  // (sender id `gateway-client`) or an admin scope; the former is checked by the bridge (ownerAllowFromIssue, app-bridge-voice-call.js), the latter here.
  return null;
}

/**
 * Closed params of the three methods (exact key sets, exact values where the value is fixed). Anything else is refused locally and
 * nothing is sent: the caller of the bridge cannot add a capability, a provider, a model, another session or another tool.
 */
const VALIDATORS = Object.freeze({
  "talk.client.create": (p) => exactKeys(p, ["sessionKey", "provider", "model", "voice", "mode", "transport", "brain"])
    && p.sessionKey === VOICE_CALL_FIXED.sessionKey && p.provider === VOICE_CALL_FIXED.provider && p.model === VOICE_CALL_FIXED.model
    && p.voice === VOICE_CALL_FIXED.voice && p.mode === VOICE_CALL_FIXED.mode && p.transport === VOICE_CALL_FIXED.transport
    && p.brain === VOICE_CALL_FIXED.brain,
  "talk.client.toolCall": (p) => exactKeys(p, ["sessionKey", "voiceSessionId", "callId", "name", "args"])
    && p.sessionKey === VOICE_CALL_FIXED.sessionKey && typeof p.voiceSessionId === "string" && VOICE_SESSION_ID_RE.test(p.voiceSessionId)
    && typeof p.callId === "string" && CALL_ID_RE.test(p.callId) && p.name === VOICE_CALL_FIXED.tool
    && isPlain(p.args) && ownData(p.args) && Object.keys(p.args).every((k) => ["question", "context", "responseStyle"].includes(k))
    && typeof p.args.question === "string" && p.args.question.length > 0
    && ["context", "responseStyle"].every((k) => p.args[k] === undefined || typeof p.args[k] === "string"),
  "talk.client.close": (p) => exactKeys(p, ["sessionKey", "voiceSessionId"]) && p.sessionKey === VOICE_CALL_FIXED.sessionKey
    && typeof p.voiceSessionId === "string" && VOICE_SESSION_ID_RE.test(p.voiceSessionId),
});

/** null when the request may be sent, else "not_allowed" (method) or "bad_params" (closed shape). Exported so fakes apply the same rules. */
export function validateVoiceRequest(method, params) {
  if (!VOICE_METHODS.has(method)) return "not_allowed";
  return VALIDATORS[method](params) ? null : "bad_params";
}

const textOf = (m) => {
  if (!m) return "";
  if (typeof m === "string") return m;
  if (typeof m.text === "string") return m.text;
  if (Array.isArray(m.content)) return m.content.map((c) => (typeof c === "string" ? c : typeof c?.text === "string" ? c.text : "")).filter(Boolean).join("\n");
  return "";
};

/**
 * Open the voice link: connect, handshake, and VERIFY the granted scopes before anything else may be sent.
 * Resolves to a handle; rejects with `code`: no_websocket | connect_failed | connect_timeout | connect_refused | gateway_starting |
 * no_credential | voice_auth_failed | scopes_not_granted | scopes_too_broad (the socket is closed in every rejection).
 * @param {{ url: string, token: string, WebSocketImpl?: any, setTimer?: typeof setTimeout, clearTimer?: typeof clearTimeout,
 *           connectTimeoutMs?: number, clientVersion?: string, onClose?: (why: string) => void }} o
 */
export function connectVoiceLink({ url, token, device, WebSocketImpl = globalThis.WebSocket, setTimer = setTimeout, clearTimer = clearTimeout,
  connectTimeoutMs = 10_000, clientVersion = "basht-bridge-voice/1", onClose } = {}) {
  return new Promise((resolve, reject) => {
    if (typeof WebSocketImpl !== "function") return reject(fail("no_websocket"));
    // a device token is only valid together with its device identity: without both nothing is opened (fail closed, no socket)
    if (typeof token !== "string" || !token || !device?.deviceId || !device?.privateKeyPem || !device?.publicKeyRaw) return reject(fail("no_credential"));
    let sock;
    try { sock = new WebSocketImpl(url); } catch { return reject(fail("connect_failed")); }
    let reqSeq = 0;
    let helloDone = false;
    let closed = false;
    let settled = false;
    const inflight = new Map();
    const waiters = new Map(); // runId -> { resolve, t }
    const terminal = new Map(); // runId -> { state, text } (bounded, insertion order)
    let closeWhy = null;

    const send = (frame) => { try { sock.send(JSON.stringify(frame)); return true; } catch { return false; } };
    const failInflight = (code) => {
      for (const [id, f] of inflight) { clearTimer(f.t); f.reject(fail(code)); inflight.delete(id); }
      for (const [id, w] of waiters) { clearTimer(w.t); w.resolve({ state: "link_down", text: "" }); waiters.delete(id); }
    };
    const shut = (why) => {
      if (closed) return;
      closed = true;
      clearTimer(connectTimer);
      failInflight("link_down");
      try { sock.close(1000, "done"); } catch { /* already closed */ }
      if (helloDone) { try { onClose?.(why); } catch { /* a listener never breaks the link */ } }
    };
    const settleReject = (code) => {
      if (settled) return;
      settled = true;
      closeWhy = code;
      reject(fail(code));
      shut(code);
    };
    const connectTimer = setTimer(() => { if (!helloDone) settleReject("connect_timeout"); }, connectTimeoutMs);
    connectTimer?.unref?.();

    function rpc(method, params, timeoutMs = REQUEST_TIMEOUT_MS) {
      return new Promise((res, rej) => {
        if (closed) return rej(fail("link_down"));
        const id = `v${++reqSeq}`;
        const t = setTimer(() => { inflight.delete(id); rej(fail("timeout")); }, timeoutMs);
        t?.unref?.();
        inflight.set(id, { resolve: res, reject: rej, t });
        if (!send({ type: "req", id, method, params: params ?? {} })) { clearTimer(t); inflight.delete(id); rej(fail("link_down")); }
      });
    }

    const handle = {
      /** Granted scopes of this connection (read-only copy). */
      granted: [],
      isOpen: () => !closed,
      /**
       * One allowlisted RPC. Rejects: not_allowed / bad_params (nothing sent), link_down, timeout (the gateway may still finish: do not
       * retry a call that costs money), or the gateway's own refusal (`refused: true`, with its code).
       */
      request(method, params, { timeoutMs } = {}) {
        const refused = validateVoiceRequest(method, params);
        if (refused === "not_allowed") return Promise.reject(fail("not_allowed", { message: `${method} is not allowed on the voice link` }));
        if (refused) return Promise.reject(fail("bad_params", { message: `${method}: params not allowed` }));
        const t = Number.isFinite(timeoutMs) && timeoutMs > 0 ? Math.min(timeoutMs, MAX_REQUEST_TIMEOUT_MS) : REQUEST_TIMEOUT_MS;
        return rpc(method, params, t);
      },
      /**
       * Wait for the terminal `chat` event of a run: { state: "final"|"error"|"aborted"|"timeout"|"link_down", text }. The text of a
       * final is capped. The first terminal event of a run wins (the engine can emit a second final after its status notice).
       */
      awaitRun(runId, { timeoutMs = 60_000 } = {}) {
        if (typeof runId !== "string" || !runId) return Promise.resolve({ state: "error", text: "" });
        const early = terminal.get(runId);
        if (early) return Promise.resolve(early);
        if (closed) return Promise.resolve({ state: "link_down", text: "" });
        return new Promise((res) => {
          const t = setTimer(() => { waiters.delete(runId); res({ state: "timeout", text: "" }); }, timeoutMs);
          t?.unref?.();
          waiters.set(runId, { resolve: res, t });
        });
      },
      close() { shut("closed_by_bridge"); },
    };

    sock.onclose = () => { if (!settled) { settled = true; reject(fail(closeWhy ?? "connect_failed")); } shut(closeWhy ?? "closed"); };
    sock.onerror = () => { closeWhy ??= "socket_error"; };
    sock.onmessage = (m) => {
      let f;
      try { f = JSON.parse(typeof m.data === "string" ? m.data : String(m.data)); } catch { return; }
      if (f?.type === "res") {
        const w = inflight.get(f.id);
        if (!w) return;
        clearTimer(w.t); inflight.delete(f.id);
        if (f.ok) w.resolve(f.payload);
        else w.reject(fail(str(f.error?.code, 60) ?? "error", { refused: true, message: str(f.error?.message, 200) ?? "gateway error", reason: str(f.error?.details?.reason, 60), detail: str(f.error?.details?.code, 60) }));
        return;
      }
      if (f?.type !== "event") return;
      if (f.event === "connect.challenge" && !helloDone && !closed) {
        const scopes = [...VOICE_LINK_CONFIG.scopes];
        const platform = process.platform;
        let block = null;
        try { block = signedDeviceBlock(device, { clientId: VOICE_LINK_CONFIG.client.id, clientMode: VOICE_LINK_CONFIG.client.mode, role: VOICE_LINK_CONFIG.role, scopes, token, nonce: f.payload?.nonce, ts: f.payload?.ts, platform }); } catch { block = null; }
        if (!block) { settleReject("voice_auth_failed"); return; } // cannot sign this challenge: nothing is sent
        rpc("connect", {
          minProtocol: PROTOCOL, maxProtocol: PROTOCOL,
          client: { id: VOICE_LINK_CONFIG.client.id, version: clientVersion, platform, mode: VOICE_LINK_CONFIG.client.mode },
          role: VOICE_LINK_CONFIG.role, scopes, caps: [...VOICE_LINK_CONFIG.caps], auth: { token }, device: block,
        }, connectTimeoutMs).then((hello) => {
          if (settled || closed) return;
          // FAIL CLOSED: a connection that was granted more than read + talk (or less) is never used, whatever the reason
          const bad = checkHello(hello);
          if (bad) { settleReject(bad); return; }
          helloDone = true; settled = true;
          clearTimer(connectTimer);
          handle.granted = [...hello.auth.scopes];
          resolve(handle);
        }).catch((err) => {
          settleReject(connectFailureCode(err));
        });
        return;
      }
      if (helloDone && f.event === "chat") {
        const p = f.payload;
        if (!p || typeof p.runId !== "string") return;
        const state = p.state === "final" ? "final" : p.state === "error" ? "error" : p.state === "aborted" ? "aborted" : null;
        if (!state || terminal.has(p.runId)) return; // delta, or a second terminal event for the same run
        const rec = { state, text: state === "final" ? textOf(p.message).slice(0, MAX_FINAL_CHARS) : "" };
        terminal.set(p.runId, rec);
        while (terminal.size > TERMINAL_BUFFER) terminal.delete(terminal.keys().next().value);
        const w = waiters.get(p.runId);
        if (w) { clearTimer(w.t); waiters.delete(p.runId); w.resolve(rec); }
      }
    };
  });
}
