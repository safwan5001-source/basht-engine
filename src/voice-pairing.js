// BASHT voice pairing (B8-3): the ONE-TIME provisioning step that turns the voice identity (src/voice-device.js) into a gateway-approved
// device limited to `operator.read` + `operator.talk`, and stores the device token it is issued.
//
// This is the only place the SHARED gateway token meets the voice identity, and only to ASK the gateway for a pairing: the request
// names exactly read + talk, the gateway holds it pending until an owner approves it (`openclaw devices approve <requestId>`, or
// POST /setup/api/devices/approve), and the approved scope set is the ceiling of everything the device can ever do. The calls
// themselves (src/gateway-voice-link.js) never see the shared token.
//
// Outcomes of pairVoiceDevice():
//   { state: "pending",  requestId }   waiting for the owner's approval (run again after approving)
//   { state: "paired",   scopes }      approved with exactly read + talk: the token was stored (never returned)
//   { state: "refused",  code }        scopes_too_broad (the device is approved for MORE than read + talk: nothing stored, revoke it),
//                                      scopes_not_granted, pairing_failed, link_down, no_websocket, timeout
// The token never leaves this function except into the 0600 token file.
import { signedDeviceBlock, writeVoiceToken } from "./voice-device.js";
import { VOICE_LINK_CONFIG, checkGrantedScopes } from "./gateway-voice-link.js";

const PROTOCOL = 4;

/**
 * The CEILING of a paired device: what the gateway will ever let it do. The handshake only shows the scopes THIS connect asked for, so a device that
 * was approved for more (an earlier request, a rotate) would still say read + talk in hello-ok while its token could do more. The persisted record
 * (`approvedScopes`, `scopes`, the operator token's scopes) must each be EXACTLY read + talk.
 * null = exactly read + talk; "scopes_too_broad" = anything more; "scopes_not_granted" = a list that lacks read or talk; "ceiling_unverifiable" = no record / unreadable.
 */
export function deviceCeilingIssue(rec) {
  if (!rec || typeof rec !== "object") return "ceiling_unverifiable";
  const lists = [rec.approvedScopes, rec.scopes, rec.tokens?.operator?.scopes];
  if (!Array.isArray(rec.approvedScopes) || !Array.isArray(rec.tokens?.operator?.scopes)) return "ceiling_unverifiable";
  let worst = null;
  for (const l of lists) {
    if (l === undefined) continue; // `scopes` may be absent on a record; approvedScopes and the token's scopes are mandatory (checked above)
    const bad = checkGrantedScopes(l);
    if (bad === "scopes_too_broad") return "scopes_too_broad";
    if (bad) worst = bad;
  }
  return worst;
}
/** The gateway's own refusal code, reduced to a harmless token for the operator's diagnosis (never free text). */
const codeOf = (v) => (typeof v === "string" && /^[A-Za-z0-9_.-]{1,60}$/.test(v) ? v : undefined);

export async function pairVoiceDevice({ url, sharedToken, device, stateDir, verifyCeiling, WebSocketImpl = globalThis.WebSocket, timeoutMs = 20_000, setTimer = setTimeout, clearTimer = clearTimeout }) {
  if (typeof WebSocketImpl !== "function") return { state: "refused", code: "no_websocket" };
  if (typeof sharedToken !== "string" || !sharedToken || !device?.deviceId) return { state: "refused", code: "pairing_failed" };
  return new Promise((resolve) => {
    let done = false; let storing = false;
    let sock;
    const finish = (r) => { if (done) return; done = true; clearTimer(timer); try { sock?.close(1000, "done"); } catch { /* closed */ } resolve(r); };
    const timer = setTimer(() => finish({ state: "refused", code: "timeout" }), timeoutMs);
    timer?.unref?.();
    // WHY an Origin header: OpenClaw 2026.11.10 lets a loopback backend client that presents the SHARED token skip device auth entirely when the
    // handshake carries no Origin (it is granted whatever scopes it asks for, nothing is paired, no device token is issued). A loopback Origin makes
    // the gateway enforce device pairing (NOT_PAIRED + requestId, approved scopes as a ceiling), which is the whole point of this step.
    let origin = "http://127.0.0.1";
    try { const u = new URL(url); origin = `http://${u.host}`; } catch { /* the constructor below reports an unusable url */ }
    try { sock = new WebSocketImpl(url, { headers: { origin } }); } catch { return finish({ state: "refused", code: "link_down" }); }
    sock.onerror = () => {};
    sock.onclose = () => { if (!storing) finish({ state: "refused", code: "link_down" }); };
    const store = async (tok, scopes) => {
      storing = true;
      // the token is only kept when the device's persisted CEILING is exactly read + talk too (hello-ok shows the requested scopes only)
      let issue = "ceiling_unverifiable";
      try { issue = typeof verifyCeiling === "function" ? await verifyCeiling(device.deviceId) : "ceiling_unverifiable"; } catch { issue = "ceiling_unverifiable"; }
      if (issue) return finish({ state: "refused", code: issue === "ceiling_unverifiable" ? "pairing_failed" : issue, ...(issue === "ceiling_unverifiable" ? { detail: issue } : {}) });
      try { writeVoiceToken(stateDir, tok); } catch { return finish({ state: "refused", code: "pairing_failed", detail: "token_not_storable" }); }
      return finish({ state: "paired", scopes: [...scopes] });
    };
    sock.onmessage = (m) => {
      let f; try { f = JSON.parse(typeof m.data === "string" ? m.data : String(m.data)); } catch { return; }
      if (f?.type === "event" && f.event === "connect.challenge") {
        const scopes = [...VOICE_LINK_CONFIG.scopes];
        const platform = process.platform;
        let block = null;
        try { block = signedDeviceBlock(device, { clientId: VOICE_LINK_CONFIG.client.id, clientMode: VOICE_LINK_CONFIG.client.mode, role: VOICE_LINK_CONFIG.role, scopes, token: sharedToken, nonce: f.payload?.nonce, ts: f.payload?.ts, platform }); } catch { block = null; }
        if (!block) return finish({ state: "refused", code: "pairing_failed", detail: "challenge_unusable" });
        try {
          sock.send(JSON.stringify({ type: "req", id: "pair1", method: "connect", params: {
            minProtocol: PROTOCOL, maxProtocol: PROTOCOL,
            client: { id: VOICE_LINK_CONFIG.client.id, version: "basht-voice-pair/1", platform, mode: VOICE_LINK_CONFIG.client.mode },
            role: VOICE_LINK_CONFIG.role, scopes, caps: [...VOICE_LINK_CONFIG.caps], auth: { token: sharedToken }, device: block,
          } }));
        } catch { finish({ state: "refused", code: "link_down" }); }
        return;
      }
      if (f?.type !== "res" || f.id !== "pair1") return;
      if (!f.ok) {
        const d = f.error?.details;
        if (d?.code === "PAIRING_REQUIRED" && typeof d.requestId === "string" && /^[A-Za-z0-9_-]{8,80}$/.test(d.requestId) && d.deviceId === device.deviceId) {
          // the request must be for THIS device and for read + talk only: a pending request for anything else is never offered for approval
          const req = Array.isArray(d.requestedScopes) ? d.requestedScopes : null;
          if (req && checkGrantedScopes(req) === null) return finish({ state: "pending", requestId: d.requestId });
          return finish({ state: "refused", code: "pairing_failed", detail: "pending_request_not_read_talk_only" });
        }
        return finish({ state: "refused", code: "pairing_failed", detail: codeOf(d?.code) ?? codeOf(f.error?.code) });
      }
      const auth = f.payload?.auth;
      const bad = checkGrantedScopes(auth?.scopes);
      if (bad) return finish({ state: "refused", code: bad }); // approved for more (or less) than read + talk: nothing is stored
      const tok = auth?.deviceToken;
      if (typeof tok !== "string" || !tok) return finish({ state: "refused", code: "pairing_failed", detail: "no_device_token_in_hello" });
      store(tok, auth.scopes);
    };
  });
}
