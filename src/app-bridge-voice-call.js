// BASHT app bridge, B8-3: the native realtime voice call (ONLY while BASHT_VOICE_CALL=on). Contract: docs/B8-3-VOICE-CALL.md.
//
//   GET  /app/v1/voice/call/status                 -> whether a call can start now, the active call (if any), the daily budget and the limits
//   POST /app/v1/voice/call/start                  -> one short-lived OpenAI Realtime (WebRTC) session: { sessionId, clientSecret, … }
//   POST /app/v1/voice/call/tool {sessionId,…}     -> the provider's `openclaw_agent_consult` tool call, run by the agent; answers with its text
//   POST /app/v1/voice/call/end  {sessionId}       -> hangs the call up on the gateway side and frees the slot
//
// How it works. The browser talks to OpenAI directly over WebRTC (no audio ever passes through this engine). The engine only
//   (1) asks its own gateway for a one-shot ephemeral client secret (`talk.client.create`, parameters FIXED here: the caller chooses nothing),
//   (2) relays the model's `openclaw_agent_consult` tool call to the agent (`talk.client.toolCall`) and waits for its final text, and
//   (3) closes the session (`talk.client.close`) and releases the single call slot.
//
// SECURITY (each point is enforced in code and covered by src/app-bridge-voice-call.test.mjs):
//  - READ + TALK ONLY. The call runs on its own gateway connection (src/gateway-voice-link.js) that asks for operator.read + operator.talk
//    and is refused when the gateway grants anything more. In OpenClaw 2026.11.10 a Talk client with write or admin scope (an owner
//    client) is NOT held to the read-only consult allowlist (read, web_search, web_fetch, x_search, memory_search, memory_get): it would
//    get the owner's full tools. So the existing admin / write links are never used here.
//  - No approval path: the only tool relayed is `openclaw_agent_consult`; approvals stay in the app's cards (text), never voice.
//  - The ephemeral secret is returned once, in the response of /start. It is not stored, not logged and not audited: the audit lines
//    carry lengths, durations and result codes only. No tool text is logged either.
//  - Tool results are DATA: the text is returned to the page as the output of the tool call, never as an instruction to this engine.
//  - TAINT (B8-3 review I2). A read-only consult still has web_fetch / web_search / x_search / read / memory_*: an injected page or result
//    could make it read workspace or memory data and send it out in a URL, and the call's prompts and answers land in the owner's own
//    session. So the owner's app session is marked TAINTED (the resume guard turns every acting tool call there into an owner approval,
//    src/app-taint.js) BEFORE the session is created, for the whole call plus TAINT_AFTER_MS, and the mark is shortened to end + 15 min
//    when the call ends. A mark that cannot be written refuses the call (fail closed). This needs the resume guard to be configured
//    (reason `resume_guard_missing` otherwise). The residual web_fetch exfiltration risk is the owner's decision: docs/B8-3-VOICE-CALL.md §7.
//  - Activation guards (I3): the voice client is not an owner client only while `commands.ownerAllowFrom` does not list `gateway-client`
//    (or a wildcard). The engine reads it fresh; if it does, or cannot be read, the feature is closed (`owner_allow_from`, `config_unreadable`).
//  - Signed requests only (HMAC "basht-bridge-v1"): /start, /tool and /end refuse a request that was not verified.
//  - One call at a time (409 busy), a hard maximum duration, a daily budget (seconds), a start rate limit, bounded tool arguments and
//    results, one result per provider toolCallId, a deadline per tool call. The slot is released on end, on the deadline, and when the
//    gateway connection drops: it can never leak.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { VOICE_CALL_FIXED, VOICE_SESSION_ID_RE } from "./gateway-voice-link.js";
import { readVoiceTokenFile } from "./voice-device.js";

export const VOICE_CALL_FLAG = "BASHT_VOICE_CALL";
/** ON only for the exact value "on" (as BASHT_THREADS / BASHT_FILES); anything else, unset included, is OFF. */
export const voiceCallEnabled = (env = process.env) => env?.[VOICE_CALL_FLAG] === "on";

export const VOICE_CALL_FEATURE = "voice.call.v1";
export const VOICE_CALL_DEFAULTS = Object.freeze({ maxSec: 600, dailyMaxSec: 1800, toolTimeoutSec: 60, maxArgsChars: 4000, maxResultChars: 4000 });
const BOUNDS = Object.freeze({ maxSec: [30, 3600], dailyMaxSec: [60, 86_400], toolTimeoutSec: [5, 300], maxArgsChars: [200, 16_000], maxResultChars: [200, 16_000] });
export const MIN_CALL_SEC = 20; // below this much budget left, a call does not start
export const STARTS_PER_MINUTE = 6;
export const MAX_TOOL_CALLS_PER_CALL = 40;
export const MAX_TOOLS_IN_FLIGHT = 2;
export const TAINT_AFTER_MS = 15 * 60_000; // the same window after the end as a file turn (src/app-bridge-threads.js TAINT_AFTER_MS)
const TAINT_REASON = "voice";
/**
 * Owner decision: the voice call needs its OWN gateway credential (BASHT_VOICE_GATEWAY_TOKEN, read + talk only) and NEVER falls back to the
 * shared gateway token. Returns "no_voice_token" when it is unset/blank, or equal to the shared token (compared, never logged); else null.
 */
export function voiceTokenIssue(voiceToken, sharedToken) {
  const v = String(voiceToken ?? "").trim();
  if (!v) return "no_voice_token";
  const sh = String(sharedToken ?? "").trim();
  if (sh && v === sh) return "no_voice_token";
  return null;
}
/** Connection failures that stand until the operator fixes the gateway side (shown by /status, re-probed): a wrong grant or a refused credential. */
/**
 * The voice credential, read fresh (a pairing done while the engine runs counts at once): the device token from BASHT_VOICE_GATEWAY_TOKEN, else
 * from the token file the pairing step wrote, plus the voice device identity. Never falls back to the shared gateway token.
 *   issue: null | "no_voice_token" (missing, blank, or equal to the shared token) | "no_voice_device" (the identity could not be loaded)
 */
export function resolveVoiceCredentials({ envToken, tokenFile, sharedToken, device }) {
  const token = String(envToken ?? "").trim() || (tokenFile ? readVoiceTokenFile(tokenFile) : null) || "";
  const issue = voiceTokenIssue(token, sharedToken) ?? (device ? null : "no_voice_device");
  return issue ? { token: null, device: null, issue } : { token, device, issue: null };
}
export const STICKY_CONNECT_ISSUES = Object.freeze(["scopes_too_broad", "scopes_not_granted", "voice_auth_failed"]);
export const REPROBE_EVERY_MS = 60_000; // a standing scope problem is re-checked (connect + hello only, then close) at most this often
const CREATE_TIMEOUT_MS = 30_000;
const CLOSE_TIMEOUT_MS = 5_000;
const ENDED_KEPT = 16;
const TOOL_CALL_ID_RE = /^[A-Za-z0-9_.:-]{1,128}$/;
const USAGE_FILE = "voice-call-usage.json";
const OFFER_HOST = "api.openai.com";
// the only provider header the page may need for the SDP offer; anything else the gateway lists (organisation, project, auth) stays here
const OFFER_HEADER_ALLOW = new Set(["openai-beta"]);

/** A refusal with its HTTP status: the route turns it into { ok:false, error, ...extra }. */
export const voiceError = (status, error, extra = {}) => Object.assign(new Error(error), { voiceStatus: status, voiceError: error, extra });

/**
 * The limits from the environment (names only; defaults above). A value that is not a whole number is ignored (default), one outside
 * its bounds is clamped; each deviation is reported to `warn` (never the value's owner, only the variable name).
 */
export function voiceCallConfigFromEnv(env = process.env, warn = () => {}) {
  const read = (name, key) => {
    const raw = String(env?.[name] ?? "").trim();
    if (!raw) return VOICE_CALL_DEFAULTS[key];
    if (!/^\d{1,9}$/.test(raw)) { warn(`${name} is not a whole number: using the default`); return VOICE_CALL_DEFAULTS[key]; }
    const [lo, hi] = BOUNDS[key];
    const n = Number(raw);
    if (n < lo || n > hi) warn(`${name} is outside ${lo}..${hi}: clamped`);
    return Math.min(hi, Math.max(lo, n));
  };
  const maxSec = read("BASHT_VOICE_CALL_MAX_SEC", "maxSec");
  return Object.freeze({
    maxSec,
    dailyMaxSec: read("BASHT_VOICE_CALL_DAILY_MAX_SEC", "dailyMaxSec"),
    toolTimeoutMs: read("BASHT_VOICE_CALL_TOOL_TIMEOUT_SEC", "toolTimeoutSec") * 1000,
    maxArgsChars: read("BASHT_VOICE_CALL_MAX_ARGS_CHARS", "maxArgsChars"),
    maxResultChars: read("BASHT_VOICE_CALL_MAX_RESULT_CHARS", "maxResultChars"),
  });
}

const isPlain = (v) => v !== null && typeof v === "object" && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
const dayOf = (t) => new Date(t).toISOString().slice(0, 10);
const nextDayAt = (t) => { const d = new Date(t); return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1); };
const shortId = (id) => String(id).slice(-6);

/**
 * The consult tool arguments the page sent, as the gateway will see them: ONLY question / context / responseStyle (strings), the
 * aliases the gateway also reads for the question (prompt, query, task) folded into `question`. Unknown keys are dropped, never
 * forwarded. Bounded as a whole.
 */
export function normalizeConsultArgs(args, { maxChars }) {
  if (!isPlain(args)) throw voiceError(400, "bad_args", { reason: "args_not_object" });
  const own = (k) => { const d = Object.getOwnPropertyDescriptor(args, k); return d && "value" in d ? d.value : undefined; };
  let question = null;
  for (const k of ["question", "prompt", "query", "task"]) { const v = own(k); if (typeof v === "string" && v.trim()) { question = v.trim(); break; } }
  const context = typeof own("context") === "string" ? own("context").trim() : "";
  const responseStyle = typeof own("responseStyle") === "string" ? own("responseStyle").trim() : "";
  if (!question) throw voiceError(400, "bad_args", { reason: "question_required" });
  if (question.length + context.length + responseStyle.length > maxChars) throw voiceError(413, "args_too_large", { maxChars });
  const clean = (s) => s.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "");
  return { question: clean(question), ...(context ? { context: clean(context) } : {}), ...(responseStyle ? { responseStyle: clean(responseStyle) } : {}) };
}

/** The consult result as data for the page: control characters removed, capped. `truncated` says it was cut. */
export function cleanConsultText(text, maxChars) {
  const s = String(text ?? "").replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "").trim();
  return s.length > maxChars ? { text: `${s.slice(0, maxChars - 1)}…`, truncated: true } : { text: s, truncated: false };
}

/**
 * Is the voice client an OWNER client? The gateway decides that from `commands.ownerAllowFrom` (sender id `gateway-client`) or an admin
 * scope; hello-ok carries no owner field, so the engine reads the list itself. Returns null (not listed), "owner_allow_from" (the list
 * names `gateway-client`, in a string or an object entry, or has any glob entry) or "config_unreadable" (cannot tell: fail closed).
 */
export function ownerAllowFromIssue(list) {
  if (list === null || list === undefined) return "config_unreadable";
  const items = Array.isArray(list) ? list : [list];
  for (const e of items) {
    // an object entry ({id:"gateway-client"}) is judged by its JSON text; a string by itself. Any glob (`gateway-*`, `*:*`, `*`) could match
    // the sender id `gateway-client`: fail closed on every entry that contains `*`.
    let v;
    try { v = (typeof e === "string" ? e : JSON.stringify(e) ?? "").trim().toLowerCase(); } catch { return "owner_allow_from"; }
    if (v.includes("*") || v.includes("gateway-client")) return "owner_allow_from";
  }
  return null;
}
/** `commands.ownerAllowFrom` of the gateway config, read fresh (small file). null when the file cannot be read or is not JSON. Never throws. */
export function readOwnerAllowFrom(configPath) {
  try {
    const cfg = JSON.parse(fs.readFileSync(configPath, "utf8"));
    if (cfg === null || typeof cfg !== "object") return null;
    const v = cfg?.commands?.ownerAllowFrom;
    return v === undefined ? [] : v;
  } catch { return null; }
}

/** The offer URL the page may POST its SDP to: https on the provider's own host, else null (the call is refused). */
function safeOfferUrl(v) {
  try { const u = new URL(String(v)); return u.protocol === "https:" && u.hostname === OFFER_HOST && !u.username && !u.password ? u.href : null; } catch { return null; }
}
function safeOfferHeaders(h) {
  if (!isPlain(h)) return undefined;
  const out = {};
  for (const [k, v] of Object.entries(h)) if (OFFER_HEADER_ALLOW.has(k.toLowerCase()) && typeof v === "string" && v.length <= 200) out[k] = v;
  return Object.keys(out).length ? out : undefined;
}

/**
 * `voiceCall` of GET /status: always present. Flag off (no service): { enabled:false, open:false, reason:"disabled" }. Else whether a call
 * could start now, why not (a code), whether one is running, the two limits that matter to the page. No session id, no secret.
 */
export function summarizeVoiceCall(service, signingActive) {
  if (!service) return { enabled: false, open: false, reason: "disabled" };
  const st = service.status({ signingActive });
  return { enabled: true, open: st.open, ...(st.reason ? { reason: st.reason } : {}), busy: st.busy, maxDurationSec: st.limits.maxDurationSec,
    dailyMaxSec: st.budget.dailyMaxSec, dailyRemainingSec: st.budget.remainingSec };
}

/**
 * @param {{ config: ReturnType<typeof voiceCallConfigFromEnv>,
 *           connect: ((o: { onClose: (why: string) => void }) => Promise<ReturnType<import("./gateway-voice-link.js").connectVoiceLink> extends Promise<infer H> ? H : never>) | null,
 *           now?: () => number, log?: any, stateDir?: string, setTimer?: typeof setTimeout, clearTimer?: typeof clearTimeout }} o
 *   connect: opens the voice link (src/gateway-voice-link.js); null = no gateway link configured (the feature is closed).
 *   markTainted: (sessionKey, {reason, untilMs, sticky}) => Promise, the resume guard's taint mark (src/app-taint.js createTaintMarker); absent = closed.
 *   tokenIssue: a reason code ("no_voice_token" / "no_voice_device") or a function returning one (read fresh), null = credential fine. Closed, checked first:
 *   the dedicated voice credential (a paired device token + its identity) is missing, is the shared gateway token, or cannot be used.
 *   preflight: () => reason code | null, the activation guards read fresh (resume guard configured, ownerAllowFrom); a code closes the feature.
 *   stateDir: where the daily usage counter lives (<stateDir>/voice-call-usage.json: a day and a number of seconds, nothing else).
 */
export function createVoiceCallService({ config, connect, now = Date.now, log, stateDir, setTimer = setTimeout, clearTimer = clearTimeout, markTainted = null, preflight = null, taintSticky = true, tokenIssue = null }) {
  let active = null; // the one call: { sessionId, link, startedAt, endsAt, reservedSec, reservedDay, timer, closing, tools: Map, inflight, finishing }
  let starting = false;
  const credentialIssue = () => { try { const v = typeof tokenIssue === "function" ? tokenIssue() : tokenIssue; return typeof v === "string" && v ? v : null; } catch { return "no_voice_token"; } };
  let lastConnectIssue = null; // the reason the last connection attempt failed (sticky until one succeeds), e.g. scopes_too_broad
  let lastProbeAt = -Infinity; let probing = false; let connectEpoch = 0; // connectEpoch: bumped by every start connect outcome, so a stale probe result is ignored
  const startTimes = [];
  const ended = new Map(); // sessionId -> { durationSec, reason } (bounded; makes /end idempotent)
  let budget = { day: dayOf(now()), usedSec: 0 };

  // ---- the daily usage counter (survives a restart; best effort: an unwritable file never blocks a call, it only loses the memory) ----
  const usagePath = stateDir ? path.join(stateDir, USAGE_FILE) : null;
  if (usagePath) {
    try {
      const j = JSON.parse(fs.readFileSync(usagePath, "utf8"));
      if (j && j.day === budget.day && Number.isSafeInteger(j.usedSec) && j.usedSec >= 0) budget = { day: j.day, usedSec: j.usedSec };
    } catch { /* first run, or unreadable: start from zero */ }
  }
  const persist = () => {
    if (!usagePath) return;
    try {
      const tmp = `${usagePath}.${process.pid}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(budget), { mode: 0o600 });
      fs.renameSync(tmp, usagePath);
    } catch (err) { log?.warn?.("voice-call", `usage counter not saved (${err?.code ?? "error"})`); }
  };
  const rollDay = () => { const d = dayOf(now()); if (budget.day !== d) { budget = { day: d, usedSec: 0 }; persist(); } };
  const remainingSec = () => { rollDay(); return Math.max(0, config.dailyMaxSec - budget.usedSec); };
  const budgetView = () => ({ dailyMaxSec: config.dailyMaxSec, usedSec: Math.min(budget.usedSec, config.dailyMaxSec), remainingSec: remainingSec(), resetsAt: nextDayAt(now()) });

  const audit = (msg) => { try { log?.info?.("voice-call", msg); } catch { /* a failing logger never breaks a call or leaks its slot */ } }; // lengths, durations and codes ONLY
  const refreshTaint = async () => { if (markTainted) { try { await markTainted(VOICE_CALL_FIXED.sessionKey, { reason: TAINT_REASON, untilMs: now() + TAINT_AFTER_MS, sticky: taintSticky }); } catch { audit("taint refresh failed"); } } };

  async function finish(reason) {
    const a = active;
    if (!a || a.finishing) return a?.finishing;
    a.closing = true;
    clearTimer(a.timer);
    a.finishing = (async () => {
      let actual = 0;
      try {
        // the gateway side first (bounded); the socket closes after it and tears the session down even when this RPC could not be sent
        if (a.link.isOpen()) {
          try { await a.link.request("talk.client.close", { sessionKey: VOICE_CALL_FIXED.sessionKey, voiceSessionId: a.sessionId }, { timeoutMs: CLOSE_TIMEOUT_MS }); } catch { /* the socket close below is the release */ }
        }
        try { a.link.close(); } catch { /* the gateway drops the session with the connection anyway */ }
        // the mark written before the call covered its whole possible length: now it ends TAINT_AFTER_MS after the real end
        await refreshTaint();
        const elapsed = Math.max(0, Math.ceil((now() - a.startedAt) / 1000));
        actual = Math.min(a.reservedSec, elapsed);
        rollDay();
        if (budget.day === a.reservedDay) { budget.usedSec = Math.max(0, budget.usedSec - (a.reservedSec - actual)); persist(); }
      } finally {
        // whatever threw above, the slot is released and the call is recorded as ended
        ended.set(a.sessionId, { durationSec: actual, reason });
        while (ended.size > ENDED_KEPT) ended.delete(ended.keys().next().value);
        if (active === a) active = null; // the slot is free only now
      }
      audit(`end session=…${shortId(a.sessionId)} reason=${reason} durationSec=${actual} tools=${a.tools.size}`);
      return { durationSec: actual };
    })();
    return a.finishing;
  }

  // the activation guards; an exception is a failed guard (closed), never an open feature
  const safePreflight = () => { try { return preflight ? preflight() : null; } catch { return "config_unreadable"; } };
  /**
   * A standing scope or credential problem (scopes_too_broad / scopes_not_granted / voice_auth_failed) would otherwise last until a start is tried, and a closed capability
   * is never tried by the app. So while it stands, a status read re-checks it at most once per REPROBE_EVERY_MS: connect + hello only
   * (the grant is judged exactly as for a call), then close. Nothing is created; a good grant clears the issue.
   */
  function maybeReprobe() {
    if (probing || active || starting || !connect || now() - lastProbeAt < REPROBE_EVERY_MS) return;
    lastProbeAt = now(); probing = true;
    const epoch = connectEpoch; // a start that connects while this probe is in flight is newer than the probe: its outcome wins
    Promise.resolve().then(() => connect({ onClose: () => {} })).then((l) => { try { l.close(); } catch { /* ignore */ } if (epoch === connectEpoch) { lastConnectIssue = null; audit("reprobe ok: grant is read+talk again"); } })
      .catch((err) => { const c = String(err?.code ?? ""); if (epoch === connectEpoch && STICKY_CONNECT_ISSUES.includes(c)) lastConnectIssue = c; })
      .finally(() => { probing = false; });
  }

  return {
    /** What GET /voice/call/status and /status show. `reason` only when a call cannot start now. */
    status({ signingActive = true } = {}) {
      let reason = null;
      const pre = connect && signingActive ? safePreflight() : null;
      const credIssue = credentialIssue();
      if (credIssue) reason = credIssue;
      else if (!connect) reason = "no_voice_link";
      else if (!signingActive) reason = "signing_required";
      else if (!markTainted) reason = "taint_unavailable";
      else if (pre) reason = pre;
      else if (lastConnectIssue) { reason = lastConnectIssue; maybeReprobe(); }
      else if (remainingSec() < MIN_CALL_SEC) reason = "daily_budget_exhausted";
      return {
        // `open` = a call could really start now (the page and /status gate voice.call.v1 on it): a spent daily budget closes it too
        enabled: true, open: reason === null, ...(reason ? { reason } : {}),
        busy: !!active || starting,
        active: active ? { sessionId: active.sessionId, endsAt: active.endsAt, remainingSec: Math.max(0, Math.ceil((active.endsAt - now()) / 1000)) } : null,
        budget: budgetView(),
        limits: { maxDurationSec: config.maxSec, toolTimeoutSec: config.toolTimeoutMs / 1000, maxArgsChars: config.maxArgsChars, maxResultChars: config.maxResultChars, concurrent: 1 },
        fixed: { provider: VOICE_CALL_FIXED.provider, model: VOICE_CALL_FIXED.model, voice: VOICE_CALL_FIXED.voice, language: VOICE_CALL_FIXED.language },
      };
    },

    async start({ signingActive = true } = {}) {
      const credIssue = credentialIssue();
      if (credIssue) throw voiceError(404, "voice_call_unavailable", { reason: credIssue });
      if (!connect) throw voiceError(404, "voice_call_unavailable", { reason: "no_voice_link" });
      if (!signingActive) throw voiceError(404, "voice_call_unavailable", { reason: "signing_required" });
      if (!markTainted) throw voiceError(404, "voice_call_unavailable", { reason: "taint_unavailable" });
      const pre = safePreflight();
      if (pre) throw voiceError(404, "voice_call_unavailable", { reason: pre });
      const t0 = now();
      while (startTimes.length && t0 - startTimes[0] > 60_000) startTimes.shift();
      if (startTimes.length >= STARTS_PER_MINUTE) throw voiceError(429, "rate_limited");
      if (active || starting) throw voiceError(409, "busy");
      starting = true;
      let link = null; let marked = false; let activated = false;
      try {
        rollDay();
        const left = remainingSec();
        if (left < MIN_CALL_SEC) throw voiceError(429, "daily_budget_exhausted", { resetsAt: nextDayAt(t0) });
        startTimes.push(t0);
        const reserved = Math.min(config.maxSec, left);
        let holder = null; // the link's onClose may fire before `link` is assigned: it finds the call through `active`
        try {
          link = await connect({ onClose: (why) => { if (active && active.link === holder) finish(why === "closed_by_bridge" ? "closed" : "link_dropped"); } });
          holder = link;
          lastConnectIssue = null; connectEpoch += 1;
        } catch (err) {
          const code = String(err?.code ?? "");
          connectEpoch += 1;
          // a gateway that grants more than read + talk is a standing configuration problem: reported by /status until a connect succeeds
          if (STICKY_CONNECT_ISSUES.includes(code)) { lastConnectIssue = code; lastProbeAt = now(); }
          audit(`start refused connect=${code || "error"}`);
          throw voiceError(503, "voice_unavailable", { reason: STICKY_CONNECT_ISSUES.includes(code) ? code : "link_down" });
        }
        // TAINT FIRST: the owner session is untrusted from before the provider session exists until the call's end + TAINT_AFTER_MS.
        // No mark, no call (fail closed).
        try { await markTainted(VOICE_CALL_FIXED.sessionKey, { reason: TAINT_REASON, untilMs: now() + reserved * 1000 + TAINT_AFTER_MS, sticky: taintSticky }); marked = true; } catch {
          link.close();
          audit("start refused taint=failed");
          throw voiceError(503, "voice_unavailable", { reason: "taint_failed" });
        }
        let created;
        try {
          created = await link.request("talk.client.create", {
            sessionKey: VOICE_CALL_FIXED.sessionKey, provider: VOICE_CALL_FIXED.provider, model: VOICE_CALL_FIXED.model, voice: VOICE_CALL_FIXED.voice,
            mode: VOICE_CALL_FIXED.mode, transport: VOICE_CALL_FIXED.transport, brain: VOICE_CALL_FIXED.brain,
          }, { timeoutMs: CREATE_TIMEOUT_MS });
        } catch (err) {
          link.close();
          audit(`start refused create=${err?.code ?? "error"}`);
          throw voiceError(err?.refused ? 502 : 503, "voice_unavailable", { reason: err?.refused ? "provider_error" : String(err?.code) === "timeout" ? "timeout" : "link_down" });
        }
        const secret = typeof created?.clientSecret === "string" && created.clientSecret ? created.clientSecret : null;
        const sessionId = typeof created?.voiceSessionId === "string" && VOICE_SESSION_ID_RE.test(created.voiceSessionId) ? created.voiceSessionId : null;
        const offerUrl = created?.offerUrl === undefined ? "https://api.openai.com/v1/realtime/calls" : safeOfferUrl(created.offerUrl);
        const model = created?.model === undefined ? VOICE_CALL_FIXED.model : created.model;
        const voice = created?.voice === undefined ? VOICE_CALL_FIXED.voice : created.voice;
        const shapeOk = secret && sessionId && offerUrl && created.provider === VOICE_CALL_FIXED.provider && created.transport === VOICE_CALL_FIXED.transport
          && model === VOICE_CALL_FIXED.model && voice === VOICE_CALL_FIXED.voice;
        if (!shapeOk) {
          // an unexpected answer is never relayed (a secret to another host, another model): hang the session up and refuse
          if (sessionId) { try { await link.request("talk.client.close", { sessionKey: VOICE_CALL_FIXED.sessionKey, voiceSessionId: sessionId }, { timeoutMs: CLOSE_TIMEOUT_MS }); } catch { /* the socket close releases it */ } }
          link.close();
          audit("start refused create=unexpected_answer");
          throw voiceError(502, "voice_unavailable", { reason: "provider_mismatch" });
        }
        rollDay();
        const startedAt = now();
        const a = { sessionId, link, startedAt, endsAt: startedAt + reserved * 1000, reservedSec: reserved, reservedDay: budget.day, timer: null, closing: false, tools: new Map(), inflight: 0, finishing: null };
        budget.usedSec += reserved; persist();
        a.timer = setTimer(() => finish("max_duration"), reserved * 1000);
        a.timer?.unref?.();
        active = a; activated = true;
        audit(`start session=…${shortId(sessionId)} maxSec=${reserved} dailyLeftSec=${remainingSec()} secretChars=${secret.length}`);
        return {
          ok: true, sessionId, clientSecret: secret, expiresAt: Number.isFinite(created.expiresAt) ? (created.expiresAt < 1e11 ? created.expiresAt * 1000 : created.expiresAt) : null,
          provider: VOICE_CALL_FIXED.provider, transport: VOICE_CALL_FIXED.transport, offerUrl, ...(safeOfferHeaders(created.offerHeaders) ? { offerHeaders: safeOfferHeaders(created.offerHeaders) } : {}),
          model, voice, language: VOICE_CALL_FIXED.language, brain: VOICE_CALL_FIXED.brain, tool: VOICE_CALL_FIXED.tool,
          maxDurationSec: reserved, endsAt: a.endsAt, budget: budgetView(),
        };
      } catch (err) {
        if (err?.voiceStatus === undefined) { try { link?.close(); } catch { /* ignore */ } audit(`start failed ${err?.code ?? "error"}`); throw voiceError(500, "engine_error"); }
        throw err;
      } finally {
        starting = false;
        // a call that was never opened must not leave reserved + 15 min of taint behind: the mark ends TAINT_AFTER_MS from now
        if (marked && !activated) await refreshTaint();
      }
    },

    async tool({ sessionId, toolCallId, name, args }) {
      if (typeof sessionId !== "string" || !VOICE_SESSION_ID_RE.test(sessionId)) throw voiceError(400, "bad_request", { reason: "bad_session_id" });
      if (typeof toolCallId !== "string" || !TOOL_CALL_ID_RE.test(toolCallId)) throw voiceError(400, "bad_request", { reason: "bad_tool_call_id" });
      const a = active;
      if (!a || a.sessionId !== sessionId) throw ended.has(sessionId) ? voiceError(410, "session_ended") : voiceError(404, "unknown_session");
      if (a.closing) throw voiceError(410, "session_ended");
      // the allowlist: ONE tool. Anything else (the provider also offers openclaw_agent_control) never reaches the gateway.
      if (name !== VOICE_CALL_FIXED.tool) throw voiceError(403, "tool_not_allowed");
      const norm = normalizeConsultArgs(args, { maxChars: config.maxArgsChars });
      const hash = crypto.createHash("sha256").update(JSON.stringify(norm)).digest("hex");
      const prior = a.tools.get(toolCallId);
      if (prior) {
        if (prior.hash !== hash) throw voiceError(409, "tool_call_conflict"); // one toolCallId, one question
        const o = await prior.promise; // idempotent: the same outcome, no second consult
        return { ...o, body: { ...o.body, replayed: true } };
      }
      if (a.tools.size >= MAX_TOOL_CALLS_PER_CALL) throw voiceError(429, "too_many_tool_calls");
      if (a.inflight >= MAX_TOOLS_IN_FLIGHT) throw voiceError(429, "tool_busy");
      a.inflight += 1;
      const t0 = now();
      // ONE deadline for the whole consult: the ack of talk.client.toolCall and the wait for the run share it, and it never outlives the call
      const deadline = Math.min(t0 + config.toolTimeoutMs, a.endsAt);
      const timedOut = () => ({ status: 504, body: { ok: false, error: "tool_timeout" } });
      const entry = { hash, promise: null };
      entry.promise = (async () => {
        const outcome = async () => {
          const ackBudget = deadline - now();
          if (ackBudget <= 0) return timedOut();
          let ack;
          try {
            ack = await a.link.request("talk.client.toolCall", { sessionKey: VOICE_CALL_FIXED.sessionKey, voiceSessionId: sessionId, callId: toolCallId, name, args: norm }, { timeoutMs: ackBudget });
          } catch (err) {
            if (err?.refused) return { status: 502, body: { ok: false, error: "tool_failed", reason: "refused" } };
            return err?.code === "timeout" ? timedOut() : { status: 503, body: { ok: false, error: "session_ended" } };
          }
          const runId = typeof ack?.runId === "string" && ack.runId ? ack.runId : null;
          if (!runId) return { status: 502, body: { ok: false, error: "tool_failed", reason: "no_run" } };
          // no answer may succeed after the deadline, not even a final that was already buffered
          const left = deadline - now();
          if (left <= 0) return timedOut();
          const r = await a.link.awaitRun(runId, { timeoutMs: left });
          if (r.state !== "link_down" && now() > deadline) return timedOut();
          if (r.state === "final") {
            const c = cleanConsultText(r.text, config.maxResultChars);
            return { status: 200, body: { ok: true, sessionId, toolCallId, status: "final", text: c.text, truncated: c.truncated, durationMs: now() - t0 }, resultChars: c.text.length };
          }
          if (r.state === "timeout") return timedOut();
          if (r.state === "link_down") return { status: 410, body: { ok: false, error: "session_ended" } };
          return { status: 502, body: { ok: false, error: "tool_failed", reason: r.state } }; // error | aborted
        };
        try { return await outcome(); } finally { a.inflight -= 1; }
      })();
      a.tools.set(toolCallId, entry);
      const o = await entry.promise;
      audit(`tool session=…${shortId(sessionId)} argsChars=${JSON.stringify(norm).length} status=${o.status} resultChars=${o.resultChars ?? 0} ms=${now() - t0}`);
      return o;
    },

    async end({ sessionId }) {
      if (typeof sessionId !== "string" || !VOICE_SESSION_ID_RE.test(sessionId)) throw voiceError(400, "bad_request", { reason: "bad_session_id" });
      if (active && active.sessionId === sessionId) {
        const r = await finish("ended_by_client");
        return { ok: true, sessionId, ended: true, durationSec: r?.durationSec ?? 0, budget: budgetView() };
      }
      const e = ended.get(sessionId);
      if (e) return { ok: true, sessionId, ended: false, alreadyEnded: true, durationSec: e.durationSec, budget: budgetView() };
      throw voiceError(404, "unknown_session");
    },

    /** Process shutdown / tests: hang the active call up. */
    async shutdown() { await finish("shutdown"); },
  };
}

/**
 * Mounts the four routes. `isSigned(res)` is true only for a request whose HMAC signature (and body hash) was verified: /start, /tool
 * and /end refuse any other (401 signature_required). `closed(res, reason)` answers while the feature cannot open (404, like the
 * other flags: voice_call_unavailable + reason).
 */
export function registerVoiceCallRoutes(router, { service, isSigned, signingActive, closed }) {
  const reply = (res, status, body) => res.status(status).json(body);
  const handler = (fn) => async (req, res) => {
    try {
      if (!signingActive()) return closed(res, "signing_required");
      if (!isSigned(res)) return reply(res, 401, { ok: false, error: "signature_required" });
      const out = await fn(req.body ?? {});
      return reply(res, out.status ?? 200, out.body ?? out);
    } catch (err) {
      if (err?.voiceStatus !== undefined) return reply(res, err.voiceStatus, { ok: false, error: err.voiceError, ...err.extra });
      return reply(res, 500, { ok: false, error: "engine_error" });
    }
  };
  router.get("/voice/call/status", (_req, res) => reply(res, 200, { ok: true, ...service.status({ signingActive: signingActive() }) }));
  router.post("/voice/call/start", handler(async (body) => {
    if (!isPlain(body) || Object.keys(body).length) throw voiceError(400, "bad_request", { reason: "unexpected_field" }); // nothing about the call is the caller's to choose
    return { status: 200, body: await service.start({ signingActive: signingActive() }) };
  }));
  router.post("/voice/call/tool", handler(async (body) => {
    if (!isPlain(body)) throw voiceError(400, "bad_request");
    const bad = Object.keys(body).find((k) => !["sessionId", "toolCallId", "name", "args"].includes(k));
    if (bad) throw voiceError(400, "bad_request", { reason: "unexpected_field" });
    return service.tool({ sessionId: body.sessionId, toolCallId: body.toolCallId, name: body.name, args: body.args });
  }));
  router.post("/voice/call/end", handler(async (body) => {
    if (!isPlain(body) || Object.keys(body).some((k) => k !== "sessionId")) throw voiceError(400, "bad_request", { reason: "unexpected_field" });
    return { status: 200, body: await service.end({ sessionId: body.sessionId }) };
  }));
}
