// BASHT app bridge, independent conversations (batch 4, P2-B4-1): the ENGINE CONTRACT. Mounted by src/app-bridge.js under /app/v1
// ONLY while BASHT_THREADS=on (src/thread-keys.js). With the flag off none of this exists: /threads/* is 404 like an old engine.
//
//   GET  /threads/:tid/history?limit=&before=           rows of one conversation (chat.history over the link, qualified key)
//   GET  /threads/:tid/history?around=<id>&limit=       B6 (history.around.v1): a window of rows centred on one message; cursors earlier/later
//   GET  /threads/:tid/media?msg=&ref=                   one image/file of one message of that conversation
//   POST /threads/:tid/send {message, images?, clientMsgId}               one owner turn via chat.send on the WRITE link
//   GET  /threads/:tid/sends/:clientMsgId?since=         read-only reconciliation: was "<K>:user" received? agent.wait K
//   POST /threads/:tid/sends/:clientMsgId/resend {message, images?, originalAt, sessionSha256, previousRefusal?}   owner button only
//   GET  /threads/:tid/runs/:runId                       live text/status of one run (events; history + agent.wait after a restart)
//   POST /threads/:tid/runs/:runId/abort                 chat.abort {unqualified key, runId}
//   GET/POST /threads/:tid/{model,thinking,fast}         per-conversation settings (sessions.describe / sessions.patch)
//   GET  /threads/state?tids=a,b                         engine state of ≤100 conversations (archived, active run, last activity)
//   POST /threads/:tid/restore                           an archived conversation back to active (explicit owner action)
//   POST /threads/search {q, tids[], include?}           sessions.search over the given conversations (+ the owner's direct WhatsApp
//                                                        chat and/or the main session with include, feature search.scope.v2); results
//                                                        carry source and tid (null off-app), never a key
//
// `tid` is "legacy" (the existing app conversation, agent:main:app:owner) or 32 lowercase hex. The bridge builds the keys itself
// (src/thread-keys.js) and never forwards one it was given. Nothing here is retried, and nothing is ever re-sent on its own.
import crypto from "node:crypto";
import { mediaHandler, parseImages } from "./app-bridge-media.js";
import { FILE_SEND_REASON, parseFileIds } from "./app-bridge-files.js";
import { isResetRow, stepsFrom } from "./app-bridge-convo.js";
import { safeSearchSnippet } from "./snippet-redact.js";
import { CHAT_HISTORY_MAX, SESSIONS_CAP_PARAMS } from "./gateway-link.js";
import { CLIENT_MSG_ID_RE, DEFINITE_REFUSALS, commandRefusal, isClientMsgId, parseTid, threadKeys, threadOfKey } from "./thread-keys.js";

export const RECENT_ACCEPT_MS = 3_000;   // an accepted send this recent counts as busy (ack -> visible in activeOnly took 105 ms, L1)
export const RESEND_WINDOW_MS = 24 * 60 * 60_000;
export const RECONCILE_PAGE = 200;
export const RECONCILE_MAX_PAGES = 10;
/**
 * Review I3: `since` may come from the API's clock (after a bridge restart there is no in-memory record), which can be ahead of the
 * engine's row times. Reconciliation only counts as complete once it has read back past `since - RECONCILE_SKEW_MS`.
 */
export const RECONCILE_SKEW_MS = 15 * 60_000;
export const HISTORY_MAX_LIMIT = 100; // the advertised maximum of GET /threads/:tid/history
export const AROUND_MIN_LIMIT = 3; // a window needs a row on each side of the anchor, or `later` could point at the anchor itself
export const AROUND_DEFAULT_LIMIT = 25; // B6: rows of a ?around= window when no limit is given
export const ALREADY_SENT = "already_sent"; // NOT a definite refusal: the id was used before and may well have been sent
export const NEVER_RESEND = Object.freeze(["conflict", "command_not_allowed", "bad_request", "too_large"]);
const CAP_READ_TIMEOUT_MS = 4_000;
const READ_TIMEOUT_MS = 15_000;
const MAX_LIVE_RUNS = 50;
const MAX_SEND_RECORDS = 500;
const MAX_MESSAGE_CHARS = 8000;
export const TAINT_INITIAL_MS = 2 * 60 * 60_000; // the mark written before a file turn: covers the run (approvals wait up to 30 min)
export const TAINT_AFTER_MS = 15 * 60_000; // CONTRACT §7: the window after the run's end
const MAX_TURN_ATTACHMENTS = 8; // = the write link's MAX_ATTACHMENTS (images + files of one turn)
const MAX_SEARCH_TIDS = 500;
const SEARCH_BATCH = 100;
const SEARCH_LIMIT = 20;
// B6 (search.scope.v2): the extended body (`include`) uses these; the B4 body keeps the two constants above exactly
export const SEARCH_BATCH_V2 = 200;
export const SEARCH_LIMIT_V2 = 25;
export const SEARCH_PER_MINUTE = 30; // the B4 body: as the legacy GET/POST /search
export const SEARCH_PER_MINUTE_V2 = 120; // the extended body: the API's Arabic query expansion sends up to 4 searches per user search
export const SEARCH_DEADLINE_MS = 25_000; // overall budget of one extended search (checked between batches and session-list pages)
export const SEARCH_SOURCES = Object.freeze(["whatsapp_owner", "main"]);
const MESSAGE_ID_RE = /^[A-Za-z0-9_-]{6,100}$/;
const LEGACY_CURSOR_RE = /^[A-Za-z0-9_-]{6,100}(?:\.[A-Za-z0-9_-]{6,100})?$/; // = app-bridge-convo.js CURSOR_RE
const SHA256_RE = /^[0-9a-f]{64}$/;
const MIME_EXT = { "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp", "image/gif": "gif", "image/heic": "heic", "image/heif": "heif" };

const SESSION_RETRY_MS = [100, 300, 600];
const TURN_CACHE_MS = 5_000;
const PRECHECK_TIMEOUT_MS = 3_000; // N2: the already-used-id check inside the send mutex is short
const sleepMs = (ms) => new Promise((r) => setTimeout(r, ms));
const sha256 = (s) => crypto.createHash("sha256").update(String(s)).digest("hex");
const str = (v, max = 200) => (typeof v === "string" && v.trim() ? v.replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, max) : null);
const intOr = (v, d) => { const n = Number.parseInt(String(v ?? ""), 10); return Number.isSafeInteger(n) ? n : d; };

/** The user row's idempotency tag "<K>:user" (chat.send writes it; lab E6/L1), as K, or null. */
export function userRowRunId(m) {
  if (m?.role !== "user") return null;
  const tag = m.idempotencyKey ?? m.__openclaw?.idempotencyKey;
  const k = typeof tag === "string" && tag.endsWith(":user") ? tag.slice(0, -5) : null;
  return k && CLIENT_MSG_ID_RE.test(k) ? k : null;
}
/** A reply row's run id when it is a chat.send run (= clientMsgId), else null (HTTP rows carry chatcmpl_… ids). */
export const assistantRunId = (m) => (m?.role === "assistant" && typeof m.__openclaw?.runId === "string" && CLIENT_MSG_ID_RE.test(m.__openclaw.runId) ? m.__openclaw.runId : null);
/**
 * How a row ENDS a run, by its stopReason (OpenClaw 2026.11.10: the dist compares stop, length, error, aborted, toolUse, restart,
 * timeout, rpc, cancelled; providers report end_turn / max_tokens; the review lists blocked and superseded). One table, here:
 *   done     a final reply:            stop, end_turn, length, max_tokens (length / max_tokens: final but TRUNCATED)
 *   error    final, the run failed:    error, timeout, blocked (refused by a before_agent_run hook)
 *   stopped  final, the run stopped:   aborted, rpc (chat.abort), cancelled, superseded (replaced by a newer run)
 * NOT final: toolUse (a preamble before a tool step), restart (cut by a restart), none / anything else.
 */
export const STOP_CLASS = Object.freeze({
  stop: "done", end_turn: "done", length: "done", max_tokens: "done",
  error: "error", timeout: "error", blocked: "error",
  aborted: "stopped", rpc: "stopped", cancelled: "stopped", superseded: "stopped",
});
export const TRUNCATED_STOPS = Object.freeze(new Set(["length", "max_tokens"]));
export const FINAL_STOP_REASONS = Object.freeze(new Set(Object.keys(STOP_CLASS)));
/** The injected partial of an aborted run (gateway-injected, `openclawAbort.aborted`): K STOPPED, its text is the partial (F3). */
export const isAbortPartial = (m) => m?.role === "assistant" && m.openclawAbort?.aborted === true;
/**
 * The class a row ends its run with ("done" | "error" | "stopped"), or null when it does not end it: not an assistant row, an
 * engine notice, a tool call still pending (whatever its stopReason), or a non-final stopReason.
 */
export function stopClass(m) {
  if (m?.role !== "assistant") return null;
  if (isAbortPartial(m)) return "stopped";
  if (isStatusNotice(m)) return null;
  const calls = Array.isArray(m.content) && m.content.some((p) => p?.type === "toolCall" || p?.type === "tool_use");
  if (calls) return null;
  return Object.hasOwn(STOP_CLASS, m.stopReason) ? STOP_CLASS[m.stopReason] : null;
}
/** K's final row: any row that ends the run (stopClass not null). */
export const isFinalReply = (m) => stopClass(m) !== null;

/**
 * Engine notices, never the model's reply (data-driven: every notice shape observed in the lab and integration evidence is listed
 * HERE, and nowhere else). A matching final event or history row never becomes a run's text.
 */
export const ENGINE_NOTICE_RULES = Object.freeze([
  // "↪️ Model Fallback: …" (integration BUG-2): every content part flagged openclawStatusNotice
  { id: "status-notice", test: (m) => Array.isArray(m?.content) && m.content.length > 0 && m.content.every((p) => p && typeof p === "object" && p.openclawStatusNotice === true) },
  // "⚠️ Exec failed" after a denied exec (integration NEW-2): a transcript-only gateway-injected assistant message
  { id: "gateway-injected", test: (m) => m?.provider === "openclaw" && m?.model === "gateway-injected" && !m?.openclawAbort },
  // a channel delivery mirror (the same transcript-only class in the engine: provider openclaw, model delivery-mirror)
  { id: "delivery-mirror", test: (m) => m?.provider === "openclaw" && m?.model === "delivery-mirror" },
]);
export function isStatusNotice(m) {
  return !!m && typeof m === "object" && ENGINE_NOTICE_RULES.some((r) => r.test(m));
}

const TERMINAL = new Set(["done", "error", "stopped"]);
/** F1: without any evidence that the engine accepted K (no "<K>:user", agent.wait neither ok/error nor pending), a live record
 * stops claiming "running" this long after it was created: "unknown" (never not_written: that is not proven). */
export const ACCEPT_EVIDENCE_MS = 30_000;
/** F2: a run the engine says is done whose final row never becomes readable stops being textPending this long after K's last row. */
export const TEXT_PENDING_MAX_MS = 30_000;

/** The rows of run `runId` in a segment: tagged with its runId, or an assistant row carrying its idempotency key (injected rows). */
const rowsOfRun = (rows, runId) => rows.filter((m) => m?.__openclaw?.runId === runId || (m?.role === "assistant" && (m.idempotencyKey ?? m.__openclaw?.idempotencyKey) === runId));

/**
 * THE run-outcome rule (one pure function; decision table in docs/BASHT_APP_BRIDGE.md "Run outcome"). Nothing is read or written.
 *   live  null | { status: running|done|error|stopped, text, finalText, startedAt } from chat events (settled = finalText + terminal)
 *   wait  agent.wait {runId:K, timeoutMs:0}: "ok" | "error" | "timeout" | "pending" | null (no answer)
 *   seg   { state: "found", rows, userAt } | { state: "absent" } (the whole history read: K is not there) | { state: "unreachable" }
 *   now   the clock (ms)
 * Returns { status: running|queued|done|error|stopped|unknown, text, textPending, interrupted, resumed, located, truncated?, incomplete? }
 * or { notFound: true }.
 */
export function runOutcome({ live, wait, seg, K, messageText, now = Date.now() }) {
  const settled = !!live && live.finalText === true && TERMINAL.has(live.status);
  const liveTerminal = !!live && TERMINAL.has(live.status);
  const out = (status, text, textPending, extra = {}) => ({ status, text, textPending, interrupted: false, resumed: null, located: true,
    ...(settled && live.truncated ? { truncated: true } : {}), ...extra });
  if (seg.state === "absent") {
    if (settled) return out(live.status, live.text, false);
    if (!live) return wait === "pending" ? out("queued", "", false, { located: false }) : { notFound: true }; // F4
    if (liveTerminal) return out(live.status, live.status === "done" ? "" : live.text, live.status === "done");
    if (wait === "ok") return out("done", "", true);
    if (wait === "error") return out("error", "", false);
    if (wait === "pending") return out("queued", live.text, false);
    // F1: no "<K>:user" after a complete read and no engine run: after the window, the honest answer is unknown, not running
    if (now - (live.startedAt ?? now) > ACCEPT_EVIDENCE_MS) return out("unknown", "", false);
    return out(live.status, live.text, false);
  }
  if (seg.state === "unreachable") {
    if (settled) return out(live.status, live.text, false, { located: false });
    if (liveTerminal) return out(live.status, live.status === "done" ? "" : live.text, live.status === "done", { located: false });
    return out("unknown", "", false, { located: false });
  }
  const rows = seg.rows;
  const finalOf = (runId) => rowsOfRun(rows, runId).findLast((m) => isFinalReply(m)) ?? null;
  const kRows = rowsOfRun(rows, K);
  const kFinal = finalOf(K);
  const conts = rows.filter((m) => isResumedRow(m) && m.__openclaw?.runId !== K).map((m) => m.__openclaw.runId);
  const latest = conts.length ? conts.at(-1) : null;
  const latestFinal = latest ? finalOf(latest) : null;
  // the latest continuation's text only from ITS final row (#32b: never its partial)
  const resumed = latest ? { runId: String(latest).slice(0, 100), text: latestFinal ? messageText(latestFinal) : "", textPending: !latestFinal } : null;
  const extra = { interrupted: latest !== null, resumed };
  if (settled) return { ...out(live.status, live.text, false), ...extra };
  let status;
  if (liveTerminal) status = live.status;
  else if (kFinal) status = stopClass(kFinal) === "done" && wait === "error" ? "error" : stopClass(kFinal);
  else if (wait === "ok") status = "done";
  else if (wait === "error") status = "error";
  else if (latest) status = "unknown"; // K was interrupted; the engine continued it in another run (never re-executed here)
  else if (wait === "pending") status = "queued";
  else status = live ? live.status : "unknown";
  if (kFinal) return { ...out(status, messageText(kFinal), false), ...extra, ...(TRUNCATED_STOPS.has(kFinal.stopReason) ? { truncated: true } : {}) };
  if (status === "running" || status === "queued") return { ...out(status, live?.text ?? "", false), ...extra };
  // terminal without a final row: stopped / error settle with what exists (F2b); done waits for its final row, bounded (F2a)
  if (status === "stopped" || status === "error") return { ...out(status, live?.text ?? "", false), ...extra };
  if (status === "done") {
    const lastAt = Math.max(Number(seg.userAt) || 0, ...kRows.map((m) => Number(m.timestamp) || 0));
    if (now - lastAt > TEXT_PENDING_MAX_MS) {
      const last = kRows.filter((m) => m.role === "assistant" && !isStatusNotice(m)).at(-1);
      return { ...out("done", last ? messageText(last) : "", false, { incomplete: true }), ...extra };
    }
    return { ...out("done", "", true), ...extra };
  }
  return { ...out(status, "", false), ...extra };
}

/** The first reply row of a run the ENGINE resumed after a restart (lab L5): `continuation.source === "restart"`. */
export const isResumedRow = (m) => m?.role === "assistant" && m.__openclaw?.continuation?.source === "restart";

/**
 * The answer a thread send gives for one failure, from the closed list (src/thread-keys.js DEFINITE_REFUSALS) or 502
 * outcome_unknown. Anything not recognised here is UNKNOWN: it may have reached the engine. Never `engine_unavailable`.
 */
/**
 * The gateway refusing work during its startup: UNAVAILABLE with details.reason "startup-sidecars" (chat.send), or the startup
 * wording the engine uses for other methods ("agent.wait unavailable during gateway startup", integration NEW-1; "… has not
 * completed startup inspection …"). Admission refused: nothing ran.
 */
export function isEngineStarting(err) {
  if (!err?.refused || err.code !== "UNAVAILABLE") return false;
  return err.reason === "startup-sidecars" || /\bunavailable during gateway startup\b|has not completed startup/i.test(String(err.message ?? ""));
}

export function classifySendError(err, { files = false } = {}) {
  const c = err?.code;
  if (c === "bad_params") return { status: 400, error: "bad_request" };
  // B7 (BASHT_FILES=on only; lab L2): refusals the engine gives an attachment before admitting anything. Definite, in codes the API's
  // final closed list already counts as definite (B7 integration): 400 bad_request (reason bad_request, filesReason engine_attachment)
  // and 503 not_written (reason engine_storage).
  if (files && err?.refused) {
    const msg = String(err.message ?? "");
    if (c === "INVALID_REQUEST" && /\bempty payload\b|\binvalid base64 content\b/i.test(msg)) return { status: 400, error: "bad_request", reason: FILE_SEND_REASON, filesReason: "engine_attachment" };
    if (c === "UNAVAILABLE" && /Failed to (?:save intercepted media|prepare attachments)/i.test(msg)) return { status: 503, error: "not_written", reason: "engine_storage" };
  }
  if (c === "too_large") return { status: 413, error: "too_large", reason: str(err.reason, 40) };
  if (c === "not_written") return { status: 503, error: "not_written" };
  if (c === "ack_lost" || c === "ack_timeout") return { status: 502, error: "outcome_unknown", reason: c };
  if (err?.refused) {
    const msg = String(err.message ?? "");
    if (c === "INVALID_REQUEST" && (err.reason === "chat-request-conflict" || /chat-request-conflict/.test(msg))) return { status: 409, error: "conflict" };
    if (c === "INVALID_REQUEST" && /\bis archived\b/i.test(msg)) return { status: 409, error: "archived" };
    if (c === "UNAVAILABLE" && /\bTRANSCRIPT_COLD\b/.test(`${msg} ${err.reason ?? ""}`)) return { status: 409, error: "cold" };
    if (c === "INVALID_REQUEST" && /exceeds size limit/i.test(msg)) return { status: 413, error: "too_large", reason: "engine_limit" };
    // the gateway's admission refused the send during its startup (details.reason "startup-sidecars", retryable): nothing was
    // admitted, so nothing ran (integration F1: 0 model calls). Definite; the API may let the owner try again shortly.
    if (isEngineStarting(err)) return { status: 503, error: "engine_starting", ...(err.retryAfterMs ? { retryAfterMs: err.retryAfterMs } : {}) };
    return { status: 502, error: "outcome_unknown", reason: "engine_refused" };
  }
  return { status: 502, error: "outcome_unknown", reason: "exception" };
}

/**
 * The global one-run cap (plan N1): ONE mutex around check-then-send for EVERY send path (legacy HTTP /send, thread send, resend),
 * and one check inside it:
 *   1. a legacy HTTP turn this bridge holds is running                         -> busy ("legacy")
 *   2. a send was accepted less than RECENT_ACCEPT_MS ago                       -> busy (its thread)
 *   3. ONE closed read `sessions.list SESSIONS_CAP_PARAMS` over the admin link; any active app key -> busy (its thread).
 *      The read failed, or is incomplete (totalCount above the rows, hasMore)   -> busy_unknown (fail closed)
 * cron and WhatsApp never count, as today.
 */
export function createSendGate({ link, now = Date.now, legacyRunning = () => false, recentAcceptMs = RECENT_ACCEPT_MS }) {
  let chain = Promise.resolve();
  let lastAccepted = null;
  const busy = (thread) => ({ ok: false, status: 409, error: "busy", busyThread: thread });
  const unknown = { ok: false, status: 503, error: "busy_unknown" };
  return {
    /** fn runs alone: the next send's check starts only after this one has been answered (accepted or refused). */
    exclusive(fn) { const p = chain.then(fn, fn); chain = p.catch(() => {}); return p; },
    async check() {
      if (legacyRunning()) return busy("legacy");
      if (lastAccepted && now() - lastAccepted.at < recentAcceptMs) return busy(lastAccepted.thread);
      if (!link?.isUp?.()) return unknown;
      let r;
      try { r = await link.request("sessions.list", { ...SESSIONS_CAP_PARAMS }, { timeoutMs: CAP_READ_TIMEOUT_MS }); } catch { return unknown; }
      const rows = r?.sessions;
      if (!Array.isArray(rows) || !Number.isSafeInteger(r.totalCount) || r.totalCount < 0 || r.totalCount > rows.length || r.hasMore === true) return unknown;
      for (const row of rows) { const t = threadOfKey(row?.key); if (t !== null) return busy(t); }
      return { ok: true };
    },
    noteAccepted(thread) { lastAccepted = { at: now(), thread }; },
  };
}

/** Live state of the runs this bridge started, from the write link's chat events (deltaText/final/error/aborted, lab L3). */
export function createThreadRuns({ writeLink, now = Date.now, messageText }) {
  const runs = new Map();
  writeLink?.onEvent?.((name, p) => {
    if (name !== "chat" || !p || typeof p.runId !== "string") return;
    const r = runs.get(p.runId);
    if (!r || p.sessionKey !== r.qualified) return;
    if (p.state === "status") r.phase = str(p.phase, 40);
    else if (p.state === "delta" && typeof p.deltaText === "string") { r.firstTokenAt ??= now(); r.text = p.replace === true ? p.deltaText : r.text + p.deltaText; }
    else if (p.state === "final") {
      // BUG-2: the engine may send a SECOND final for one run, an engine status notice ("↪️ Model Fallback…", "⚠️ Exec failed",
      // content parts with openclawStatusNotice). The first final reply text is kept; notices never replace it (history agrees).
      const t = p.message && !isStatusNotice(p.message) ? messageText(p.message) : "";
      // the reply final's stop reason through the SAME STOP_CLASS as history rows (Codex 8bf7bf8 :270): length/max_tokens stay
      // truncated, error/stopped classes keep their status; a notice's stop reason never counts
      const sr = t ? (p.stopReason ?? p.message?.stopReason) : undefined;
      const cls = Object.hasOwn(STOP_CLASS, sr) ? STOP_CLASS[sr] : "done";
      if (!TERMINAL.has(r.status)) { r.status = cls; r.finishedAt = now(); }
      if (t && !r.finalText) { r.text = t; r.finalText = true; r.truncated = TRUNCATED_STOPS.has(sr); } // a notice-only final leaves the text to the engine rows
    }
    else if (p.state === "aborted") { r.status = "stopped"; r.finishedAt = now(); }
    else if (p.state === "error") {
      r.status = "error"; r.finishedAt = now();
      r.errorCode = /\bis archived\b/i.test(String(p.errorMessage ?? "")) ? "archived" : p.errorKind === "rate_limit" ? "rate_limited" : null;
    }
  });
  return {
    start(runId, tid, qualified) {
      if (runs.has(runId)) return runs.get(runId);
      const r = { runId, tid, qualified, status: "running", text: "", phase: null, startedAt: now(), firstTokenAt: null, finishedAt: null, errorCode: null, steps: [], stepsAt: 0 };
      runs.set(runId, r);
      while (runs.size > MAX_LIVE_RUNS) runs.delete(runs.keys().next().value);
      return r;
    },
    get: (runId) => runs.get(runId) ?? null,
    drop: (runId) => { runs.delete(runId); },
  };
}

/** Bounded serial queues by key; an entry is removed once its last job settled (review m1). */
export function createKeyedSerial() {
  const queues = new Map();
  const run = (key, fn) => {
    const p = (queues.get(key) ?? Promise.resolve()).then(fn, fn);
    const tail = p.catch(() => {});
    queues.set(key, tail);
    tail.then(() => { if (queues.get(key) === tail) queues.delete(key); });
    return p;
  };
  run.size = () => queues.size;
  return run;
}

/**
 * The rows of ONE turn K in a history page (review/Codex): from K's user row up to (not including) the next user row. The engine's
 * restart-resume input is hidden from history (lab L5), so a later user row always starts a later turn.
 */
export function turnSegment(rows, K) {
  const at = Array.isArray(rows) ? rows.findIndex((m) => userRowRunId(m) === K) : -1;
  if (at < 0) return null;
  const rest = rows.slice(at + 1);
  const next = rest.findIndex((m) => m?.role === "user");
  return next < 0 ? rest : rest.slice(0, next);
}

/**
 * Read-only reconciliation of one clientMsgId K in one conversation (plan §4.1): pages chat.history back until a row older than
 * `since` (or the start), looking for the user row tag "<K>:user", and asks agent.wait {runId:K, timeoutMs:0}. Never sends anything.
 * `complete` is false when the history could not be read back far enough: callers must fail closed.
 */
export async function reconcile(link, qualified, K, since) {
  if (!link?.isUp?.()) return { complete: false, found: false, wait: null };
  let found = false; let complete = false; let anchor = null;
  try {
    for (let page = 0; page < RECONCILE_MAX_PAGES && !found && !complete; page++) {
      const r = await link.request("chat.history", { sessionKey: qualified, limit: RECONCILE_PAGE, ...(anchor ? { messageId: anchor } : {}) }, { timeoutMs: READ_TIMEOUT_MS });
      let rows = Array.isArray(r?.messages) ? r.messages : null;
      if (!rows) break;
      if (anchor) { const at = rows.findIndex((m) => m?.__openclaw?.id === anchor); if (at < 0) break; rows = rows.slice(0, at); }
      if (rows.some((m) => userRowRunId(m) === K)) { found = true; break; }
      const oldest = rows.find((m) => typeof m?.__openclaw?.id === "string");
      const oldestAt = Number(rows[0]?.timestamp);
      if (Number.isFinite(oldestAt) && oldestAt < since - RECONCILE_SKEW_MS) { complete = true; break; } // read back past the original send, with skew margin
      // more rows before these? an anchored page must SAY so (anchor.hasOlder); not knowing is incomplete, never "nothing older"
      const more = anchor ? (typeof r?.anchor?.hasOlder === "boolean" ? r.anchor.hasOlder : null) : r?.hasMore === true || rows.length >= RECONCILE_PAGE;
      if (more === null) break;
      // a reset boundary is not the start of the history: anchored reads stay inside one reset segment, and a reset keeps the
      // session id, so "nothing older" past a reset row is NOT proven absence. Fail closed (Codex 7fc95c5, A1).
      if (!more) { if (!rows.some(isResetRow)) complete = true; break; }
      if (!oldest || !MESSAGE_ID_RE.test(oldest.__openclaw.id)) break;
      anchor = oldest.__openclaw.id;
    }
  } catch { return { complete: false, found, wait: null }; }
  let wait = null;
  try {
    const w = await link.request("agent.wait", { runId: K, timeoutMs: 0 }, { timeoutMs: READ_TIMEOUT_MS });
    wait = str(w?.status, 20);
  } catch (err) {
    if (!err?.refused) return { complete: false, found, wait: null }; // no answer: unknown, fail closed
  }
  return { complete: found || complete, found, wait };
}

/**
 * Locate K's turn in a conversation (Codex, after a restart or a live-cache eviction): pages chat.history back with the same bounded
 * paging as reconcile until "<K>:user" is found or the start of the history is reached. Returns { found, complete, rows } where rows
 * are every row read (oldest first) when found. `complete:false` (a failed read, a page that does not say whether older rows exist,
 * the page budget spent) means "could not tell": never "this run does not exist".
 */
export async function findTurn(link, qualified, K) {
  let all = []; let anchor = null;
  try {
    for (let page = 0; page < RECONCILE_MAX_PAGES; page++) {
      const r = await link.request("chat.history", { sessionKey: qualified, limit: RECONCILE_PAGE, ...(anchor ? { messageId: anchor } : {}) }, { timeoutMs: READ_TIMEOUT_MS });
      let rows = Array.isArray(r?.messages) ? r.messages : null;
      if (!rows) return { found: false, complete: false, rows: null };
      if (anchor) { const at = rows.findIndex((m) => m?.__openclaw?.id === anchor); if (at < 0) return { found: false, complete: false, rows: null }; rows = rows.slice(0, at); }
      all = [...rows, ...all];
      if (rows.some((m) => userRowRunId(m) === K)) return { found: true, complete: true, rows: all };
      const more = anchor ? (typeof r?.anchor?.hasOlder === "boolean" ? r.anchor.hasOlder : null) : r?.hasMore === true || rows.length >= RECONCILE_PAGE;
      if (more === null) return { found: false, complete: false, rows: null };
      if (!more) return { found: false, complete: !rows.some(isResetRow), rows: null }; // a reset boundary: cannot tell (as reconcile)
      const oldest = rows.find((m) => typeof m?.__openclaw?.id === "string");
      if (!oldest || !MESSAGE_ID_RE.test(oldest.__openclaw.id)) return { found: false, complete: false, rows: null };
      anchor = oldest.__openclaw.id;
    }
  } catch { /* no answer */ }
  return { found: false, complete: false, rows: null };
}

/**
 * ctx: { router, link, writeLink, gatewayCall, now, log, boot(), gate, mapRows(key, rows), messageText, models: {mapModel, modelRef, levelIds},
 *        media: { ...mediaCtx, cache, gatewayCall } }
 */
export function registerThreadRoutes(router, ctx) {
  const { link, writeLink, gatewayCall, now = Date.now, log, gate } = ctx;
  const runs = createThreadRuns({ writeLink, now, messageText: ctx.messageText });
  // B7: runs that carried files -> their qualified key: the taint window is refreshed (+TAINT_AFTER_MS) once the run ends
  const taintRuns = new Map();
  const refreshTaint = (K) => {
    const q = taintRuns.get(K); if (!q) return;
    taintRuns.delete(K);
    Promise.resolve().then(() => ctx.files.markTainted(q, { reason: "files", untilMs: now() + TAINT_AFTER_MS }))
      .catch(() => log?.warn?.("app-bridge", "taint refresh failed"));
  };
  writeLink?.onEvent?.((name, p) => {
    if (name === "chat" && p && taintRuns.has(p.runId) && ["final", "aborted", "error"].includes(p.state)) refreshTaint(p.runId);
  });
  const sends = new Map(); // clientMsgId -> { tid, at, sessionSha256, bodySha256 }: this process only (the API holds the durable record)
  const viewSha = new Map(); // runId -> sessionSha256 PROVEN by the run view (bounded)
  const viewShaMiss = new Map(); // runId -> when the last proof attempt failed (bounded): at most one attempt per TURN_CACHE_MS
  /** sha256 of the current session id, only with positive evidence that K ran in it (see the run view); else null. Never throws. */
  async function provenSessionSha(qualified, K) {
    try {
      const s1 = await describe(qualified);
      if (!s1?.sessionId || s1.lastRunId !== K) return null;
      const f = await findTurn(link, qualified, K); // uncached: the evidence must be read now
      if (!f.found) return null;
      const s2 = await describe(qualified);
      if (s2?.sessionId !== s1.sessionId || s2.lastRunId !== K) return null;
      return sha256(String(s1.sessionId));
    } catch { return null; }
  }
  const remember = (K, rec) => { sends.set(K, rec); while (sends.size > MAX_SEND_RECORDS) sends.delete(sends.keys().next().value); };
  const reply = (res, status, error, extra = {}) => res.status(status).json({ ok: false, error, ...extra });
  const bad = (res, reason) => reply(res, 400, "bad_request", reason ? { reason } : {});
  const linkDown = (res) => reply(res, 503, link ? "link_down" : "not_available");
  // the tid exactly as it appears in the raw path: a percent-encoded tid is refused, never decoded (review m8)
  const keysOf = (req, res) => {
    const raw = String(req.path ?? "").split("/")[2];
    const k = raw === req.params.tid ? threadKeys(req.params.tid) : null;
    if (!k) bad(res, "bad_tid");
    return k;
  };
  const legacyBusy = (k) => k.tid === "legacy" && ctx.legacyResetActive?.() === true; // «محادثة جديدة» of the legacy conversation under way (m5)
  const failRead = (res, err, what) => {
    if (err?.code === "link_down") return linkDown(res);
    log?.warn?.("app-bridge", `threads ${what}: ${err?.code ?? err?.message ?? err}`);
    return reply(res, 502, "engine_unavailable");
  };

  async function describe(qualified) {
    const d = await link.request("sessions.describe", { key: qualified }, { timeoutMs: READ_TIMEOUT_MS });
    if (!d || typeof d !== "object" || !("session" in d)) throw Object.assign(new Error("describe: unexpected shape"), { code: "bad_shape" });
    const s = d.session;
    if (s !== null && (typeof s !== "object" || s.key !== qualified)) throw Object.assign(new Error("describe: unexpected session"), { code: "bad_shape" });
    return s; // null = a conversation that has never had a turn (lab L1: {session:null})
  }

  /** The shared body checks of send and resend. Returns {message, attachments, bodySha256} or answers 400/413 itself. */
  function parseBody(req, res, k) {
    const message = typeof req.body?.message === "string" ? req.body.message : "";
    const pics = parseImages(req.body?.images);
    if (pics.error) {
      if (pics.error === "image_too_large" || pics.error === "images_too_large") { reply(res, 413, "too_large", { reason: pics.error }); return null; }
      bad(res, pics.error); return null;
    }
    // B7 (BASHT_FILES=on and the files routes open): `files` = up to 3 staged file ids. With files closed the field is not read
    // (exactly as before batch 7).
    const filesOn = ctx.files?.isOpen?.() === true;
    // Review fix 4: files asked for while they are closed (flag off, store or taint unavailable, gate closed) are REFUSED, never dropped
    // for a text-only turn. A body without `files` (or with an empty one) is handled exactly as before.
    if (!filesOn && Array.isArray(req.body?.files) && req.body.files.length > 0) { reply(res, 400, "bad_request", { reason: FILE_SEND_REASON, filesReason: "files_unavailable" }); return null; }
    const fl = filesOn ? parseFileIds(req.body?.files) : { ids: [] };
    // B7 integration: a file problem is `reason: "bad_request"` (definite for the API, whose closed list is final) + the precise code
    const badFiles = (code) => reply(res, 400, "bad_request", { reason: FILE_SEND_REASON, filesReason: code });
    if (fl.error) { badFiles(fl.error); return null; }
    if ((!message.trim() && !pics.images.length && !fl.ids.length) || message.length > MAX_MESSAGE_CHARS) { bad(res, "bad_message"); return null; }
    if (commandRefusal(message)) { reply(res, 400, "command_not_allowed"); return null; }
    if (pics.images.length + fl.ids.length > MAX_TURN_ATTACHMENTS) { badFiles("too_many_attachments"); return null; }
    const attachments = pics.images.map((im, i) => ({ type: "image", mimeType: im.mime, fileName: `image-${i + 1}.${MIME_EXT[im.mime]}`, content: im.data }));
    const bodySha256 = sha256(JSON.stringify([k.tid, message, pics.images.map((im) => sha256(im.data)), ...(fl.ids.length ? [fl.ids] : [])]));
    const imageBytes = pics.images.reduce((n, im) => n + im.bytes, 0);
    return { message, attachments, bodySha256, fileIds: fl.ids, imageBytes };
  }

  /**
   * B7: the staged files of a send, read and checked INSIDE the send mutex (state, owner, expiry, sizes), then the final turn:
   * images first (unchanged), then the files as doc-<n>.<ext>; the footer lines go after the owner's words. Answers 400/413 itself.
   * Returns the body to dispatch (with `files` for the 202 and a `settle` that flips the ids to sent) or null.
   */
  function withFiles(res, body, K) {
    if (!body.fileIds?.length) return body;
    const p = ctx.files.prepare(body.fileIds, K);
    if (p.error) { reply(res, p.status, p.error, { ...(p.reason ? { reason: p.reason } : {}), ...(p.filesReason ? { filesReason: p.filesReason } : {}) }); return null; }
    const refuse = (fn) => { p.release?.(); fn(); return null; };
    // the message total: images + files by the rule of prepare (docs/BASHT_FILES.md "Message total")
    if (body.imageBytes + p.bytes > ctx.files.limits.maxTotalBytes) return refuse(() => reply(res, 413, "too_large", { reason: "files_too_large" }));
    const message = p.footer ? (body.message.trim() ? `${body.message}\n\n${p.footer}` : p.footer) : body.message;
    if (message.length > MAX_MESSAGE_CHARS) return refuse(() => bad(res, "bad_message"));
    return { ...body, message, attachments: [...body.attachments, ...p.attachments], files: p.files,
      settle: () => ctx.files.markSent(p.records, K), release: p.release };
  }

  /**
   * B7 (CONTRACT §7, lab L9): a turn that carries files is untrusted. BEFORE its chat.send the guard's taint mark is written through
   * the injected `markTainted(qualifiedKey, {reason, untilMs})` (no dependency = no-op); refreshed to end + TAINT_AFTER_MS when the run
   * ends. A mark that cannot be written refuses the send (definite: nothing was written). Returns true to go on.
   */
  async function taintBefore(res, k, K, full) {
    if (!full.files?.length || typeof ctx.files?.markTainted !== "function") return true;
    try { await ctx.files.markTainted(k.qualified, { reason: "files", untilMs: now() + TAINT_INITIAL_MS }); } catch {
      log?.warn?.("app-bridge", "thread send: taint mark failed, files not sent");
      reply(res, 503, "not_written", { reason: "taint_failed" }); return false;
    }
    taintRuns.set(K, k.qualified);
    while (taintRuns.size > MAX_SEND_RECORDS) taintRuns.delete(taintRuns.keys().next().value);
    return true;
  }

  /** chat.send once over the write link and answer with the closed contract. Must run inside gate.exclusive. */
  async function dispatch(res, k, K, body, sessionSha256, extra = {}) {
    let ack;
    // the live record exists BEFORE the write: terminal events that arrive while the ack is still awaited (or after an ack
    // timeout) are not lost (review I2). A definite refusal removes it again.
    const existed = runs.get(K) !== null;
    runs.start(K, k.tid, k.qualified);
    try {
      ack = await writeLink.chatSend({ sessionKey: k.unqualified, message: body.message, idempotencyKey: K, attachments: body.attachments });
    } catch (err) {
      const c = classifySendError(err, { files: ctx.files?.isOpen?.() === true });
      if (c.error === "outcome_unknown") { gate.noteAccepted(k.tid); body.settle?.(); } // it may be running: it counts for the one-run cap (and its files are spent)
      else if (!existed) runs.drop(K);
      log?.warn?.("app-bridge", `thread send: ${c.error}${c.reason ? ` (${c.reason})` : ""}`);
      return reply(res, c.status, c.error, { ...(c.reason ? { reason: c.reason } : {}), ...(c.filesReason ? { filesReason: c.filesReason } : {}),
        ...(c.retryAfterMs ? { retryAfterMs: c.retryAfterMs } : {}) });
    }
    body.settle?.(); // B7: acknowledged: its files are sent (never offered for another turn)
    try {
      const status = ["started", "in_flight", "ok"].includes(ack?.status) ? ack.status : null;
      // BUG-1: "ok" = this id already ran to completion earlier (a repeat after a restart): nothing runs now, no final will come
      if (status === "ok") { const r = runs.get(K); if (r && r.status === "running") { r.status = "done"; r.finishedAt = now(); } }
      let sha = sessionSha256;
      // BUG-5: a new conversation's session appears shortly AFTER the ack: describe again, bounded (≤ ~1 s in all)
      for (const wait of sha ? [] : SESSION_RETRY_MS) {
        try { const s = await describe(k.qualified); if (s?.sessionId) { sha = sha256(s.sessionId); break; } } catch { /* try again */ }
        await sleepMs(wait);
      }
      remember(K, { tid: k.tid, at: sends.get(K)?.at ?? now(), sessionSha256: sha, bodySha256: body.bodySha256 });
      gate.noteAccepted(k.tid); // the accept window starts at the answer (after any session read), never earlier
      if (!status) return reply(res, 502, "outcome_unknown", { reason: "unexpected_ack" });
      return res.status(202).json({ ok: true, runId: K, thread: k.tid, ack: status, boot: ctx.boot(), sessionSha256: sha, ...(body.files ? { files: body.files } : {}), ...extra });
    } catch {
      return reply(res, 502, "outcome_unknown", { reason: "exception" }); // written and acknowledged, but the answer could not be built
    }
  }

  // POST /threads/search {q, tids[], include?}. Without `include` (or an empty one) this is the B4 route exactly: batches of 100,
  // limit 20, early stop. With `include` (feature "search.scope.v2", B6) the owner's direct WhatsApp chat and/or the main session are
  // searched too: their keys are built HERE (ctx.searchScope, the legacy readableKeys() policy), never taken from the caller, and
  // every result must name a key of the exact allowed set built for THIS request, or it is dropped silently.
  const searchTimes = { v1: [], v2: [] }; // separate windows: the extended body must not eat the old body's 30 a minute
  const searchDeadlineMs = ctx.searchDeadlineMs ?? SEARCH_DEADLINE_MS;
  router.post("/threads/search", async (req, res) => {
    const q = typeof req.body?.q === "string" ? req.body.q.replace(/[\u0000-\u001f\u007f]/g, " ").trim() : "";
    const include = req.body?.include;
    const scoped = include !== undefined && include !== null && !(Array.isArray(include) && include.length === 0);
    let sources = [];
    if (scoped) {
      if (!Array.isArray(include) || include.length > 4 || !include.every((s) => SEARCH_SOURCES.includes(s))) return bad(res, "bad_include");
      sources = [...new Set(include)];
    }
    const tids = scoped && (req.body?.tids === undefined || req.body?.tids === null) ? [] : req.body?.tids;
    if (!q || q.length > 200 || !Array.isArray(tids) || tids.length > MAX_SEARCH_TIDS || (!tids.length && !scoped)) return bad(res);
    const keys = [];
    for (const t of tids) { const k = threadKeys(t); if (!k) return bad(res, "bad_tid"); if (!keys.some((x) => x.tid === k.tid)) keys.push(k); }
    if (!gatewayCall) return reply(res, 503, "not_available");
    const t0 = now();
    const lane = scoped ? "v2" : "v1";
    searchTimes[lane] = searchTimes[lane].filter((s) => t0 - s < 60_000);
    if (searchTimes[lane].length >= (scoped ? SEARCH_PER_MINUTE_V2 : SEARCH_PER_MINUTE)) return reply(res, 429, "rate_limited");
    searchTimes[lane].push(t0);
    const expired = () => scoped && now() - t0 >= searchDeadlineMs;
    const limit = scoped ? SEARCH_LIMIT_V2 : SEARCH_LIMIT;
    const batchSize = scoped ? SEARCH_BATCH_V2 : SEARCH_BATCH;
    try {
      // the allowed set: key -> { source, tid }. Owner-side keys first (few, and the ones a person looks for), then the app threads.
      const allowed = new Map();
      let indexing = false; let cut = false;
      if (scoped) {
        const scope = await ctx.searchScope?.({ whatsapp: sources.includes("whatsapp_owner"), main: sources.includes("main"), expired });
        if (scope?.partial === true) cut = true; // the session list was not read to its end: the answer is never claimed complete
        const add = (key, source) => { if (typeof key === "string" && key && !allowed.has(key)) allowed.set(key, { source, tid: null }); };
        if (sources.includes("whatsapp_owner")) for (const key of Array.isArray(scope?.whatsapp) ? scope.whatsapp : []) add(key, "whatsapp_owner");
        if (sources.includes("main") && scope?.main) add(scope.main, "main");
      }
      for (const k of keys) if (!allowed.has(k.qualified)) allowed.set(k.qualified, { source: "app", tid: k.tid });
      const all = [...allowed.keys()];
      if (!all.length) return res.json({ ok: true, results: [], truncated: cut }); // an incomplete session list with nothing found is never a definitive "no matches"
      const results = [];
      let i = 0;
      for (; i < all.length && (scoped || results.length < limit); i += batchSize) {
        if (i > 0 && expired()) { cut = true; break; } // out of time: what was gathered so far, flagged truncated (never unscoped)
        const batch = all.slice(i, i + batchSize);
        let r;
        try { r = await gatewayCall("sessions.search", { query: q, sessionKeys: batch, limit }); } catch (err) {
          if (!scoped || i === 0) throw err; // nothing could be read: the usual error; a later batch failing keeps what was gathered
          log?.warn?.("app-bridge", `threads search: batch failed (${err?.code ?? "error"}), partial answer`);
          cut = true; break;
        }
        if (r?.indexing === true) indexing = true;
        const rows = Array.isArray(r?.results) ? r.results : [];
        if (scoped && rows.length >= limit) cut = true; // this call may have had more to give
        const inBatch = new Set(batch);
        for (const x of rows) {
          const hit = typeof x?.sessionKey === "string" && inBatch.has(x.sessionKey) ? allowed.get(x.sessionKey) : undefined;
          if (!hit || (x.role !== "user" && x.role !== "assistant") || !MESSAGE_ID_RE.test(String(x.messageId))) continue;
          const snippet = safeSearchSnippet(x.snippet, ctx.cleanSnippet);
          if (!snippet) continue;
          const row = { tid: hit.tid, messageId: x.messageId, role: x.role, at: Number(x.timestamp) || 0, snippet };
          results.push(scoped ? { source: hit.source, ...row } : row);
        }
      }
      // scoped: newest first across all sources (the sort is stable: equal times keep the owner-side-first order)
      if (scoped) results.sort((a, b) => b.at - a.at);
      const truncated = scoped ? results.length > limit || cut || i < all.length : i < all.length;
      res.json({ ok: true, results: results.slice(0, limit), truncated, ...(indexing ? { indexing: true } : {}) });
    } catch (err) {
      if (err?.refused) return reply(res, 400, "rejected");
      failRead(res, err, "search");
    }
  });

  router.get("/threads/:tid/history", async (req, res) => {
    const k = keysOf(req, res); if (!k) return;
    const limit = Math.min(Math.max(intOr(req.query.limit, 50), 1), HISTORY_MAX_LIMIT);
    const before = req.query.before === undefined ? null : String(req.query.before);
    const around = req.query.around === undefined ? null : String(req.query.around);
    if (around !== null && before !== null) return bad(res, "around_and_before"); // one anchor at a time
    const legacyPaging = k.tid === "legacy" && ctx.legacyHistory; // the legacy conversation crosses its resets (Codex f0b6276)
    if (before !== null && !(legacyPaging ? LEGACY_CURSOR_RE : MESSAGE_ID_RE).test(before)) return bad(res, "bad_cursor");
    if (around !== null && !MESSAGE_ID_RE.test(around)) return bad(res, "bad_cursor"); // a plain message id (no reset-ledger cursor)
    if (!link?.isUp?.()) return linkDown(res);
    try {
      if (around !== null) return res.json(await aroundWindow(k, around, Math.min(Math.max(intOr(req.query.limit, AROUND_DEFAULT_LIMIT), AROUND_MIN_LIMIT), HISTORY_MAX_LIMIT), legacyPaging));
      if (legacyPaging && before !== null) {
        // the legacy /history?before= translation, unchanged: the reset-ledger cursor ("<resetId>" | "<messageId>.<resetId>" | id)
        // and anchoredPage(), which continues into the conversation before the previous reset this bridge made
        const p = await ctx.legacyHistory.page(before);
        return res.json({ ok: true, thread: k.tid, messages: ctx.mapRows(k.qualified, p.messages), earlier: p.earlier, found: p.found });
      }
      // an anchored window spans both sides of the anchor: ask for 2*limit+1, never above the link's own cap (review I1)
      const r = await link.request("chat.history", { sessionKey: k.qualified, limit: before ? Math.min(2 * limit + 1, CHAT_HISTORY_MAX) : limit, ...(before ? { messageId: before } : {}) },
        { timeoutMs: READ_TIMEOUT_MS });
      let rows = Array.isArray(r?.messages) ? r.messages : [];
      let found = true;
      if (before) { const at = rows.findIndex((m) => m?.__openclaw?.id === before); found = at >= 0; rows = found ? rows.slice(Math.max(0, at - limit), at) : []; }
      const messages = ctx.mapRows(k.qualified, rows);
      const oldest = rows.find((m) => typeof m?.__openclaw?.id === "string" && MESSAGE_ID_RE.test(m.__openclaw.id))?.__openclaw.id ?? null;
      const more = before ? r?.anchor?.hasOlder === true || rows.length >= limit : r?.hasMore === true || rows.length >= limit;
      // after a reset the engine's default view starts at the reset row: the cursor into the conversation before it is the
      // reset's id, exactly as legacy /history gives it (only for a reset this bridge recorded)
      const earlier = more && oldest ? oldest : legacyPaging && !before ? ctx.legacyHistory.earlierOf(rows) : null;
      res.json({ ok: true, thread: k.tid, messages, earlier, found });
    } catch (err) { failRead(res, err, "history"); }
  });

  /**
   * B6 (history.around.v1): up to `n` rows centred on message `id` (n/2 before, n/2 after) from ONE anchored chat.history read, so a
   * search hit in the old part of a conversation opens at its message in one request. The same row mapping as paging back.
   *   earlier  id of the oldest row of the window when older rows exist (pass it as `before`), else null
   *   later    id of the newest row of the window when newer rows exist (pass it as `around`: the window it returns overlaps by one
   *            row and the caller drops repeats by id), null at the newest end
   *   found    false (and no rows) when the id is not a row of this conversation
   * The engine says whether the window starts/ends at the transcript's edge (anchor.hasOlder / anchor.hasNewer); an older engine
   * that does not is read conservatively: more rows on a side exist when the read had at least a page's worth on that side.
   * The legacy conversation reuses anchoredPage() (reset-aware, a fixed window).
   */
  async function aroundWindow(k, id, n, legacyPaging) {
    if (legacyPaging && ctx.legacyHistory.around) {
      const p = await ctx.legacyHistory.around(id);
      return { ok: true, thread: k.tid, messages: ctx.mapRows(k.qualified, p.messages), earlier: p.earlier, later: p.later ?? null, found: p.found };
    }
    const r = await link.request("chat.history", { sessionKey: k.qualified, limit: Math.min(2 * n + 1, CHAT_HISTORY_MAX), messageId: id }, { timeoutMs: READ_TIMEOUT_MS });
    const raw = Array.isArray(r?.messages) ? r.messages : [];
    const at = raw.findIndex((m) => m?.__openclaw?.id === id);
    if (at < 0) return { ok: true, thread: k.tid, messages: [], earlier: null, later: null, found: false };
    const nBefore = Math.floor(n / 2); const nAfter = n - 1 - nBefore;
    const from = Math.max(0, at - nBefore); const to = Math.min(raw.length, at + nAfter + 1);
    const rows = raw.slice(from, to);
    const ids = rows.map((m) => m?.__openclaw?.id).filter((x) => typeof x === "string" && MESSAGE_ID_RE.test(x));
    const olderLeft = typeof r?.anchor?.hasOlder === "boolean" ? r.anchor.hasOlder : at >= Math.max(nBefore, 1);
    const newerLeft = typeof r?.anchor?.hasNewer === "boolean" ? r.anchor.hasNewer : raw.length - 1 - at >= Math.max(nAfter, 1);
    // trimmed rows are rows too: the engine's own edge flags only speak for what it did NOT send
    const earlier = (from > 0 || olderLeft) && ids.length ? ids[0] : null;
    const later = (to < raw.length || newerLeft) && ids.length ? ids.at(-1) : null;
    return { ok: true, thread: k.tid, messages: ctx.mapRows(k.qualified, rows), earlier, later, found: true };
  }

  const findMessage = async (key, messageId) => {
    const r = await link.request("chat.history", { sessionKey: key, messageId, limit: 1 }, { timeoutMs: READ_TIMEOUT_MS });
    return (Array.isArray(r?.messages) ? r.messages : []).find((m) => m?.__openclaw?.id === messageId) ?? null;
  };
  const media = mediaHandler({ ...ctx.media, readable: () => true, findMessage }, (req) => threadKeys(req.params.tid)?.qualified);
  router.get("/threads/:tid/media", async (req, res) => {
    const k = keysOf(req, res); if (!k) return undefined;
    if (!link?.isUp?.()) return linkDown(res);
    // B7 (files open, an outbox dependency injected): an outgoing file named by a marker of that message is served from the outbox
    if (ctx.outboxMedia && (await ctx.outboxMedia(req, res, k.qualified, findMessage))) return undefined;
    return media(req, res);
  });

  router.post("/threads/:tid/send", async (req, res) => {
    const k = keysOf(req, res); if (!k) return;
    const K = req.body?.clientMsgId;
    if (!isClientMsgId(K)) return bad(res, "bad_client_msg_id");
    const body = parseBody(req, res, k); if (!body) return;
    // the normal send path NEVER calls the engine again for an id it has seen (the API turns a repeat into a status read)
    if (sends.has(K)) return reply(res, 409, ALREADY_SENT);
    await gate.exclusive(async () => {
      const c = await gate.check();
      if (!c.ok) return reply(res, c.status, c.error, c.busyThread ? { busyThread: c.busyThread } : {});
      if (legacyBusy(k)) return reply(res, 409, "busy", { busyThread: "legacy" });
      // after a bridge restart the in-memory record is gone: ask the ENGINE whether this id already ran (in any conversation, m3)
      let w;
      try { w = await link.request("agent.wait", { runId: K, timeoutMs: 0 }, { timeoutMs: PRECHECK_TIMEOUT_MS }); } catch (err) {
        // NEW-1: the engine is still starting: the same definite refusal as a chat.send during startup, and NO "blocked" alarm
        if (isEngineStarting(err)) return reply(res, 503, "engine_starting", err.retryAfterMs ? { retryAfterMs: err.retryAfterMs } : {});
        // N2: an engine REFUSAL of this call (unknown method, missing scope, bad params) would block every thread send: reported
        // distinctly (and logged loudly) so it is seen at once; no answer at all is the ordinary precheck_failed. Both: nothing sent.
        if (err?.refused || err?.code === "not_allowed" || err?.code === "bad_params") {
          log?.warn?.("app-bridge", `thread send pre-check refused by the engine (${err?.code ?? "?"}): every thread send is blocked until this is fixed`);
          return reply(res, 503, "not_written", { reason: "precheck_refused" });
        }
        return reply(res, 503, "not_written", { reason: "precheck_failed" });
      }
      if (w?.status === "ok" || w?.status === "error") return reply(res, 409, ALREADY_SENT);
      let s;
      try { s = await describe(k.qualified); } catch { return reply(res, 503, "not_written", { reason: "precheck_failed" }); }
      if (s?.archived === true) return reply(res, 409, "archived");
      const sessionSha256 = s?.sessionId ? sha256(s.sessionId) : null;
      const full = withFiles(res, body, K); if (!full) return undefined;
      try {
        if (!(await taintBefore(res, k, K, full))) return undefined;
        remember(K, { tid: k.tid, at: now(), sessionSha256, bodySha256: body.bodySha256 });
        return await dispatch(res, k, K, full, sessionSha256);
      } finally { full.release?.(); }
    });
  });

  router.get("/threads/:tid/sends/:clientMsgId", async (req, res) => {
    const k = keysOf(req, res); if (!k) return;
    const K = req.params.clientMsgId;
    if (!isClientMsgId(K)) return bad(res, "bad_client_msg_id");
    const since = intOr(req.query.since, NaN);
    if (!Number.isSafeInteger(since) || since < 0) return bad(res, "bad_since");
    const r = await reconcile(link, k.qualified, K, since);
    // agent.wait is global to the engine: its answer is reported only for a run found in THIS conversation (review m2)
    res.json({ ok: true, thread: k.tid, runId: K, found: r.found, complete: r.complete, wait: r.found ? r.wait : null, boot: ctx.boot() });
  });

  router.post("/threads/:tid/sends/:clientMsgId/resend", async (req, res) => {
    const k = keysOf(req, res); if (!k) return;
    const K = req.params.clientMsgId;
    if (!isClientMsgId(K)) return bad(res, "bad_client_msg_id");
    const body = parseBody(req, res, k); if (!body) return;
    const notAllowed = (reason) => reply(res, 409, "resend_not_allowed", { reason });
    const originalAt = req.body?.originalAt;
    const expected = req.body?.sessionSha256;
    const previous = req.body?.previousRefusal;
    if (!Number.isSafeInteger(originalAt) || originalAt <= 0) return bad(res, "bad_original_at");
    if (expected !== null && !(typeof expected === "string" && SHA256_RE.test(expected))) return bad(res, "bad_session");
    if (previous !== undefined && previous !== null && typeof previous !== "string") return bad(res, "bad_refusal");
    if (typeof previous === "string" && NEVER_RESEND.includes(previous)) return notAllowed("refusal_final");
    const rec = sends.get(K);
    if (rec && rec.tid !== k.tid) return notAllowed("other_thread");
    if (rec && rec.bodySha256 !== body.bodySha256) return reply(res, 409, "conflict");
    const at = Math.min(originalAt, rec?.at ?? originalAt);
    if (now() - at > RESEND_WINDOW_MS || originalAt > now() + 60_000) return notAllowed("window");
    await gate.exclusive(async () => {
      const c = await gate.check();
      if (!c.ok) return reply(res, c.status, c.error, c.busyThread ? { busyThread: c.busyThread } : {});
      if (legacyBusy(k)) return reply(res, 409, "busy", { busyThread: "legacy" });
      let s;
      try { s = await describe(k.qualified); } catch { return notAllowed("precheck_failed"); }
      if (s?.archived === true) return reply(res, 409, "archived");
      // the bridge's OWN comparison (lab L10: the chat.send sessionId param does not guard): same engine session as at the original send
      const current = s?.sessionId ? sha256(s.sessionId) : null;
      const want = rec ? rec.sessionSha256 : expected;
      // BUG-5: no session was known at the original send (a new conversation) and one exists now. Either the original created it
      // (then "<K>:user" is in it: already_received) or it cannot be told apart from a replaced session: refused (session_changed).
      const createdSince = want === null && current !== null;
      if (current !== want && !createdSince) return notAllowed("session_changed");
      const r = await reconcile(link, k.qualified, K, at);
      if (!r.complete) return notAllowed("reconcile_incomplete");
      if (r.found || r.wait === "ok" || r.wait === "error") return notAllowed("already_received");
      if (createdSince) return notAllowed("session_changed");
      const full = withFiles(res, body, K); if (!full) return undefined;
      try {
        if (!(await taintBefore(res, k, K, full))) return undefined;
        return await dispatch(res, k, K, full, current, { resent: true });
      } finally { full.release?.(); }
    });
  });

  router.get("/threads/:tid/runs/:runId", async (req, res) => {
    const k = keysOf(req, res); if (!k) return;
    const K = req.params.runId;
    if (!isClientMsgId(K)) return bad(res, "bad_run_id");
    const live = runs.get(K);
    if (live && live.tid !== k.tid) return reply(res, 404, "not_found");
    if (!link?.isUp?.() && !live) return linkDown(res);
    // Engine reads: agent.wait FIRST (a run ending between the reads still has its row in the page), then the newest history
    // page; a "running" record at most every 1.5 s, anything else on every poll. A settled record (final reply event received)
    // needs neither paging nor the engine's verdict.
    // settled = a terminal final reply text AND nothing in the last decided view still pending (its textPending or the resumed
    // reply's): a pending part keeps being refreshed with the bounded reads below (Codex 8bf7bf8 :649)
    const pendingView = (v) => !!v && (v.textPending === true || v.resumed?.textPending === true);
    const settled = live?.finalText === true && TERMINAL.has(live.status) && !pendingView(live.lastOutcome);
    let rows = null; let wait = null; let read = false;
    if (link?.isUp?.() && !settled && (!live || live.status !== "running" || now() - live.stepsAt >= 1500)) {
      read = true;
      try { wait = str((await link.request("agent.wait", { runId: K, timeoutMs: 0 }, { timeoutMs: READ_TIMEOUT_MS }))?.status, 20); } catch { wait = null; }
      try {
        const h = await link.request("chat.history", { sessionKey: k.qualified, limit: 50 }, { timeoutMs: READ_TIMEOUT_MS });
        rows = Array.isArray(h?.messages) ? h.messages : [];
        if (live) live.stepsAt = now();
      } catch { rows = null; }
    }
    if (!live && rows === null) return reply(res, 502, "engine_unavailable"); // could not read at all: never "no such run"
    // locate K's user-turn segment: the newest page, else the bounded paging (cached 5 s) — whenever the run is not settled,
    // cached or not, whatever agent.wait said
    const segmentOf = (all) => { const r = turnSegment(all, K); return r ? { state: "found", rows: r, userAt: Number(all.find((m) => userRowRunId(m) === K)?.timestamp) || 0 } : null; };
    let seg = null;
    let o;
    const liveView = live ? { status: live.status, text: live.text, finalText: live.finalText === true, startedAt: live.startedAt, truncated: live.truncated === true } : null;
    if (settled && live.lastOutcome && TERMINAL.has(live.lastOutcome.status)) {
      // a record settled by recovering its reply from the engine keeps the FULL decided view (truncated, incomplete,
      // interrupted, resumed, located), not only status + text (Codex 5170072)
      o = { ...live.lastOutcome, status: live.status, text: live.text, textPending: false };
    } else if (!read && live && live.lastOutcome && !settled) {
      // NEW-4: between engine reads (the 1.5 s throttle) the LAST DECIDED outcome stands (interrupted, resumed, unknown…); only a
      // still-running answer follows the live stream. It never regresses to the raw live fields.
      o = live.lastOutcome.status === "running" ? { ...live.lastOutcome, text: live.text } : live.lastOutcome;
    } else {
      if (rows) seg = segmentOf(rows);
      if (!seg) {
        if (!read) seg = { state: "absent" }; // settled, or a first poll inside the throttle: the live state decides
        else if (rows === null) seg = { state: "unreachable" }; // the newest page could not be read: never "absent" (#47)
        else {
          const f = await findTurnCached(k.qualified, K);
          seg = f.found ? segmentOf(f.rows) : f.complete ? { state: "absent" } : { state: "unreachable" };
        }
      }
      o = runOutcome({ live: liveView, wait, seg, K, messageText: ctx.messageText, now: now() });
    }
    if (TERMINAL.has(o.status) && taintRuns.has(K)) refreshTaint(K); // B7: the run ended (seen by a read, not an event)
    if (o.notFound) return reply(res, 404, "not_found"); // m2: an uncached run is reported only when K's user row is in THIS conversation
    if (live) {
      live.lastOutcome = o;
      if (seg?.state === "found" && live.status === "running") live.steps = stepsFrom(seg.rows, 0);
      // persist only what the engine settled: a terminal status, and the final row's text (never "unknown", never a preamble)
      if (TERMINAL.has(o.status) && !TERMINAL.has(live.status)) { live.status = o.status; live.finishedAt = now(); }
      if (TERMINAL.has(o.status) && !o.textPending && !o.incomplete && !live.finalText && o.text) { live.text = o.text; live.finalText = true; }
    }
    const steps = live ? live.steps : seg?.state === "found" ? stepsFrom(seg.rows, 0) : [];
    // engine follow-up (a): the session this run belongs to, so the API can store it when the first send's 202 carried null (the
    // new session appeared after the ack). Known from the send, else PROVEN once the run is terminal (Codex P2 on e3b4f55: a settled
    // live run is "located" without any row read, and a replaced session must never lend its hash to an older run):
    //   1. describe: the conversation's CURRENT entry names K as its last run (lastRunId === K) and has a sessionId;
    //   2. a fresh history read (not a cached one) of that conversation holds K's own user row;
    //   3. describe again: the same sessionId and still lastRunId === K (no replacement during the read).
    // Anything short of that leaves null (the resend check then fails closed). A miss is retried at most every 5 s per run.
    let sessionSha256 = sends.get(K)?.sessionSha256 ?? viewSha.get(K) ?? null;
    if (!sessionSha256 && TERMINAL.has(o.status) && link?.isUp?.() && !(now() - (viewShaMiss.get(K) ?? -Infinity) < TURN_CACHE_MS)) {
      sessionSha256 = await provenSessionSha(k.qualified, K);
      if (sessionSha256) {
        const rec = sends.get(K); if (rec) rec.sessionSha256 = sessionSha256;
        viewSha.set(K, sessionSha256); while (viewSha.size > 500) viewSha.delete(viewSha.keys().next().value);
        viewShaMiss.delete(K);
      } else { viewShaMiss.set(K, now()); while (viewShaMiss.size > 500) viewShaMiss.delete(viewShaMiss.keys().next().value); }
    }
    res.json({ ok: true, runId: K, thread: k.tid, status: o.status, text: ctx.cleanLiveText(o.text, { streaming: o.status === "running" }), phase: live?.phase ?? null, sessionSha256,
      steps, startedAt: live?.startedAt ?? null, finishedAt: live?.finishedAt ?? null,
      ...(live?.errorCode ? { errorCode: live.errorCode } : {}),
      // the engine continued this turn in a NEW run after a restart (lab L5): shown as what it is, never re-executed by the bridge
      // the resumed reply's text gets EXACTLY the reply's sanitising (MEDIA: lines, [media attached: …] markers; Codex 8bf7bf8 :679)
      interrupted: o.interrupted, resumed: o.resumed ? { ...o.resumed, text: ctx.cleanLiveText(o.resumed.text, { streaming: false }) } : null, ...(o.textPending ? { textPending: true } : {}), ...(o.located ? {} : { located: false }),
      ...(o.truncated ? { truncated: true } : {}), ...(o.incomplete ? { incomplete: true } : {}), boot: ctx.boot() });
  });

  router.post("/threads/:tid/runs/:runId/abort", async (req, res) => {
    const k = keysOf(req, res); if (!k) return;
    const K = req.params.runId;
    if (!isClientMsgId(K)) return bad(res, "bad_run_id");
    try {
      const r = await writeLink.chatAbort({ sessionKey: k.unqualified, runId: K });
      res.json({ ok: true, aborted: r?.aborted === true });
    } catch (err) {
      if (err?.refused) return reply(res, 400, "rejected");
      const c = classifySendError(err);
      reply(res, c.status, c.error, c.reason ? { reason: c.reason } : {});
    }
  });

  // ---- per-conversation settings: one write at a time per key; a change while a run is active is refused (it would be overwritten) ----
  // N3: one poll of an id the bridge holds no record of may page back up to RECONCILE_MAX_PAGES (10 × 200 rows); the result is kept
  // for TURN_CACHE_MS per (conversation, K) so repeated or concurrent polls cost 2 link reads (agent.wait + one history page)
  const turnCache = new Map();
  async function findTurnCached(qualified, K) {
    const key = `${qualified}|${K}`; const hit = turnCache.get(key);
    if (hit && now() - hit.at < TURN_CACHE_MS) return hit.result;
    const result = await findTurn(link, qualified, K);
    turnCache.delete(key); turnCache.set(key, { at: now(), result });
    while (turnCache.size > 100) turnCache.delete(turnCache.keys().next().value);
    return result;
  }
  const keyed = createKeyedSerial();
  // m5: the legacy conversation's settings share the legacy routes' ONE queue (which also forgets the legacy describe cache)
  const serialFor = (k, fn) => (k.tid === "legacy" && ctx.legacySerial ? ctx.legacySerial(fn) : keyed(k.qualified, fn));
  const needCall = (res) => { if (gatewayCall && link) return false; reply(res, 503, "not_available"); return true; };
  async function modelsFor(qualified) {
    const r = await gatewayCall("models.list", { agentId: "main", sessionKey: qualified, view: "default", includeDetails: true });
    if (!Array.isArray(r?.models)) throw new Error("models.list: no models array");
    const seen = new Set();
    return r.models.map(ctx.models.mapModel).filter((m) => m && !seen.has(m.id) && seen.add(m.id));
  }
  const settingsView = (k, s) => ({
    ok: true, thread: k.tid, started: s !== null,
    model: s ? { id: ctx.models.modelRef(s.modelProvider, s.model), source: s.modelOverrideSource === "user" ? "override" : s.modelOverrideSource === "auto" ? "fallback" : "default" }
      : { id: null, source: "default" },
    thinking: s ? { level: str(s.thinkingLevel, 40), default: str(s.thinkingDefault, 40), levels: ctx.models.levelIds(s.thinkingLevels) } : { level: null, default: null, levels: [] },
    fast: s ? { enabled: typeof s.effectiveFastMode === "boolean" ? s.effectiveFastMode : null, source: str(s.effectiveFastModeSource, 40) } : { enabled: null, source: null },
    archived: s?.archived === true,
  });
  for (const what of ["model", "thinking", "fast"]) {
    router.get(`/threads/:tid/${what}`, async (req, res) => {
      const k = keysOf(req, res); if (!k) return;
      if (needCall(res)) return;
      try { res.json(settingsView(k, await describe(k.qualified))); } catch (err) { failRead(res, err, what); }
    });
  }
  router.post("/threads/:tid/model", (req, res) => {
    const k = keysOf(req, res); if (!k) return undefined;
    if (needCall(res)) return undefined;
    const want = typeof req.body?.model === "string" ? req.body.model.trim() : "";
    if (!want || want.length > 200) return bad(res);
    return serialFor(k, async () => {
      try {
        const s = await describe(k.qualified);
        if (s === null) return reply(res, 409, "not_started"); // a new conversation runs on the default model until its first turn
        if (s.hasActiveRun === true) return reply(res, 409, "busy");
        if (want !== "default") {
          const row = (await modelsFor(k.qualified)).find((m) => m.id === want);
          if (!row) return bad(res, "unknown_model");
          if (!row.available) return bad(res, "model_unavailable"); // m6: as the legacy route
          if (!row.selectable) return bad(res, "model_not_selectable");
        }
        await gatewayCall("sessions.patch", { key: k.qualified, model: want === "default" ? null : want });
        res.json(settingsView(k, await describe(k.qualified)));
      } catch (err) { if (err?.refused) return reply(res, 400, "rejected"); failRead(res, err, "model patch"); }
      return undefined;
    });
  });
  router.post("/threads/:tid/thinking", (req, res) => {
    const k = keysOf(req, res); if (!k) return undefined;
    if (needCall(res)) return undefined;
    const level = typeof req.body?.level === "string" ? req.body.level.trim() : "";
    if (!level || level.length > 40) return bad(res);
    return serialFor(k, async () => {
      try {
        const s = await describe(k.qualified);
        if (s === null) return reply(res, 409, "not_started");
        if (s.hasActiveRun === true) return reply(res, 409, "busy");
        if (level !== "default" && !ctx.models.levelIds(s.thinkingLevels).includes(level)) return bad(res, "unsupported_level");
        await gatewayCall("sessions.patch", { key: k.qualified, thinkingLevel: level === "default" ? null : level });
        res.json({ ok: true, thread: k.tid, thinking: { level: level === "default" ? null : level } });
      } catch (err) { if (err?.refused) return reply(res, 400, "rejected"); failRead(res, err, "thinking patch"); }
      return undefined;
    });
  });

  const FAST = { on: true, off: false, default: null };
  router.post("/threads/:tid/fast", (req, res) => {
    const k = keysOf(req, res); if (!k) return undefined;
    if (needCall(res)) return undefined;
    const mode = typeof req.body?.mode === "string" ? req.body.mode.trim() : "";
    if (!Object.hasOwn(FAST, mode)) return bad(res);
    return serialFor(k, async () => {
      try {
        const s = await describe(k.qualified);
        if (s === null) return reply(res, 409, "not_started");
        if (s.hasActiveRun === true) return reply(res, 409, "busy");
        if (mode === "on") {
          const row = (await modelsFor(k.qualified)).find((m) => m.id === ctx.models.modelRef(s.modelProvider, s.model));
          if (!row?.supportsFastMode) return bad(res, "fast_mode_unsupported");
        }
        await gatewayCall("sessions.patch", { key: k.qualified, fastMode: FAST[mode] });
        res.json({ ok: true, thread: k.tid, fast: { mode } });
      } catch (err) { if (err?.refused) return reply(res, 400, "rejected"); failRead(res, err, "fast patch"); }
      return undefined;
    });
  });

  // GET /threads/state?tids=a,b,…: engine-side state of up to 100 conversations the API names (archived, active run, last activity).
  // Read over the link with sessions.describe (it answers for archived keys too, lab E7); a conversation that cannot be read is
  // `unknown`, never "not archived".
  router.get("/threads/state", async (req, res) => {
    const raw = typeof req.query.tids === "string" ? req.query.tids.split(",") : [];
    if (!raw.length || raw.length > 100) return bad(res);
    const keys = [];
    for (const t of raw) { const k = threadKeys(t); if (!k) return bad(res, "bad_tid"); if (!keys.some((x) => x.tid === k.tid)) keys.push(k); }
    if (!link?.isUp?.()) return linkDown(res);
    const out = {};
    for (let i = 0; i < keys.length; i += 5) {
      await Promise.all(keys.slice(i, i + 5).map(async (k) => {
        try {
          const s = await describe(k.qualified);
          out[k.tid] = s === null ? { exists: false } : { exists: true, archived: s.archived === true, archiveReason: str(s.archiveReason, 40),
            lastActivityAt: Number.isSafeInteger(s.lastActivityAt) ? s.lastActivityAt : null, hasActiveRun: s.hasActiveRun === true };
        } catch { out[k.tid] = { unknown: true }; }
      }));
    }
    res.json({ ok: true, threads: out });
  });

  router.post("/threads/:tid/restore", (req, res) => {
    const k = keysOf(req, res); if (!k) return undefined;
    if (needCall(res)) return undefined;
    return serialFor(k, async () => {
      try {
        const s = await describe(k.qualified);
        if (s === null) return reply(res, 404, "not_found");
        if (s.archived !== true) return res.json({ ok: true, thread: k.tid, restored: false });
        // restore needs expectedSessionId (lab P3); a session replaced meanwhile is refused by the gateway (session-changed)
        await gatewayCall("sessions.patch", { key: k.qualified, archived: false, expectedSessionId: String(s.sessionId ?? "") });
        res.json({ ok: true, thread: k.tid, restored: true });
      } catch (err) { if (err?.refused) return reply(res, 409, "rejected"); failRead(res, err, "restore"); }
      return undefined;
    });
  });

  return { runs, sends, definiteRefusals: DEFINITE_REFUSALS, parseTid, keyed };
}
