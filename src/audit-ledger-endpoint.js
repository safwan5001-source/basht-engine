// BASHT HQ audit-ledger proxy: a NARROW, internal, read-only endpoint through which the separate broker service (Railway service
// `basht-broker`) reads this wrapper's OWN gateway audit ledger for its attestation correlation (broker/hq/lib/hq-attestation.mjs
// createAuditCorrelator, BROKER_HQ_AUDIT_CORRELATION=activity|activity+inspect).
//
// Why here: the broker must ask the gateway "is there a live tool_action of this agent/run/toolCallId?" (`audit.activity.list`,
// optionally `audit.run.inspect`, both operator.read). The broker holds no gateway token or device identity and must not get one.
// The wrapper already holds ONE authenticated loopback link to its gateway (src/gateway-link.js); this endpoint forwards exactly
// those two reads over it and nothing else.
//
// OFF unless BASHT_AUDIT_LEDGER_SECRET (>= 32 characters) is set. Then:
//   * its own listener (BASHT_AUDIT_LEDGER_PORT, default 8091, bound to `::`), never the public PORT; the public domain must not target
//     it. Requests must carry a private Host (RAILWAY_PRIVATE_DOMAIN / BASHT_AUDIT_LEDGER_HOSTS) and no edge-added header, else a
//     uniform 404 before any other handling (the broker's private API does the same).
//   * POST /internal/v1/audit-ledger only, JSON body {method, params} of at most 4 KiB.
//   * Request signature (HMAC-SHA256, key BASHT_AUDIT_LEDGER_SECRET, rotation: BASHT_AUDIT_LEDGER_SECRET_PREVIOUS is accepted too):
//       x-basht-ledger-caller   ^[a-z][a-z0-9-]{1,31}$           (signed; the per-caller rate limit key)
//       x-basht-ledger-ts       unix ms, within +-60 s, not before this process started
//       x-basht-ledger-nonce    ^[A-Za-z0-9_-]{16,64}$, single use (replay cache)
//       x-basht-ledger-signature hex HMAC of "basht-ledger-v1\nPOST\n<path>\n<caller>\n<ts>\n<nonce>\n<sha256hex(body)>"
//     compared in constant time.
//   * method whitelist (audit.activity.list, audit.run.inspect) and CLOSED params (the link's own validators, src/gateway-link.js
//     AUDIT_LINK_METHODS: one agentId, one runId, kind tool_action, `after`, limit 1..200; inspect by runId only).
//   * per-peer pre-auth and per-caller rate limits, a small concurrency cap.
//   * fails closed: no secret => 503 LEDGER_NOT_CONFIGURED; link absent/down => 503 LEDGER_LINK_DOWN; timeout => 503 LEDGER_TIMEOUT.
//     The broker turns any non-200 into AUDIT_UNAVAILABLE (fail closed, 503 to the agent).
//   * every answer after authentication carries x-basht-ledger-response-signature: hex HMAC (the key that verified the request) of
//     "basht-ledger-resp-v1\n<nonce>\n<status>\n<sha256hex(responseBody)>", so the broker accepts only answers bound to its request.
//   * rotation: 1) OpenClaw: SECRET=new, _PREVIOUS=old; 2) basht-broker: SECRET=new, _PREVIOUS=old; 3) unset _PREVIOUS on both.
//   * logs only the refusal code / method / status: never params (agent, run or call identifiers) or results.
import crypto from "node:crypto";
import http from "node:http";
import { AUDIT_LINK_METHODS, validAuditParams } from "./gateway-link.js";

export const LEDGER_PATH = "/internal/v1/audit-ledger";
export const LEDGER_SPEC = "basht-ledger-v1";
export const LEDGER_RESPONSE_SPEC = "basht-ledger-resp-v1";
export const LEDGER_MAX_BODY = 4 * 1024;
export const LEDGER_MAX_SKEW_MS = 60_000;
export const LEDGER_DEFAULT_PORT = 8091;
export const LEDGER_HEADERS = Object.freeze({
  caller: "x-basht-ledger-caller", ts: "x-basht-ledger-ts", nonce: "x-basht-ledger-nonce",
  signature: "x-basht-ledger-signature", response: "x-basht-ledger-response-signature",
});
const CALLER_RE = /^[a-z][a-z0-9-]{1,31}$/;
const NONCE_RE = /^[A-Za-z0-9_-]{16,64}$/;
const TS_RE = /^[0-9]{1,16}$/;
const SIG_RE = /^[0-9a-f]{64}$/;
// Headers that only a proxy/edge adds; a private-network call never carries them.
const EDGE_HEADER = /^(x-forwarded-.*|forwarded|x-real-ip|x-railway-.*|cf-.*|true-client-ip|x-envoy-.*|x-request-start|via)$/;

const sha256Hex = (b) => crypto.createHash("sha256").update(b ?? "").digest("hex");
export const ledgerCanonical = ({ path = LEDGER_PATH, caller, ts, nonce, body }) =>
  [LEDGER_SPEC, "POST", path, caller, String(ts), nonce, sha256Hex(body)].join("\n");
export const ledgerResponseCanonical = ({ nonce, status, body }) => [LEDGER_RESPONSE_SPEC, nonce, String(status), sha256Hex(body)].join("\n");
const hmacHex = (secret, text) => crypto.createHmac("sha256", secret).update(text).digest("hex");
/** The secret whose HMAC matches (constant-time compare, every key tried), or null. */
const matchingKey = (secrets, text, given) => {
  if (!SIG_RE.test(String(given ?? ""))) return null;
  const g = Buffer.from(given, "hex");
  let hit = null;
  for (const s of secrets) { const w = Buffer.from(hmacHex(s, text), "hex"); if (w.length === g.length && crypto.timingSafeEqual(w, g) && hit === null) hit = s; }
  return hit;
};

/** Reads BASHT_AUDIT_LEDGER_SECRET (+ _PREVIOUS), the port and the private Host names. Never throws; problems become `issues`. */
export function auditLedgerConfigFromEnv(env = process.env) {
  const issues = [];
  const cur = env.BASHT_AUDIT_LEDGER_SECRET; const prev = env.BASHT_AUDIT_LEDGER_SECRET_PREVIOUS;
  const set = (v) => typeof v === "string" && v !== "";
  if (set(cur) && cur.length < 32) issues.push("BASHT_AUDIT_LEDGER_SECRET must be at least 32 characters: the audit-ledger endpoint is OFF");
  if (set(prev) && prev.length < 32) issues.push("BASHT_AUDIT_LEDGER_SECRET_PREVIOUS must be at least 32 characters: it is ignored");
  if (!set(cur) && set(prev)) issues.push("BASHT_AUDIT_LEDGER_SECRET_PREVIOUS is set without BASHT_AUDIT_LEDGER_SECRET: the audit-ledger endpoint is OFF");
  const secrets = set(cur) && cur.length >= 32 ? [cur, ...(set(prev) && prev.length >= 32 ? [prev] : [])] : [];
  const portRaw = env.BASHT_AUDIT_LEDGER_PORT;
  let port = LEDGER_DEFAULT_PORT;
  if (set(portRaw)) {
    const n = Number(portRaw);
    if (Number.isSafeInteger(n) && n > 0 && n < 65536) port = n; else issues.push("BASHT_AUDIT_LEDGER_PORT is not a port: using " + LEDGER_DEFAULT_PORT);
  }
  if (String(port) === String(env.PORT ?? "8080")) { issues.push("BASHT_AUDIT_LEDGER_PORT must differ from PORT (the public port): the audit-ledger endpoint is OFF"); secrets.length = 0; }
  const hosts = new Set();
  const add = (h) => { const v = String(h ?? "").trim().toLowerCase().replace(/:\d+$/, ""); if (v) hosts.add(v); };
  add(env.RAILWAY_PRIVATE_DOMAIN);
  for (const h of String(env.BASHT_AUDIT_LEDGER_HOSTS ?? "").split(",")) add(h);
  if (secrets.length && hosts.size === 0) issues.push("no private Host is configured (RAILWAY_PRIVATE_DOMAIN / BASHT_AUDIT_LEDGER_HOSTS): the audit-ledger endpoint refuses every request");
  return { enabled: secrets.length > 0, secrets, port, hosts, issues };
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const declared = Number(req.headers["content-length"]);
    if (Number.isFinite(declared) && declared > limit) { req.resume(); return reject(Object.assign(new Error("too large"), { status: 413 })); }
    const chunks = []; let size = 0; let over = false;
    req.on("data", (d) => { if (over) return; size += d.length; if (size > limit) { over = true; chunks.length = 0; req.resume(); reject(Object.assign(new Error("too large"), { status: 413 })); } else chunks.push(d); });
    req.on("end", () => { if (!over) resolve(Buffer.concat(chunks)); });
    req.on("error", () => { if (!over) reject(Object.assign(new Error("read error"), { status: 400 })); });
    req.on("aborted", () => { if (!over) reject(Object.assign(new Error("aborted"), { status: 400 })); });
  });
}

function windowLimiter({ perMin, now, maxKeys = 2000 }) {
  const m = new Map();
  return (key) => {
    const t = now(); let b = m.get(key);
    if (!b || t - b.start >= 60_000) {
      if (!b && m.size >= maxKeys) { for (const [k, v] of m) if (t - v.start >= 60_000) m.delete(k); if (m.size >= maxKeys) return false; }
      b = { start: t, n: 0 }; m.set(key, b);
    }
    if (b.n >= perMin) return false;
    b.n += 1; return true;
  };
}

/**
 * createAuditLedgerEndpoint({ secrets, getLink, allowedHosts, log, now, ratePerMin, peerPerMin, maxInflight, timeoutMs })
 *   getLink(): the wrapper's gateway link (src/gateway-link.js, created with `auditLedger: true`), or null when it is off.
 * Returns { handle(req, res) } for a node http server.
 */
export function createAuditLedgerEndpoint({ secrets = [], getLink = () => null, allowedHosts = [], log = null, now = Date.now,
  ratePerMin = 300, peerPerMin = 600, maxInflight = 8, timeoutMs = 4000, maxSkewMs = LEDGER_MAX_SKEW_MS, replayMax = 20_000 } = {}) {
  const keys = secrets.filter((s) => typeof s === "string" && s.length >= 32);
  const hosts = new Set([...allowedHosts].map((h) => String(h).toLowerCase()));
  const startedAt = now();
  const replay = new Map(); // nonce -> expiry
  const callerOk = windowLimiter({ perMin: ratePerMin, now });
  const peerOk = windowLimiter({ perMin: peerPerMin, now });
  let inflight = 0;
  const peerHash = (ip) => crypto.createHash("sha256").update("ip\n" + String(ip ?? "")).digest("hex").slice(0, 10);
  const note = (code, extra = {}) => { try { log?.warn?.("audit-ledger", JSON.stringify({ refused: code, ...extra })); } catch { /* never break a request */ } };

  function useNonce(nonce) {
    const t = now();
    if (replay.size >= replayMax) for (const [k, exp] of replay) if (exp <= t) replay.delete(k);
    const exp = replay.get(nonce);
    if (exp !== undefined && exp > t) return false;
    if (replay.size >= replayMax) return false; // full of live nonces: fail closed (needs the secret to fill)
    replay.set(nonce, t + 3 * maxSkewMs); return true;
  }

  // `auth` = { nonce, key }: the answer is signed with the SAME key that verified the request (rotation: see the docs below)
  function send(res, status, obj, auth) {
    const body = JSON.stringify(obj);
    const headers = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff", "content-length": Buffer.byteLength(body) };
    if (auth?.key) headers[LEDGER_HEADERS.response] = hmacHex(auth.key, ledgerResponseCanonical({ nonce: auth.nonce, status, body }));
    res.writeHead(status, headers); res.end(body);
  }
  const notFound = (res) => { res.writeHead(404, { "content-type": "text/plain", "content-length": 9 }); res.end("Not Found"); };

  async function handle(req, res) {
    let url; try { url = new URL(req.url ?? "/", "http://x"); } catch { return notFound(res); }
    const host = String(req.headers.host ?? "").toLowerCase().replace(/:\d+$/, "");
    if (url.pathname !== LEDGER_PATH || url.search || !hosts.has(host) || Object.keys(req.headers).some((h) => EDGE_HEADER.test(h))) { req.resume(); return notFound(res); }
    if (req.method !== "POST") { req.resume(); res.writeHead(405, { allow: "POST", "content-length": 0 }); return res.end(); }
    const peer = req.socket?.remoteAddress;
    if (!peerOk(peerHash(peer))) { req.resume(); note("LEDGER_RATE_LIMITED", { peer: peerHash(peer) }); return send(res, 429, { ok: false, code: "LEDGER_RATE_LIMITED" }); }
    if (!keys.length) { req.resume(); return send(res, 503, { ok: false, code: "LEDGER_NOT_CONFIGURED" }); }
    const caller = String(req.headers[LEDGER_HEADERS.caller] ?? ""); const tsRaw = String(req.headers[LEDGER_HEADERS.ts] ?? "");
    const nonce = String(req.headers[LEDGER_HEADERS.nonce] ?? ""); const sig = String(req.headers[LEDGER_HEADERS.signature] ?? "");
    if (!caller || !tsRaw || !nonce || !sig) { req.resume(); note("LEDGER_AUTH_MISSING", { peer: peerHash(peer) }); return send(res, 401, { ok: false, code: "LEDGER_AUTH_MISSING" }); }
    if (!CALLER_RE.test(caller) || !TS_RE.test(tsRaw) || !NONCE_RE.test(nonce) || !SIG_RE.test(sig)) { req.resume(); note("LEDGER_AUTH_INVALID", { peer: peerHash(peer) }); return send(res, 401, { ok: false, code: "LEDGER_AUTH_INVALID" }); }
    if (!/^application\/json(\s*;.*)?$/i.test(String(req.headers["content-type"] ?? ""))) { req.resume(); return send(res, 415, { ok: false, code: "LEDGER_BAD_REQUEST" }); }
    let raw;
    try { raw = await readBody(req, LEDGER_MAX_BODY); }
    catch (e) { return send(res, e.status === 413 ? 413 : 400, { ok: false, code: e.status === 413 ? "LEDGER_BODY_TOO_LARGE" : "LEDGER_BAD_REQUEST" }); }
    const ts = Number(tsRaw);
    const key = matchingKey(keys, ledgerCanonical({ caller, ts, nonce, body: raw }), sig);
    if (!key) { note("LEDGER_AUTH_INVALID", { peer: peerHash(peer) }); return send(res, 401, { ok: false, code: "LEDGER_AUTH_INVALID" }); }
    // authenticated from here on: answers are signed (with the key that verified the request) and bound to this nonce
    const auth = { nonce, key };
    if (Math.abs(now() - ts) > maxSkewMs || ts < startedAt - 1000) { note("LEDGER_AUTH_STALE", { caller }); return send(res, 401, { ok: false, code: "LEDGER_AUTH_STALE" }, auth); }
    if (!useNonce(nonce)) { note("LEDGER_AUTH_REPLAY", { caller }); return send(res, 401, { ok: false, code: "LEDGER_AUTH_REPLAY" }); }
    if (!callerOk(caller)) { note("LEDGER_RATE_LIMITED", { caller }); return send(res, 429, { ok: false, code: "LEDGER_RATE_LIMITED" }, auth); }
    let msg; try { msg = JSON.parse(raw.toString("utf8")); } catch { return send(res, 400, { ok: false, code: "LEDGER_BAD_REQUEST" }, auth); }
    if (!msg || typeof msg !== "object" || Array.isArray(msg) || Object.keys(msg).sort().join(",") !== "method,params") return send(res, 400, { ok: false, code: "LEDGER_BAD_REQUEST" }, auth);
    const { method, params } = msg;
    if (typeof method !== "string" || !AUDIT_LINK_METHODS.has(method)) { note("LEDGER_METHOD_NOT_ALLOWED", { caller }); return send(res, 403, { ok: false, code: "LEDGER_METHOD_NOT_ALLOWED" }, auth); }
    if (!validAuditParams(method, params)) { note("LEDGER_BAD_PARAMS", { caller, method }); return send(res, 400, { ok: false, code: "LEDGER_BAD_PARAMS" }, auth); }
    const link = getLink();
    if (!link || !link.isUp()) { note("LEDGER_LINK_DOWN", { caller, method }); return send(res, 503, { ok: false, code: "LEDGER_LINK_DOWN" }, auth); }
    if (inflight >= maxInflight) return send(res, 503, { ok: false, code: "LEDGER_BUSY" }, auth);
    inflight += 1;
    try {
      const result = await link.request(method, params, { timeoutMs });
      return send(res, 200, { ok: true, result }, auth);
    } catch (err) {
      const code = err?.code === "link_down" ? "LEDGER_LINK_DOWN" : err?.code === "timeout" ? "LEDGER_TIMEOUT"
        : err?.code === "not_allowed" ? "LEDGER_METHOD_NOT_ALLOWED" : err?.code === "bad_params" ? "LEDGER_BAD_PARAMS" : "LEDGER_GATEWAY_ERROR";
      const status = code === "LEDGER_METHOD_NOT_ALLOWED" ? 403 : code === "LEDGER_BAD_PARAMS" ? 400 : code === "LEDGER_GATEWAY_ERROR" ? 502 : 503;
      note(code, { caller, method });
      return send(res, status, { ok: false, code }, auth);
    } finally { inflight -= 1; }
  }
  return { handle: (req, res) => handle(req, res).catch(() => { try { if (!res.headersSent) { res.writeHead(500, { "content-length": 0 }); } res.end(); } catch { /* ignore */ } }) };
}

/** Its own listener (never the public PORT). Resolves with the server once listening. */
export function startAuditLedgerServer({ endpoint, port = LEDGER_DEFAULT_PORT, host = "::" }) {
  const server = http.createServer({ requestTimeout: 10_000, headersTimeout: 5_000 }, endpoint.handle);
  server.keepAliveTimeout = 5_000;
  server.maxHeadersCount = 40;
  server.on("clientError", (_err, socket) => { try { socket.destroy(); } catch { /* ignore */ } });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => { server.off("error", reject); resolve(server); });
  });
}
