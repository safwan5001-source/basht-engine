// BASHT HQ audit-ledger proxy (src/audit-ledger-endpoint.js): the wrapper's narrow internal endpoint through which the broker reads the
// gateway audit ledger. A fake link stands in for src/gateway-link.js (it applies the link's real validateLinkRequest).
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { test } from "node:test";
import { AUDIT_LINK_METHODS, LINK_METHODS, validateLinkRequest } from "./gateway-link.js";
import {
  LEDGER_HEADERS, LEDGER_MAX_BODY, LEDGER_PATH, auditLedgerConfigFromEnv, createAuditLedgerEndpoint, ledgerCanonical, ledgerResponseCanonical, startAuditLedgerServer,
} from "./audit-ledger-endpoint.js";

const SECRET = "ledger-secret-0123456789-0123456789-abcdef";
const OLD = "ledger-secret-OLD-0123456789-0123456789-xyz";
const T0 = 1_800_000_000_000;
const LIST = { agentId: "mizan", runId: "run-1", kind: "tool_action", after: T0 - 120_000, limit: 200 };

function fakeLink({ up = true, answer } = {}) {
  const calls = [];
  return {
    calls, up,
    isUp() { return this.up; },
    async request(method, params, opts) {
      calls.push({ method, params, opts });
      const refused = validateLinkRequest(method, params, { auditLedger: true });
      if (refused) throw Object.assign(new Error(refused), { code: refused });
      if (answer) return answer(method, params);
      return method === "audit.activity.list" ? { events: [{ eventType: "tool_action", agentId: params.agentId }] } : { schemaVersion: 1 };
    },
  };
}

async function harness({ link = fakeLink(), secrets = [SECRET], clock = { t: T0 }, ...opts } = {}) {
  const logs = [];
  const log = { warn: (...a) => logs.push(a.join(" ")), info: () => {} };
  const endpoint = createAuditLedgerEndpoint({ secrets, getLink: () => link, allowedHosts: ["ledger.railway.internal"], log, now: () => clock.t, ...opts });
  const server = await startAuditLedgerServer({ endpoint, port: 0, host: "127.0.0.1" });
  const port = server.address().port;
  const raw = ({ method = "POST", path = LEDGER_PATH, headers = {}, body = "" }) => new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method, path, headers: { host: "ledger.railway.internal:8091", ...headers } }, (res) => {
      const chunks = []; res.on("data", (c) => chunks.push(c));
      res.on("end", () => { const text = Buffer.concat(chunks).toString("utf8"); let json = null; try { json = JSON.parse(text); } catch { /* not JSON */ } resolve({ status: res.statusCode, headers: res.headers, text, json }); });
    });
    req.on("error", reject); req.end(body);
  });
  const signed = ({ method = "audit.activity.list", params = LIST, bodyObj, body, secret = SECRET, ts = clock.t, nonce = crypto.randomBytes(18).toString("base64url"), caller = "basht-broker", headers = {} } = {}) => {
    const b = body ?? JSON.stringify(bodyObj ?? { method, params });
    const sig = crypto.createHmac("sha256", secret).update(ledgerCanonical({ caller, ts, nonce, body: b })).digest("hex");
    return raw({ body: b, headers: { "content-type": "application/json", [LEDGER_HEADERS.caller]: caller, [LEDGER_HEADERS.ts]: String(ts), [LEDGER_HEADERS.nonce]: nonce, [LEDGER_HEADERS.signature]: sig, ...headers } }).then((r) => ({ ...r, nonce }));
  };
  const respSigOk = (r, secret = SECRET) => r.headers[LEDGER_HEADERS.response] === crypto.createHmac("sha256", secret).update(ledgerResponseCanonical({ nonce: r.nonce, status: r.status, body: r.text })).digest("hex");
  return { link, logs, clock, raw, signed, respSigOk, close: () => new Promise((r) => server.close(r)) };
}

test("link: the audit reads are refused unless the link was created with auditLedger, and then only with closed params", () => {
  for (const m of AUDIT_LINK_METHODS) { assert.ok(!LINK_METHODS.has(m)); assert.equal(validateLinkRequest(m, m === "audit.run.inspect" ? { runId: "r" } : LIST), "not_allowed"); }
  assert.equal(validateLinkRequest("audit.activity.list", LIST, { auditLedger: true }), null);
  assert.equal(validateLinkRequest("audit.run.inspect", { runId: "run-1" }, { auditLedger: true }), null);
  for (const bad of [{ ...LIST, limit: 201 }, { ...LIST, limit: 0 }, { ...LIST, cursor: "x" }, { ...LIST, kind: "message" }, { ...LIST, agentId: "Main" }, { ...LIST, runId: "a b" },
    { ...LIST, after: -1 }, { ...LIST, after: 1.5 }, (({ after, ...r }) => r)(LIST), { ...LIST, sessionKey: "agent:mizan:x" }])
    assert.equal(validateLinkRequest("audit.activity.list", bad, { auditLedger: true }), "bad_params", JSON.stringify(bad));
  assert.equal(validateLinkRequest("audit.run.inspect", { runId: "r", executionId: "e" }, { auditLedger: true }), "bad_params");
  assert.equal(validateLinkRequest("config.get", {}, { auditLedger: true }), "not_allowed", "the flag adds nothing else");
  assert.equal(validateLinkRequest("audit.list", {}, { auditLedger: true }), "not_allowed");
});

test("config: off without a secret, refuses short secrets, the public port and missing private hosts", () => {
  assert.equal(auditLedgerConfigFromEnv({}).enabled, false);
  assert.match(auditLedgerConfigFromEnv({ BASHT_AUDIT_LEDGER_SECRET: "short" }).issues.join(), /at least 32/);
  const c = auditLedgerConfigFromEnv({ BASHT_AUDIT_LEDGER_SECRET: SECRET, BASHT_AUDIT_LEDGER_SECRET_PREVIOUS: OLD, RAILWAY_PRIVATE_DOMAIN: "openclaw.railway.internal" });
  assert.deepEqual(c.secrets, [SECRET, OLD]); assert.equal(c.port, 8091); assert.deepEqual([...c.hosts], ["openclaw.railway.internal"]); assert.deepEqual(c.issues, []);
  assert.equal(auditLedgerConfigFromEnv({ BASHT_AUDIT_LEDGER_SECRET: SECRET, BASHT_AUDIT_LEDGER_PORT: "8080", RAILWAY_PRIVATE_DOMAIN: "x.railway.internal" }).enabled, false, "never on the public port");
  assert.match(auditLedgerConfigFromEnv({ BASHT_AUDIT_LEDGER_SECRET: SECRET }).issues.join(), /no private Host/);
  assert.equal(auditLedgerConfigFromEnv({ BASHT_AUDIT_LEDGER_SECRET_PREVIOUS: OLD }).enabled, false);
});

test("a signed whitelisted read is forwarded over the link; the answer is signed for this nonce", async () => {
  const h = await harness();
  try {
    const r = await h.signed();
    assert.equal(r.status, 200, r.text); assert.equal(r.json.ok, true); assert.deepEqual(r.json.result.events[0].agentId, "mizan");
    assert.ok(h.respSigOk(r), "response signature");
    assert.deepEqual(h.link.calls.map((c) => [c.method, c.params]), [["audit.activity.list", LIST]]);
    const i = await h.signed({ method: "audit.run.inspect", params: { runId: "run-1" } });
    assert.equal(i.status, 200); assert.ok(h.respSigOk(i));
    assert.ok(!h.logs.join("\n").includes("mizan") && !h.logs.join("\n").includes("run-1"), "no identifiers logged");
  } finally { await h.close(); }
});

test("authentication failures: missing headers, bad signature, wrong secret, tampered body, stale or pre-start timestamp, replay", async () => {
  const h = await harness();
  try {
    assert.equal((await h.raw({ body: "{}", headers: { "content-type": "application/json" } })).json.code, "LEDGER_AUTH_MISSING");
    assert.equal((await h.signed({ headers: { [LEDGER_HEADERS.signature]: "zz" } })).json.code, "LEDGER_AUTH_INVALID");
    assert.equal((await h.signed({ caller: "Bad Caller" })).json.code, "LEDGER_AUTH_INVALID");
    const wrong = await h.signed({ secret: "another-secret-0123456789-0123456789-abcdef" });
    assert.equal(wrong.status, 401); assert.equal(wrong.json.code, "LEDGER_AUTH_INVALID"); assert.equal(wrong.headers[LEDGER_HEADERS.response], undefined, "unauthenticated answers are not signed");
    // signature over one body, another body sent
    const nonce = crypto.randomBytes(18).toString("base64url"); const good = JSON.stringify({ method: "audit.run.inspect", params: { runId: "r" } });
    const sig = crypto.createHmac("sha256", SECRET).update(ledgerCanonical({ caller: "basht-broker", ts: T0, nonce, body: good })).digest("hex");
    const tampered = await h.raw({ body: JSON.stringify({ method: "audit.run.inspect", params: { runId: "q" } }), headers: { "content-type": "application/json", [LEDGER_HEADERS.caller]: "basht-broker", [LEDGER_HEADERS.ts]: String(T0), [LEDGER_HEADERS.nonce]: nonce, [LEDGER_HEADERS.signature]: sig } });
    assert.equal(tampered.json.code, "LEDGER_AUTH_INVALID");
    assert.equal((await h.signed({ ts: T0 - 61_000 })).json.code, "LEDGER_AUTH_STALE");
    assert.equal((await h.signed({ ts: T0 + 61_000 })).json.code, "LEDGER_AUTH_STALE");
    h.clock.t = T0 + 30_000;
    assert.equal((await h.signed({ ts: T0 - 5_000 })).json.code, "LEDGER_AUTH_STALE", "issued before this process started");
    const once = await h.signed({ nonce: "fixed-nonce-0123456789" });
    assert.equal(once.status, 200);
    const again = await h.signed({ nonce: "fixed-nonce-0123456789" });
    assert.equal(again.status, 401); assert.equal(again.json.code, "LEDGER_AUTH_REPLAY");
    assert.equal(h.link.calls.length, 1, "nothing but the one good request reached the link");
  } finally { await h.close(); }
});

test("rotation: the previous secret is accepted and the answer is signed with the key that verified the request", async () => {
  const h = await harness({ secrets: [SECRET, OLD] });
  try {
    const r = await h.signed({ secret: OLD });
    assert.equal(r.status, 200); assert.ok(h.respSigOk(r, OLD)); assert.ok(!h.respSigOk(r, SECRET));
  } finally { await h.close(); }
});

test("method whitelist, closed params, request shape and body size", async () => {
  const h = await harness();
  try {
    for (const m of ["approval.resolve", "audit.list", "sessions.list", "chat.send", "config.get"]) {
      const r = await h.signed({ method: m, params: {} }); assert.equal(r.status, 403, m); assert.equal(r.json.code, "LEDGER_METHOD_NOT_ALLOWED"); assert.ok(h.respSigOk(r));
    }
    for (const p of [{ ...LIST, limit: 500 }, { ...LIST, cursor: "c" }, { ...LIST, agentId: "x".repeat(40) }, { agentId: "mizan" }, null, []]) {
      const r = await h.signed({ params: p }); assert.equal(r.status, 400, JSON.stringify(p)); assert.equal(r.json.code, "LEDGER_BAD_PARAMS");
    }
    assert.equal((await h.signed({ bodyObj: { method: "audit.run.inspect", params: { runId: "r" }, extra: 1 } })).json.code, "LEDGER_BAD_REQUEST");
    assert.equal((await h.signed({ body: "not json" })).json.code, "LEDGER_BAD_REQUEST");
    const big = await h.signed({ bodyObj: { method: "audit.run.inspect", params: { runId: "r".repeat(LEDGER_MAX_BODY) } } });
    assert.equal(big.status, 413); assert.equal(big.json.code, "LEDGER_BODY_TOO_LARGE");
    assert.equal(h.link.calls.length, 0, "nothing reached the link");
  } finally { await h.close(); }
});

test("only POST on the one path, private Host, no edge headers (uniform 404 otherwise)", async () => {
  const h = await harness();
  try {
    assert.equal((await h.raw({ method: "GET" })).status, 405);
    assert.equal((await h.raw({ path: "/internal/v1/other" })).status, 404);
    assert.equal((await h.raw({ path: LEDGER_PATH + "?x=1" })).status, 404);
    assert.equal((await h.raw({ headers: { host: "openclaw.up.railway.app" } })).status, 404);
    assert.equal((await h.signed({ headers: { "x-forwarded-for": "1.2.3.4" } })).status, 404);
    assert.equal((await h.signed({ headers: { "x-railway-edge": "e" } })).status, 404);
    assert.equal(h.link.calls.length, 0);
  } finally { await h.close(); }
});

test("fails closed: no secret, no link, link down, timeout, gateway refusal", async () => {
  let h = await harness({ secrets: [] });
  try { const r = await h.signed(); assert.equal(r.status, 503); assert.equal(r.json.code, "LEDGER_NOT_CONFIGURED"); } finally { await h.close(); }
  h = await harness({ link: null });
  try { const r = await h.signed(); assert.equal(r.status, 503); assert.equal(r.json.code, "LEDGER_LINK_DOWN"); assert.ok(h.respSigOk(r)); } finally { await h.close(); }
  h = await harness({ link: fakeLink({ up: false }) });
  try { const r = await h.signed(); assert.equal(r.status, 503); assert.equal(r.json.code, "LEDGER_LINK_DOWN"); assert.equal(h.link.calls.length, 0); } finally { await h.close(); }
  h = await harness({ link: fakeLink({ answer: () => { throw Object.assign(new Error("t"), { code: "timeout" }); } }) });
  try { const r = await h.signed(); assert.equal(r.status, 503); assert.equal(r.json.code, "LEDGER_TIMEOUT"); assert.ok(h.link.calls[0].opts.timeoutMs <= 5000); } finally { await h.close(); }
  h = await harness({ link: fakeLink({ answer: () => { throw Object.assign(new Error("missing scope: operator.admin"), { code: "INVALID_REQUEST", refused: true }); } }) });
  try { const r = await h.signed(); assert.equal(r.status, 502); assert.equal(r.json.code, "LEDGER_GATEWAY_ERROR"); assert.ok(!r.text.includes("scope"), "no gateway text"); } finally { await h.close(); }
});

test("per-caller rate limit (after authentication) and per-peer pre-auth limit", async () => {
  let h = await harness({ ratePerMin: 3 });
  try {
    for (let i = 0; i < 3; i++) assert.equal((await h.signed()).status, 200);
    const r = await h.signed(); assert.equal(r.status, 429); assert.equal(r.json.code, "LEDGER_RATE_LIMITED"); assert.ok(h.respSigOk(r));
    assert.equal((await h.signed({ caller: "other-caller" })).status, 200, "per caller");
    h.clock.t += 60_000;
    assert.equal((await h.signed()).status, 200, "window resets");
  } finally { await h.close(); }
  h = await harness({ peerPerMin: 2 });
  try {
    await h.raw({ body: "{}" }); await h.raw({ body: "{}" });
    const r = await h.signed(); assert.equal(r.status, 429); assert.equal(h.link.calls.length, 0);
  } finally { await h.close(); }
});
