// BASHT HQ audit-ledger proxy (src/audit-ledger-endpoint.js): the wrapper's narrow internal endpoint through which the broker reads the
// gateway audit ledger. A fake link stands in for src/gateway-link.js (it applies the link's real validateLinkRequest).
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { test } from "node:test";
import { AUDIT_LINK_METHODS, LINK_METHODS, validateLinkRequest } from "./gateway-link.js";
import {
  LEDGER_HEADERS, LEDGER_MAX_BODY, LEDGER_MAX_CONNECTIONS, LEDGER_PATH, auditLedgerConfigFromEnv, createAuditLedgerEndpoint, ledgerCanonical, ledgerResponseCanonical, startAuditLedgerServer,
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
  const endpoint = createAuditLedgerEndpoint({ secrets, getLink: () => link, allowedHosts: ["ledger.railway.internal"], agents: ["mizan", "main"], log, now: () => clock.t, ...opts });
  const server = await startAuditLedgerServer({ endpoint, port: 0, host: "127.0.0.1" });
  const port = server.address().port;
  const raw = ({ method = "POST", path = LEDGER_PATH, headers = {}, body = "" }) => new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method, path, headers: { host: "ledger.railway.internal:8091", ...headers } }, (res) => {
      const chunks = []; res.on("data", (c) => chunks.push(c));
      res.on("end", () => { const text = Buffer.concat(chunks).toString("utf8"); let json = null; try { json = JSON.parse(text); } catch { /* not JSON */ } resolve({ status: res.statusCode, headers: res.headers, text, json }); });
    });
    req.on("error", reject); req.end(body);
  });
  const signed = ({ method = "audit.activity.list", params = LIST, bodyObj, body, secret = SECRET, ts = clock.t, sigTs = ts, nonce = crypto.randomBytes(18).toString("base64url"), caller = "basht-broker", headers = {} } = {}) => {
    const b = body ?? JSON.stringify(bodyObj ?? { method, params });
    const sig = crypto.createHmac("sha256", secret).update(ledgerCanonical({ caller, ts: sigTs, nonce, body: b })).digest("hex");
    return raw({ body: b, headers: { "content-type": "application/json", [LEDGER_HEADERS.caller]: caller, [LEDGER_HEADERS.ts]: String(ts), [LEDGER_HEADERS.nonce]: nonce, [LEDGER_HEADERS.signature]: sig, ...headers } }).then((r) => ({ ...r, nonce }));
  };
  const respSigOk = (r, secret = SECRET) => r.headers[LEDGER_HEADERS.response] === crypto.createHmac("sha256", secret).update(ledgerResponseCanonical({ nonce: r.nonce, status: r.status, body: r.text })).digest("hex");
  return { link, logs, clock, raw, signed, respSigOk, server, port, close: () => new Promise((r) => server.close(r)) };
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
  const c = auditLedgerConfigFromEnv({ BASHT_AUDIT_LEDGER_SECRET: SECRET, BASHT_AUDIT_LEDGER_SECRET_PREVIOUS: OLD, RAILWAY_PRIVATE_DOMAIN: "openclaw.railway.internal", BASHT_HQ_AGENTS: "mizan" });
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
    assert.equal(again.status, 401); assert.equal(again.json.code, "LEDGER_AUTH_REPLAY"); assert.ok(h.respSigOk(again), "review r6: the replay refusal is signed like the other post-auth refusals");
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

// ---- review r6 (probe ep.mjs) -------------------------------------------------------------------------------------------------
test("r6 config: the ledger port is compared NUMERICALLY with PORT, the gateway port and the sandbox sshd port (refused => OFF)", () => {
  const base = { BASHT_AUDIT_LEDGER_SECRET: SECRET, RAILWAY_PRIVATE_DOMAIN: "a.railway.internal", BASHT_HQ_AGENTS: "mizan" };
  for (const [env, what] of [[{ PORT: "08080", BASHT_AUDIT_LEDGER_PORT: "8080" }, /PORT \(the public port\)/], [{ PORT: "9000", BASHT_AUDIT_LEDGER_PORT: "9000.0" }, /public port/],
    [{ BASHT_AUDIT_LEDGER_PORT: "18789" }, /INTERNAL_GATEWAY_PORT/], [{ INTERNAL_GATEWAY_PORT: "19000", BASHT_AUDIT_LEDGER_PORT: "19000" }, /INTERNAL_GATEWAY_PORT/],
    [{ BASHT_AUDIT_LEDGER_PORT: "2222" }, /BASHT_SBX_PORT/], [{ BASHT_SBX_PORT: "8091" }, /BASHT_SBX_PORT/]]) {
    const c = auditLedgerConfigFromEnv({ ...base, ...env });
    assert.equal(c.enabled, false, JSON.stringify(env)); assert.deepEqual(c.secrets, []); assert.match(c.issues.join("\n"), what);
  }
  assert.equal(auditLedgerConfigFromEnv({ ...base, INTERNAL_GATEWAY_PORT: "19000", BASHT_AUDIT_LEDGER_PORT: "18789" }).enabled, true, "the configured gateway port, not the default");
});

test("r6 config: agent ids — explicit list, else BASHT_HQ_AGENTS + main, invalid ids ignored, none => reported", () => {
  const base = { BASHT_AUDIT_LEDGER_SECRET: SECRET, RAILWAY_PRIVATE_DOMAIN: "a.railway.internal" };
  assert.deepEqual([...auditLedgerConfigFromEnv({ ...base, BASHT_HQ_AGENTS: "mizan, rawaj" }).agents].sort(), ["main", "mizan", "rawaj"]);
  assert.deepEqual([...auditLedgerConfigFromEnv({ ...base, BASHT_HQ_AGENTS: "mizan", BASHT_AUDIT_LEDGER_AGENTS: "rawaj" }).agents], ["rawaj"], "the explicit list wins (main only if listed)");
  const bad = auditLedgerConfigFromEnv({ ...base, BASHT_AUDIT_LEDGER_AGENTS: "Main,../x,mizan" });
  assert.deepEqual([...bad.agents], ["mizan"]); assert.match(bad.issues.join(), /invalid agent id/);
  const none = auditLedgerConfigFromEnv(base);
  assert.equal(none.agents.size, 0); assert.match(none.issues.join(), /no HQ agent id/);
});

test("r6: the timestamp header must be canonical unix ms, and the RAW string is what is signed", async () => {
  const h = await harness();
  try {
    for (const ts of ["0" + T0, "+" + T0, String(T0) + ".0", "1e12", "123"]) {
      const r = await h.signed({ ts, sigTs: ts }); assert.equal(r.status, 401, ts); assert.equal(r.json.code, "LEDGER_AUTH_INVALID", ts);
    }
    const r = await h.signed({ ts: "0" + T0, sigTs: String(T0) });     // the probe: signature over Number(ts), header with a leading zero
    assert.equal(r.json.code, "LEDGER_AUTH_INVALID");
    assert.equal((await h.signed({ ts: String(T0), sigTs: String(T0) })).status, 200);
    assert.equal(h.link.calls.length, 1);
  } finally { await h.close(); }
});

test("r6: the listener caps open connections", async () => {
  const h = await harness();
  try { assert.equal(h.server.maxConnections, LEDGER_MAX_CONNECTIONS); assert.ok(LEDGER_MAX_CONNECTIONS <= 64); } finally { await h.close(); }
});

test("r6: activity reads only for the configured HQ agents; none configured => every activity read refused (signed 403)", async () => {
  let h = await harness();
  try {
    const r = await h.signed({ params: { ...LIST, agentId: "rawaj" } });
    assert.equal(r.status, 403); assert.equal(r.json.code, "LEDGER_AGENT_NOT_ALLOWED"); assert.ok(h.respSigOk(r));
    assert.equal((await h.signed({ params: { ...LIST, agentId: "main" } })).status, 200);
    assert.equal(h.link.calls.length, 1, "the refused read never reached the link");
  } finally { await h.close(); }
  h = await harness({ agents: [] });
  try { const r = await h.signed(); assert.equal(r.status, 403); assert.equal(r.json.code, "LEDGER_AGENT_NOT_ALLOWED"); assert.equal(h.link.calls.length, 0); } finally { await h.close(); }
});

test("r6: answers are projected to the fields the correlator reads, other agents' rows dropped, size capped", async () => {
  const row = { eventType: "tool_action", schemaVersion: 1, eventId: "ev1", sequence: 7, sourceSequence: 7, occurredAt: T0, kind: "tool_action", action: "tool.action.started", status: "started",
    actor: { type: "agent", id: "mizan" }, redaction: "metadata_only", agentId: "mizan", runId: "run-1", toolCallId: "sha256:ab", toolName: "broker__web_fetch", sessionKey: "agent:mizan:hook:s1",
    args: { secret: "LEAK" }, result: "LEAK", summary: "LEAK" };
  const inspect = { schemaVersion: 1, run: { runId: "run-1", status: "running", prompt: "LEAK" }, decisionDisplays: [{ text: "LEAK" }],
    identity: { state: "present", context: { runId: "run-1", sessionKey: "LEAK", agentPrincipal: { kind: "agent", principalRef: "mizan", displayName: "LEAK" }, owner: "LEAK" } } };
  let h = await harness({ link: fakeLink({ answer: (m) => (m === "audit.activity.list" ? { events: [row, { ...row, agentId: "rawaj", eventId: "ev2" }, "junk", { ...row, sessionKey: "s".repeat(600) }], nextCursor: "LEAK" } : inspect) }) });
  try {
    const r = await h.signed();
    assert.equal(r.status, 200, r.text); assert.ok(h.respSigOk(r)); assert.ok(!r.text.includes("LEAK"), r.text);
    assert.deepEqual(r.json.result.events[0], { eventType: "tool_action", eventId: "ev1", sequence: 7, occurredAt: T0, kind: "tool_action", action: "tool.action.started", status: "started",
      agentId: "mizan", runId: "run-1", toolCallId: "sha256:ab", toolName: "broker__web_fetch", sessionKey: "agent:mizan:hook:s1" });
    assert.equal(r.json.result.events.length, 2, "the other agent's row and the junk row are dropped");
    assert.equal(r.json.result.events[1].sessionKey, undefined, "an oversized field is dropped (the correlator then refuses: fail closed)");
    const i = await h.signed({ method: "audit.run.inspect", params: { runId: "run-1" } });
    assert.equal(i.status, 200); assert.ok(!i.text.includes("LEAK"), i.text);
    assert.deepEqual(i.json.result, { identity: { state: "present", context: { runId: "run-1", agentPrincipal: { kind: "agent", principalRef: "mizan" } } } });
  } finally { await h.close(); }
  h = await harness({ link: fakeLink({ answer: () => ({ identity: { state: "present", context: { runId: "r", agentPrincipal: { kind: "agent", principalRef: "rawaj" } } } }) }) });
  try { const i = await h.signed({ method: "audit.run.inspect", params: { runId: "r" } }); assert.deepEqual(i.json.result, { identity: { state: "unknown" } }, "a principal outside the list is not disclosed"); } finally { await h.close(); }
  h = await harness({ link: fakeLink({ answer: () => "not an object" }) });
  try { const r = await h.signed(); assert.equal(r.status, 502); assert.equal(r.json.code, "LEDGER_GATEWAY_ERROR"); assert.ok(h.respSigOk(r)); } finally { await h.close(); }
  h = await harness({ maxResponse: 300, link: fakeLink({ answer: () => ({ events: [row, row, row] }) }) });
  try { const r = await h.signed(); assert.equal(r.status, 502); assert.equal(r.json.code, "LEDGER_RESPONSE_TOO_LARGE"); assert.ok(h.respSigOk(r)); } finally { await h.close(); }
});

test("r6: the wrapper (src/server.js) exits non-zero when the configured ledger cannot listen, and warns without the exec sandbox", { timeout: 60_000 }, async () => {
  const { spawn } = await import("node:child_process");
  const fs = await import("node:fs"); const os = await import("node:os"); const path = await import("node:path"); const net = await import("node:net");
  const freePort = () => new Promise((r) => { const s = net.createServer(); s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => r(p)); }); });
  const squatter = net.createServer(); await new Promise((r) => squatter.listen(0, "127.0.0.1", r));   // another process holds the ledger port
  const T = fs.mkdtempSync(path.join(os.tmpdir(), "basht-ledger-listen-"));
  const env = { ...process.env };
  for (const k of Object.keys(env)) if (k.startsWith("RAILWAY_") || k.startsWith("OPENCLAW_") || k.startsWith("BASHT_")) delete env[k];
  const ROOT = path.dirname(path.dirname(new URL(import.meta.url).pathname));
  const child = spawn(process.execPath, [path.join(ROOT, "src", "server.js")], { cwd: ROOT, stdio: ["ignore", "pipe", "pipe"], env: { ...env,
    PORT: String(await freePort()), INTERNAL_GATEWAY_PORT: String(await freePort()), OPENCLAW_STATE_DIR: path.join(T, "state"), OPENCLAW_WORKSPACE_DIR: path.join(T, "ws"),
    OPENCLAW_GATEWAY_TOKEN: "synthetic-gateway-token-for-ledger-tests", SETUP_PASSWORD: "synthetic-setup-password-0123", OPENCLAW_PERSONA_SEED: "0",
    BASHT_AUDIT_LEDGER_SECRET: SECRET, BASHT_AUDIT_LEDGER_PORT: String(squatter.address().port), BASHT_AUDIT_LEDGER_BIND: "127.0.0.1",
    RAILWAY_PRIVATE_DOMAIN: "openclaw.railway.internal", BASHT_HQ_AGENTS: "mizan" } });
  let out = ""; child.stdout.on("data", (d) => (out += d)); child.stderr.on("data", (d) => (out += d));
  try {
    const code = await Promise.race([new Promise((r) => child.once("exit", (c) => r(c))), new Promise((r) => setTimeout(() => r("still running"), 30_000))]);
    assert.equal(code, 1, "fail closed: exit non-zero\n" + out);
    assert.match(out, /audit-ledger endpoint could not listen/);
    assert.match(out, /BASHT_MAIN_EXEC_SANDBOX is not 1/);
    assert.ok(!out.includes(SECRET), "the secret is never logged");
  } finally { if (child.exitCode === null) child.kill("SIGKILL"); squatter.close(); fs.rmSync(T, { recursive: true, force: true }); }
});
