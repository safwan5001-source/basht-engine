// REMOTE MODE of src/office-extract.js (BASHT_DOCS_URL): the engine parses nothing; tools/docs-client/remote_extract.py talks to the private
// basht-docs service. A fake service (Node http) plays the service: frames, busy, errors. Needs only python3 (the client is standard library).
// The real service + real extractor + hostile corpus are proven in tools/docs-service/tests (Python) and on a real Railway machine.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import { createOfficeExtractor, DEFAULT_REMOTE_SCRIPT } from "./office-extract.js";
import { createFilesDeps, requiredSandbox } from "./files-wiring.js";

const py = spawnSync("sh", ["-c", "command -v python3"], { encoding: "utf8" }).stdout.trim();
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "office-remote-test-"));
test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
const input = path.join(tmp, "in.pdf");
fs.writeFileSync(input, "%PDF-1.4 fake");

function frame(header, body = Buffer.alloc(0)) {
  const hb = Buffer.from(JSON.stringify(header));
  const len = Buffer.alloc(4); len.writeUInt32BE(hb.length);
  return Buffer.concat([len, hb, body]);
}
const TOKEN = "t0ken-for-the-fake-service-0123456789abcdefgh";      // 32-256 printable characters, as the real service requires
let handler = (req, res) => { res.statusCode = 500; res.end(); };
const seen = [];
// The fake service verifies the client's request signature the way the real one does (HMAC-SHA256 over method, target, time, nonce, length, body hash)
// and answers 401 otherwise; its answers are signed with the request's nonce (frame trailer / X-Docs-Mac header).
const hmac = (data) => crypto.createHmac("sha256", TOKEN).update(data).digest();
const server = http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const body = Buffer.concat(chunks);
    const m = /^v1:(\d{10}):([0-9a-f]{32}):([0-9a-f]{64})$/.exec(String(req.headers["x-docs-auth"] ?? ""));
    const sha = String(req.headers["x-docs-body-sha256"] ?? "");
    let authOk = false;
    if (m) {
      const want = hmac(["basht-docs-v1", req.method, req.url, m[1], m[2], req.method === "POST" ? String(body.length) : "0", req.method === "POST" ? sha : ""].join("\n")).toString("hex");
      authOk = want === m[3] && (req.method !== "POST" || sha === crypto.createHash("sha256").update(body).digest("hex")) && Math.abs(Date.now() / 1000 - Number(m[1])) < 120;
    }
    req.docsNonce = m ? m[2] : "";
    seen.push({ method: req.method, url: req.url, bytes: body.length, authOk });
    if (!authOk && !req.headers["x-test-skip-auth"]) { res.statusCode = 401; res.end(); return; }
    handler(req, res);
  });
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const url = `http://127.0.0.1:${server.address().port}`;
test.after(() => server.close());

const goodHeader = (extra = {}) => ({ ok: true, meta: { kind: "pdf", truncated: false, warnings: ["ocr_used", "evil"], pages: 2 }, derivativePath: "derivative.md",
  csvPaths: [], profilePath: null, rendered: [], files: [{ name: "derivative.md", size: 5 }], sha256: null,
  sandbox: { level: "seccomp", seccomp: true, landlock: null, noNewPrivs: true, dlopenClosed: true, auditHook: true, uid: 10001 }, stats: { elapsed_s: 0.2 }, ...extra });
const signed = (req, f) => Buffer.concat([f, hmac(`basht-docs-v1-resp\n${req.docsNonce}\n${crypto.createHash("sha256").update(f).digest("hex")}`)]);
const send = (header, body, mangle = (b) => b) => (req, res) => { const f = mangle(signed(req, frame(header, body))); res.setHeader("Content-Type", "application/x-basht-docs"); res.setHeader("Content-Length", f.length); res.end(f); };
const sendJson = (obj, goodMac = true) => (req, res) => { const b = Buffer.from(JSON.stringify(obj)); res.setHeader("Content-Type", "application/json");
  res.setHeader("X-Docs-Mac", goodMac ? hmac(`basht-docs-v1-resp\n${req.docsNonce}\n${crypto.createHash("sha256").update(b).digest("hex")}`).toString("hex") : "00".repeat(32)); res.end(b); };
const ex = (extra = {}) => createOfficeExtractor({ python: py, docsUrl: url, docsToken: TOKEN, stateDir: tmp, ...extra });

test("remote mode: officeAvailable needs no local worker; the result is the service's, reduced to the contract", async () => {
  const e = ex();
  assert.equal(e.officeAvailable(), true);
  handler = send(goodHeader(), Buffer.from("hello"));
  const outDir = path.join(tmp, "o1", "out");
  const r = await e.extractFile({ path: input, kind: "pdf", outDir });
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal(r.derivativePath, path.join(outDir, "derivative.md"));
  assert.equal(fs.readFileSync(r.derivativePath, "utf8"), "hello");
  assert.deepEqual(r.meta.warnings, ["ocr_used"], "unknown warning codes are dropped");
  assert.equal(r.sandbox.level, "seccomp");
  assert.match(seen.at(-1).url, /^\/extract\?kind=pdf/);
  assert.equal(seen.at(-1).bytes, 13, "the raw file bytes are what is sent");
  assert.equal(seen.at(-1).authOk, true, "every request carries a valid signature");
});

test("remote mode: no usable token = the extractor is unavailable and NOTHING is sent (fail closed)", async () => {
  const before = seen.length;
  for (const tok of ["", "short", "has space in it ".repeat(4)]) {
    const e = createOfficeExtractor({ python: py, docsUrl: url, docsToken: tok, stateDir: tmp });
    assert.equal(e.officeAvailable(), false, JSON.stringify(tok));
    const r = await e.extractFile({ path: input, kind: "pdf", outDir: path.join(tmp, "nt", "out") });
    assert.deepEqual([r.ok, r.error], [false, "engine_unavailable"]);
  }
  assert.equal(seen.length, before, "not one request left this process");
});

test("remote mode: an answer without the service's signature is refused and commits nothing", async () => {
  const e = ex();
  const run = (n) => e.extractFile({ path: input, kind: "pdf", outDir: path.join(tmp, n, "out") });
  handler = send(goodHeader(), Buffer.from("hello"), (b) => Buffer.concat([b.subarray(0, b.length - 32), Buffer.alloc(32, 1)]));   // wrong trailer
  let r = await run("m1");
  assert.deepEqual([r.ok, r.error], [false, "engine_unavailable"]);
  assert.equal(fs.existsSync(path.join(tmp, "m1", "out")), false);
  handler = send(goodHeader(), Buffer.from("hello"), (b) => b.subarray(0, b.length - 32));                                         // no trailer
  r = await run("m2");
  assert.deepEqual([r.ok, r.error], [false, "engine_unavailable"]);
  assert.equal(fs.existsSync(path.join(tmp, "m2", "out")), false);
  handler = send(goodHeader(), Buffer.from("hello"), (b) => { const c = Buffer.from(b); c[c.length - 40] ^= 1; return c; });          // a bit flipped in the body
  r = await run("m3");
  assert.deepEqual([r.ok, r.error], [false, "engine_unavailable"]);
  assert.equal(fs.existsSync(path.join(tmp, "m3", "out")), false);
  const wrong = createOfficeExtractor({ python: py, docsUrl: url, docsToken: "x".repeat(40), stateDir: tmp });                       // 401 from the service
  r = await wrong.extractFile({ path: input, kind: "pdf", outDir: path.join(tmp, "m4", "out") });
  assert.deepEqual([r.ok, r.error], [false, "engine_unavailable"]);
  const p = await (async () => { handler = sendJson({ python: true, imports: true, ocr: true, langs: [], sandbox: { level: "seccomp" } }, false); return e.probeOffice(); })();
  assert.notEqual(p.imports, true, "an unsigned probe answer is not believed");
  assert.equal(e.sandboxLevel(), null);
});

test("remote mode: busy (503), a refusal, an unreachable service, a malformed frame: closed codes, nothing committed", async () => {
  const e = ex();
  const run = (n) => e.extractFile({ path: input, kind: "pdf", outDir: path.join(tmp, n, "out") });
  handler = (req, res) => { res.statusCode = 503; res.setHeader("Content-Type", "application/json"); res.end('{"ok":false,"error":"busy"}'); };
  let r = await run("b1");
  assert.deepEqual([r.ok, r.error, r.retryAfter], [false, "busy", 5]);
  handler = send({ ok: false, error: "encrypted", reason: "password_protected", meta: { kind: "pdf" } });
  r = await run("b2");
  assert.deepEqual([r.ok, r.error, r.reason], [false, "encrypted", "password_protected"]);
  handler = send(goodHeader({ files: [{ name: "../escape.md", size: 5 }], derivativePath: "../escape.md" }), Buffer.from("hello"));
  r = await run("b3");
  assert.deepEqual([r.ok, r.error], [false, "engine_unavailable"]);
  assert.equal(fs.existsSync(path.join(tmp, "b3", "out")), false);
  assert.equal(fs.existsSync(path.join(tmp, "escape.md")), false);
  const dead = createOfficeExtractor({ python: py, docsUrl: "http://127.0.0.1:1", docsToken: TOKEN, stateDir: tmp });
  r = await dead.extractFile({ path: input, kind: "pdf", outDir: path.join(tmp, "b4", "out") });
  assert.deepEqual([r.ok, r.error], [false, "engine_unavailable"]);
});

test("remote mode: the probe reads the SERVICE's level and OCR; until then the capability is off, never assumed", async () => {
  const e = ex();
  assert.equal(e.sandboxLevel(), null);
  assert.equal(e.ocrAvailable(), false);
  handler = sendJson({ version: "1.0.0", python: true, imports: true, ocr: true, langs: ["ara", "eng"],
    sandbox: { level: "seccomp", seccomp: true, landlock: null, noNewPrivs: true, dlopenClosed: true, auditHook: true, uid: 10001 } });
  const p = await e.probeOffice();
  assert.equal(p.imports, true);
  assert.equal(e.sandboxLevel().level, "seccomp");
  assert.equal(e.ocrAvailable(), true);
  assert.equal(seen.at(-1).url, "/probe");
});

test("remote mode: a malformed BASHT_DOCS_URL means the extractor is UNAVAILABLE — never a local parser (review #4)", async () => {
  fs.writeFileSync(path.join(tmp, "plain.txt"), "hello");
  for (const bad of ["ftp://x", "http://u:p@h:1", "http://h:1/path", "http://h:1/?q=1", "nonsense", "basht-docs.railway.internal:8080"]) {
    // NO `script` option: the default script must be the remote client whatever the URL looks like
    const e = createOfficeExtractor({ python: py, docsUrl: bad, stateDir: tmp });
    assert.equal(e.officeAvailable(), false, bad);
    for (const [file, kind] of [[input, "pdf"], [path.join(tmp, "plain.txt"), "txt"]]) {
      const r = await e.extractFile({ path: file, kind, outDir: path.join(tmp, "bad", "out") });
      assert.equal(r.ok, false, `${bad} ${kind}`);
      assert.equal(r.error, "engine_unavailable", `${bad} ${kind}`);
    }
  }
});

test("required level in the remote layout: seccomp by default, kernel if asked, never lower; unchanged without a service", () => {
  assert.equal(requiredSandbox({ BASHT_DOCS_URL: url }), "seccomp");
  assert.equal(requiredSandbox({ BASHT_DOCS_URL: url, OFFICE_REQUIRE_SANDBOX: "kernel" }), "kernel");
  assert.equal(requiredSandbox({ BASHT_DOCS_URL: url, OFFICE_REQUIRE_SANDBOX: "audit-hook-only" }), "seccomp");
  assert.equal(requiredSandbox({ BASHT_DOCS_URL: url, OFFICE_REQUIRE_SANDBOX: "x" }), "seccomp");
  assert.equal(requiredSandbox({}), "kernel");
  assert.equal(requiredSandbox({ OFFICE_REQUIRE_SANDBOX: "seccomp" }), "seccomp");
});

test("wiring: with BASHT_FILES on and a service URL, documents are on only after the SERVICE's probe proves the level", async () => {
  handler = sendJson({ python: true, imports: true, ocr: false, langs: [],
    sandbox: { level: "seccomp", seccomp: true, landlock: null, noNewPrivs: true, dlopenClosed: true, uid: 10001 } });
  const state = fs.mkdtempSync(path.join(tmp, "state-"));
  const deps = createFilesDeps({ env: { BASHT_FILES: "on", BASHT_DOCS_URL: url, BASHT_DOCS_TOKEN: TOKEN, OFFICE_PYTHON: py }, stateDir: state, workspaceDir: path.join(tmp, "ws") });
  assert.equal(deps.extractor.capabilities().office, false, "off until the probe has reported");
  const t = Date.now() + 10_000;
  while (!deps.extractor.capabilities().office && Date.now() < t) await new Promise((r) => setTimeout(r, 100));
  assert.equal(deps.extractor.capabilities().office, true);
  assert.equal(deps.extractor.capabilities().ocr, false, "the service said no OCR: not advertised");
});
