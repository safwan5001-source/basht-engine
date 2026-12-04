// REMOTE MODE of src/office-extract.js (BASHT_DOCS_URL): the engine parses nothing; tools/docs-client/remote_extract.py talks to the private
// basht-docs service. A fake service (Node http) plays the service: frames, busy, errors. Needs only python3 (the client is standard library).
// The real service + real extractor + hostile corpus are proven in tools/docs-service/tests (Python) and on a real Railway machine.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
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
let handler = (req, res) => { res.statusCode = 500; res.end(); };
const seen = [];
const server = http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => { seen.push({ method: req.method, url: req.url, bytes: Buffer.concat(chunks).length }); handler(req, res); });
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const url = `http://127.0.0.1:${server.address().port}`;
test.after(() => server.close());

const goodHeader = (extra = {}) => ({ ok: true, meta: { kind: "pdf", truncated: false, warnings: ["ocr_used", "evil"], pages: 2 }, derivativePath: "derivative.md",
  csvPaths: [], profilePath: null, rendered: [], files: [{ name: "derivative.md", size: 5 }], sha256: null,
  sandbox: { level: "seccomp", seccomp: true, landlock: null, noNewPrivs: true, dlopenClosed: true, auditHook: true, uid: 10001 }, stats: { elapsed_s: 0.2 }, ...extra });
const send = (header, body) => (req, res) => { const f = frame(header, body); res.setHeader("Content-Type", "application/x-basht-docs"); res.setHeader("Content-Length", f.length); res.end(f); };
const ex = (extra = {}) => createOfficeExtractor({ python: py, docsUrl: url, stateDir: tmp, ...extra });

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
  const dead = createOfficeExtractor({ python: py, docsUrl: "http://127.0.0.1:1", stateDir: tmp });
  r = await dead.extractFile({ path: input, kind: "pdf", outDir: path.join(tmp, "b4", "out") });
  assert.deepEqual([r.ok, r.error], [false, "engine_unavailable"]);
});

test("remote mode: the probe reads the SERVICE's level and OCR; until then the capability is off, never assumed", async () => {
  const e = ex();
  assert.equal(e.sandboxLevel(), null);
  assert.equal(e.ocrAvailable(), false);
  handler = (req, res) => { res.setHeader("Content-Type", "application/json"); res.end(JSON.stringify({ version: "1.0.0", python: true, imports: true, ocr: true, langs: ["ara", "eng"],
    sandbox: { level: "seccomp", seccomp: true, landlock: null, noNewPrivs: true, dlopenClosed: true, auditHook: true, uid: 10001 } })); };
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
  handler = (req, res) => { res.setHeader("Content-Type", "application/json"); res.end(JSON.stringify({ python: true, imports: true, ocr: false, langs: [],
    sandbox: { level: "seccomp", seccomp: true, landlock: null, noNewPrivs: true, dlopenClosed: true, uid: 10001 } })); };
  const state = fs.mkdtempSync(path.join(tmp, "state-"));
  const deps = createFilesDeps({ env: { BASHT_FILES: "on", BASHT_DOCS_URL: url, OFFICE_PYTHON: py }, stateDir: state, workspaceDir: path.join(tmp, "ws") });
  assert.equal(deps.extractor.capabilities().office, false, "off until the probe has reported");
  const t = Date.now() + 10_000;
  while (!deps.extractor.capabilities().office && Date.now() < t) await new Promise((r) => setTimeout(r, 100));
  assert.equal(deps.extractor.capabilities().office, true);
  assert.equal(deps.extractor.capabilities().ocr, false, "the service said no OCR: not advertised");
});
