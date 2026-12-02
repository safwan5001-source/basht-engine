// src/office-extract.js: the Node wrapper around tools/office/safe_extract.py.
// Part 1 needs no Python: a fake "python" (a shell script that runs a small Node program) exercises the process handling
// (timeout and abort kill the whole process group, busy, output validation, input validation, never throwing).
// Part 2 runs the real extractor against the generated corpus; it is skipped unless OFFICE_PYTHON points at the office
// venv (CI and the image have it; see docs/BASHT_OFFICE.md).
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createOfficeExtractor, sanitizeMeta, sanitizeSandbox, EXTRACT_ERRORS, EXTRACT_WARNINGS } from "./office-extract.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "office-extract-test-"));
test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

// ---------------------------------------------------------------- fake interpreter
const fakePython = path.join(tmp, "fake-python");
fs.writeFileSync(fakePython, `#!/bin/bash\nexec "${process.execPath}" "$3" "\${@:4}"\n`, { mode: 0o755 });
function fakeScript(name, body) {
  const dir = path.join(tmp, "x-" + name);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "worker.py"), "# placeholder: officeAvailable() checks it exists\n");
  const p = path.join(dir, "safe_extract.py");
  fs.writeFileSync(p, `const argv = process.argv.slice(2); const arg = (k) => argv[argv.indexOf(k) + 1];\n${body}\n`);
  return p;
}
const input = path.join(tmp, "in.docx");
fs.writeFileSync(input, "PK fake bytes");
// alive = exists and is not a zombie (a killed orphan can stay a zombie when PID 1 does not reap, as in some sandboxes)
const alive = (pid) => { try { return fs.readFileSync(`/proc/${pid}/stat`, "utf8").replace(/^.*\) /s, "")[0] !== "Z"; } catch { return false; } };

test("a good result is passed through with the meta reduced to the contract fields", async () => {
  const script = fakeScript("ok", `
    const fs = require("node:fs"); const out = arg("--out"); fs.mkdirSync(out, { recursive: true });
    fs.writeFileSync(out + "/derivative.md", "x");
    console.log(JSON.stringify({ ok: true, derivativePath: out + "/derivative.md", csvPaths: [out + "/csv/a.csv", "/etc/passwd"],
      meta: { kind: "docx", truncated: false, warnings: ["hidden_content", "evil_code", "hidden_content"], blocks: 3, chars: -1,
              nextCursor: "b2", secret: "document text" }, sha256: "a".repeat(64), stats: { elapsed_s: 0.25 } }));`);
  const x = createOfficeExtractor({ python: fakePython, script, stateDir: tmp });
  assert.equal(x.officeAvailable(), true);
  const r = await x.extractFile({ path: input, kind: "docx" });
  assert.equal(r.ok, true);
  assert.equal(r.derivativePath, path.join(tmp, "in.derived", "derivative.md"), "default outDir sits next to the input");
  assert.deepEqual(r.csvPaths, [path.join(tmp, "in.derived", "csv", "a.csv")], "paths outside outDir are dropped");
  assert.deepEqual(r.meta, { kind: "docx", truncated: true, warnings: ["hidden_content"], blocks: 3, nextCursor: "b2" });
  assert.equal(r.stats.elapsedMs, 250);
});

test("the worker's confinement is exposed as reported, never assumed (sandboxLevel)", async () => {
  const mk = (sb) => fakeScript("sb-" + JSON.stringify(sb).length + Math.random(), `
    const fs = require("node:fs"); const out = arg("--out"); fs.mkdirSync(out, { recursive: true }); fs.writeFileSync(out + "/derivative.md", "x");
    console.log(JSON.stringify({ ok: true, derivativePath: out + "/derivative.md", meta: {}, sandbox: ${JSON.stringify(sb)} }));`);
  const x = createOfficeExtractor({ python: fakePython, script: mk({ level: "kernel", seccomp: true, landlock: 7, noNewPrivs: true, dlopenClosed: true, uid: 65534 }), stateDir: tmp });
  assert.equal(x.sandboxLevel(), null, "unknown before anything ran");
  const r = await x.extractFile({ path: input, kind: "docx" });
  assert.deepEqual(r.sandbox, { level: "kernel", seccomp: true, landlock: 7, noNewPrivs: true, dlopenClosed: true, unprivileged: true });
  assert.deepEqual(x.sandboxLevel(), r.sandbox);
  const y = createOfficeExtractor({ python: fakePython, script: mk({ level: "kernel", seccomp: "yes", uid: 0 }), stateDir: tmp });
  const r2 = await y.extractFile({ path: input, kind: "docx" });
  assert.equal(r2.sandbox.seccomp, false, "only a literal true counts");
  assert.equal(r2.sandbox.unprivileged, false);
  assert.equal(sanitizeSandbox({ level: "root-kit" }).level, "audit-hook-only");
  assert.equal(sanitizeSandbox(null), null);
});

test("a derivative path outside the output dir is refused", async () => {
  const script = fakeScript("escape", `console.log(JSON.stringify({ ok: true, derivativePath: "/etc/passwd", meta: {} }));`);
  const r = await createOfficeExtractor({ python: fakePython, script, stateDir: tmp }).extractFile({ path: input, kind: "docx" });
  assert.deepEqual([r.ok, r.error], [false, "engine_unavailable"]);
});

test("closed error codes pass, anything else becomes engine_unavailable; busy carries retryAfter", async () => {
  for (const [code, want] of [["macro_rejected", "macro_rejected"], ["rm -rf", "engine_unavailable"], ["busy", "busy"]]) {
    const script = fakeScript("err-" + want, `console.log(JSON.stringify({ ok: false, error: ${JSON.stringify(code)}, reason: "zip_ratio", meta: { kind: "docx", warnings: [] } }));`);
    const r = await createOfficeExtractor({ python: fakePython, script, stateDir: tmp }).extractFile({ path: input, kind: "docx" });
    assert.equal(r.ok, false);
    assert.equal(r.error, want);
    assert.ok(EXTRACT_ERRORS.includes(r.error));
    if (want === "busy") assert.equal(r.retryAfter, 5);
  }
});

test("garbage or oversized output never throws", async () => {
  for (const body of [`console.log("not json")`, `process.stdout.write("x".repeat(3 * 1024 * 1024))`, `process.exit(3)`]) {
    const script = fakeScript("garbage" + body.length, body);
    const r = await createOfficeExtractor({ python: fakePython, script, stateDir: tmp }).extractFile({ path: input, kind: "docx" });
    assert.deepEqual([r.ok, r.error], [false, "engine_unavailable"]);
  }
});

test("timeout kills the whole process group (grandchildren too) and records a reason-only quarantine entry", async () => {
  const pidFile = path.join(tmp, "grandchild.pid");
  const script = fakeScript("hang", `
    const { spawn } = require("node:child_process"); const c = spawn("/bin/sleep", ["30"], { stdio: "ignore" });
    require("node:fs").writeFileSync(${JSON.stringify(pidFile)}, String(c.pid)); setInterval(() => {}, 1000);`);
  const x = createOfficeExtractor({ python: fakePython, script, stateDir: tmp, timeoutMs: 700 });
  const t = Date.now();
  const r = await x.extractFile({ path: input, kind: "docx" });
  assert.deepEqual([r.ok, r.error, r.reason], [false, "unsafe", "timeout"]);
  assert.ok(Date.now() - t < 5000);
  const gpid = Number(fs.readFileSync(pidFile, "utf8"));
  for (let i = 0; i < 20 && alive(gpid); i++) await new Promise((res) => setTimeout(res, 50));
  assert.equal(alive(gpid), false, "grandchild killed with the group");
  const q = path.join(tmp, "app-quarantine");
  const files = fs.readdirSync(q).filter((f) => f.endsWith(".json"));
  assert.equal(files.length, 1);
  const rec = JSON.parse(fs.readFileSync(path.join(q, files[0]), "utf8"));
  assert.deepEqual(Object.keys(rec).sort(), ["at", "error", "kind", "reason", "v"]);
  assert.equal((fs.statSync(path.join(q, files[0])).mode & 0o777).toString(8), "600");
  assert.equal(x.isBusy(), false);
});

test("an AbortSignal kills the group and resolves 'aborted'; an already aborted signal never spawns", async () => {
  const pidFile = path.join(tmp, "abort.pid");
  const script = fakeScript("abort", `require("node:fs").writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); setInterval(() => {}, 1000);`);
  const x = createOfficeExtractor({ python: fakePython, script, stateDir: tmp });
  const ac = new AbortController();
  setTimeout(() => ac.abort(), 300);
  const r = await x.extractFile({ path: input, kind: "docx", signal: ac.signal });
  assert.deepEqual([r.ok, r.error], [false, "aborted"]);
  await new Promise((res) => setTimeout(res, 100));
  assert.equal(alive(Number(fs.readFileSync(pidFile, "utf8"))), false);
  const r2 = await x.extractFile({ path: input, kind: "docx", signal: AbortSignal.abort() });
  assert.equal(r2.error, "aborted");
});

test("one extraction at a time: a concurrent call is answered busy at once", async () => {
  const script = fakeScript("slow", `setTimeout(() => console.log(JSON.stringify({ ok: false, error: "corrupt", meta: {} })), 600);`);
  const x = createOfficeExtractor({ python: fakePython, script, stateDir: tmp });
  const a = x.extractFile({ path: input, kind: "docx" });
  const t = Date.now();
  const b = await x.extractFile({ path: input, kind: "docx" });
  assert.ok(Date.now() - t < 200);
  assert.deepEqual([b.ok, b.error, b.retryAfter], [false, "busy", 5]);
  assert.equal((await a).error, "corrupt");
  assert.equal((await x.extractFile({ path: input, kind: "docx" })).error, "corrupt", "free again afterwards");
});

test("input validation and a missing interpreter never throw", async () => {
  const x = createOfficeExtractor({ python: fakePython, script: fakeScript("never", `throw new Error("must not run")`), stateDir: tmp });
  for (const [args, code] of [[{ path: "rel/in.docx", kind: "docx" }, "unsupported_type"], [{ path: input, kind: "exe" }, "unsupported_type"],
    [{ path: input + "\0x", kind: "docx" }, "unsupported_type"], [{ path: input, kind: "docx", cursor: "p1;rm" }, "bad_cursor"],
    [{ path: input, kind: "docx", outDir: "relative" }, "unsupported_type"], [null, "unsupported_type"], [undefined, "unsupported_type"],
    [{ path: 42, kind: "pdf" }, "unsupported_type"]]) {
    const r = await x.extractFile(args);
    assert.equal(r.ok, false);
    assert.equal(r.error, code, JSON.stringify(args));
    assert.equal(typeof r.meta, "object");
  }
  const none = createOfficeExtractor({ python: path.join(tmp, "no-such-python"), stateDir: tmp });
  assert.equal(none.officeAvailable(), false);
  assert.equal(none.ocrAvailable(), false);
  assert.equal((await none.extractFile({ path: input, kind: "docx" })).error, "engine_unavailable");
});

test("sanitizeMeta keeps the closed warning set only", () => {
  const m = sanitizeMeta({ kind: "pdf", warnings: [...EXTRACT_WARNINGS, "x"], textLayer: "weird", pages: 3.5, pagesRead: 2 }, "pdf");
  assert.deepEqual(m.warnings, [...EXTRACT_WARNINGS].sort());
  assert.equal(m.textLayer, undefined);
  assert.equal(m.pages, undefined);
  assert.equal(m.pagesRead, 2);
});

// ---------------------------------------------------------------- real extractor (office venv)
const PY = process.env.OFFICE_PYTHON?.trim();
const real = PY && fs.existsSync(PY) && spawnSync(PY, ["-I", "-c", "import openpyxl,docx,pptx,xlsxwriter,pypdf,pypdfium2,PIL"]).status === 0;

test("real extractor: corpus cases through extractFile", { skip: real ? false : "OFFICE_PYTHON (office venv) not available" }, async (t) => {
  const dir = path.join(tmp, "corpus");
  const built = spawnSync(PY, ["-I", path.join(ROOT, "tools/office/tests/make_corpus.py"), dir], { encoding: "utf8", maxBuffer: 1 << 24 });
  assert.equal(built.status, 0, built.stderr);
  const { cases } = JSON.parse(built.stdout);
  const byName = Object.fromEntries(cases.map((c) => [c.name, c]));
  const state = path.join(tmp, "state");
  const x = createOfficeExtractor({ python: PY, stateDir: state });
  assert.equal(x.officeAvailable(), true);
  const probe = await x.probeOffice();
  assert.equal(probe.imports, true);
  assert.ok(probe.sandbox && probe.sandbox.dlopenClosed, "the probe runs a real worker and reports its confinement");
  t.diagnostic(`sandbox on this host: ${JSON.stringify(probe.sandbox)}`);
  assert.deepEqual(x.sandboxLevel(), probe.sandbox);
  const rows = [];
  for (const c of cases) {
    const t0 = Date.now();
    const r = await x.extractFile({ path: c.path, kind: c.kind, outDir: path.join(tmp, "out", c.name) });
    rows.push(`${c.name.padEnd(26)} ${(r.ok ? "ok" : r.error).padEnd(17)} ${String(Date.now() - t0).padStart(6)} ms  rss ${r.stats?.childPeakRssMb ?? "-"} MB`);
    if (c.expect === "fail") assert.equal(r.ok, false, c.name);
    else assert.equal(r.ok ? "ok" : r.error, c.expect, c.name);
    if (r.ok) {
      const md = fs.readFileSync(r.derivativePath, "utf8");
      for (const n of c.needles) assert.ok(md.includes(n), `${c.name}: ${n}`);
      for (const w of c.warnings) assert.ok(r.meta.warnings.includes(w), `${c.name}: ${w}`);
    }
  }
  for (const row of rows) t.diagnostic(row);
  const bomb = await x.extractFile({ path: byName["zip_bomb.xlsx"].path, kind: "xlsx", outDir: path.join(tmp, "out", "bomb2") });
  assert.ok(fs.existsSync(path.join(state, "app-quarantine", `${bomb.sha256}.json`)), "rejected file recorded by hash");
  const first = await x.extractFile({ path: byName["long.pdf"].path, kind: "pdf" });
  assert.deepEqual([first.meta.pages, first.meta.firstPage, first.meta.lastPage, first.meta.nextCursor], [45, 1, 20, "p21"]);
  assert.ok(first.meta.warnings.includes("pages_truncated") && first.meta.truncated);
  const next = await x.extractFile({ path: byName["long.pdf"].path, kind: "pdf", cursor: first.meta.nextCursor });
  assert.deepEqual([next.meta.firstPage, next.meta.lastPage, next.meta.nextCursor], [21, 40, "p41"]);
  assert.notEqual(next.derivativePath, first.derivativePath, "a continuation never overwrites the first chunk");
  const [a, b] = await Promise.all([
    x.extractFile({ path: byName["arabic_report.docx"].path, kind: "docx", outDir: path.join(tmp, "out", "c1") }),
    x.extractFile({ path: byName["arabic_report.docx"].path, kind: "docx", outDir: path.join(tmp, "out", "c2") })]);
  assert.deepEqual([a.ok, b.error], [true, "busy"]);
});

// Codex P2 (PR #3): the isolation level the owner required reaches the Python parent (whose environment is otherwise empty)
test("requireSandbox is forwarded to the extractor's environment (validated); absent or unknown: not set", async () => {
  const script = fakeScript("envreq", `
    const fs = require("node:fs"); const out = arg("--out"); fs.mkdirSync(out, { recursive: true });
    fs.writeFileSync(out + "/derivative.md", "x");
    fs.writeFileSync(out + "/env.txt", String(process.env.OFFICE_REQUIRE_SANDBOX ?? "unset"));
    console.log(JSON.stringify({ ok: true, derivativePath: out + "/derivative.md", meta: {} }));`);
  for (const [opt, want] of [["seccomp", "seccomp"], ["audit-hook-only", "audit-hook-only"], ["kernel", "kernel"], ["bogus", "unset"], [undefined, "unset"]]) {
    const outDir = path.join(tmp, "envout-" + String(opt));
    await createOfficeExtractor({ python: fakePython, script, stateDir: tmp, ...(opt ? { requireSandbox: opt } : {}) }).extractFile({ path: input, kind: "docx", outDir });
    assert.equal(fs.readFileSync(path.join(outDir, "env.txt"), "utf8"), want, String(opt));
  }
});
