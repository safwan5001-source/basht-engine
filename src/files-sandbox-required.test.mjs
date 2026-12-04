// Owner decision 2026-12-02: documents are parsed only under the required isolation (default "kernel"); the level is READ from the extractor.
import test from "node:test";
import assert from "node:assert/strict";
import os from "node:os";
import fs from "node:fs";
import path from "node:path";
import { createFilesDeps, requiredSandbox } from "./files-wiring.js";

const fakeOffice = (level) => {
  let lvl = null; const calls = { probe: 0, extract: 0 };
  return { calls, officeAvailable: () => true, ocrAvailable: () => true, sandboxLevel: () => lvl,
    probeOffice: async () => { calls.probe++; await new Promise((r) => setTimeout(r, 5)); lvl = level ? { level } : null; return {}; }, extractFile: async () => { calls.extract++; return { ok: true, meta: {} }; } };
};
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "sbx-"));
const deps = (level, env = {}) => { const o = fakeOffice(level); const d = createFilesDeps({ env: { BASHT_FILES: "on", ...env }, stateDir: tmp(), workspaceDir: tmp(), officeFactory: () => o }); return { o, d }; };
const settle = () => new Promise((r) => setTimeout(r, 20));

test("required level defaults to kernel; unknown values fall back to kernel", () => {
  assert.equal(requiredSandbox({}), "kernel"); assert.equal(requiredSandbox({ OFFICE_REQUIRE_SANDBOX: "nonsense" }), "kernel");
  assert.equal(requiredSandbox({ OFFICE_REQUIRE_SANDBOX: "seccomp" }), "seccomp");
  for (const proto of ["toString", "constructor", "__proto__", "hasOwnProperty"]) assert.equal(requiredSandbox({ OFFICE_REQUIRE_SANDBOX: proto }), "kernel", proto);   // not levels
});

test("kernel isolation reported: the extractor is on and runs", async () => {
  const { o, d } = deps("kernel"); await settle();
  assert.deepEqual(d.extractor.capabilities(), { office: true, ocr: true });
  assert.equal((await d.extractor.extract({ path: "x", kind: "docx" })).ok, true); assert.equal(o.calls.extract, 1);
});

test("a lower level than required: no capability and the document is never parsed", async () => {
  for (const level of ["seccomp", "audit-hook-only", null]) {
    const { o, d } = deps(level); await settle();
    assert.deepEqual(d.extractor.capabilities(), { office: false, ocr: false }, String(level));
    const r = await d.extractor.extract({ path: "x", kind: "docx" });
    assert.deepEqual([r.ok, r.error], [false, "engine_unavailable"]); assert.equal(o.calls.extract, 0, "the parser never ran");
  }
});

test("an explicit downgrade is honoured, and the level is not trusted before the probe reports it", async () => {
  const { d } = deps("seccomp", { OFFICE_REQUIRE_SANDBOX: "seccomp" });
  assert.deepEqual(d.extractor.capabilities(), { office: false, ocr: false }, "before the probe answered: off");
  await settle(); assert.equal(d.extractor.capabilities().office, true);
});
