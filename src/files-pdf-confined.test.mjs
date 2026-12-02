// Owner decision 2026-12-02 (no exceptions): a PDF is a document like the Office kinds. It is read ONLY by the confined extractor, which is on only
// while the required isolation is proven; nothing else in the engine parses it, and the PDF itself is never sent to the model.
import test from "node:test";
import assert from "node:assert/strict";
import os from "node:os";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createFilesDeps } from "./files-wiring.js";
import { createFilesService } from "./app-bridge-files.js";
import { makePdf } from "./fixtures/files-fixtures.mjs";
import { fakePdfExtract } from "./fixtures/files-bridge-fixtures.mjs";

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "pdfc-"));
const settle = () => new Promise((r) => setTimeout(r, 20));
/** The extractor the wiring builds around ENG-2's instance, with a probe that reports `level` (null = the probe fails). */
function office(level) {
  let lvl = null; const calls = [];
  return { calls, officeAvailable: () => true, ocrAvailable: () => true, sandboxLevel: () => lvl,
    probeOffice: async () => { await new Promise((r) => setTimeout(r, 5)); lvl = level ? { level } : null; return {}; },
    async extractFile({ path: p, kind, outDir }) {
      calls.push(kind);
      const r = fakePdfExtract(fs.readFileSync(p));
      if (r.error) return { ok: false, error: r.error };
      const d = path.join(outDir, "derived.md"); fs.writeFileSync(d, r.text);
      return { ok: true, derivativePath: d, meta: r.meta };
    } };
}
async function service(level, env = {}) {
  const o = office(level);
  const dir = tmp();
  const d = createFilesDeps({ env: { BASHT_FILES: "on", ...env }, stateDir: dir, workspaceDir: tmp(), officeFactory: () => o });
  await settle();
  const svc = createFilesService({ stateDir: dir, extractor: d.extractor, sweeper: false });
  const stage = async (bytes) => { const w = svc.store.beginUpload(); await w.append(bytes); w.finish(); return w; };
  return { o, svc, stage };
}

test("isolation below the required level (or not proven): PDF is not offered, is refused, and nothing opens it", async () => {
  for (const level of ["seccomp", "audit-hook-only", null]) {
    const { o, svc, stage } = await service(level);
    assert.ok(!svc.kinds().includes("pdf"), `${level}: PDF not offered`);
    assert.deepEqual(svc.kinds(), ["txt", "md", "csv", "json"], String(level));
    assert.ok(!svc.features().includes("files.office.v1") && !svc.features().includes("files.ocr.v1"), String(level));
    const w = await stage(makePdf(["secret text"]));
    assert.deepEqual(await svc.inspect(w.partPath, null), { error: "engine_unavailable" }, String(level));
    assert.deepEqual(await svc.inspect(w.partPath, "pdf"), { error: "engine_unavailable" }, `${level} (strict hint)`);
    assert.deepEqual(o.calls, [], `${level}: the extractor never ran, and there is no other parser to run`);
    await w.abort();
  }
});

test("kernel isolation proven: PDF is offered and read through the extractor only; the extractor's text is the derivative", async () => {
  const { o, svc, stage } = await service("kernel");
  assert.ok(svc.kinds().includes("pdf"));
  const w = await stage(makePdf(["page one", "page two"]));
  const r = await svc.inspect(w.partPath, null);
  assert.equal(r.kind, "pdf");
  assert.deepEqual(o.calls, ["pdf"], "one extractor call, kind pdf");
  assert.deepEqual([r.extract.pages, r.extract.pagesRead, r.extract.textLayer, r.extract.warnings], [2, 2, "full", []]);
  assert.match(fs.readFileSync(r.derivativePath, "utf8"), /UNTRUSTED DATA[\s\S]*page one/);
  r.cleanup(); await w.abort();
  // a corrupt PDF: the extractor's verdict, mapped to the closed list
  const bad = await stage(Buffer.from("%PDF-1.4\ngarbage"));
  assert.deepEqual(await svc.inspect(bad.partPath, null), { error: "corrupt" });
  await bad.abort();
});

test("an explicit, documented downgrade is the only way to relax it (seccomp required: seccomp suffices)", async () => {
  const { svc } = await service("seccomp", { OFFICE_REQUIRE_SANDBOX: "seccomp" });
  assert.ok(svc.kinds().includes("pdf"));
});

test("no in-process PDF parser is left anywhere in the engine's source (a regression guard)", () => {
  const root = path.dirname(fileURLToPath(import.meta.url));
  const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? (e.name === "fixtures" ? [] : walk(path.join(d, e.name))) : [path.join(d, e.name)]));
  const files = walk(root).filter((f) => /\.(m?js)$/.test(f) && !f.endsWith(".test.mjs"));
  const hits = files.filter((f) => /clawpdf|openPdf|pdfjs|pdf-parse|pdf-lib|pdfium/i.test(fs.readFileSync(f, "utf8"))).map((f) => path.relative(root, f));
  assert.deepEqual(hits, [], "a PDF is opened only by tools/office (confined)");
  assert.ok(!fs.existsSync(path.join(root, "files-precheck-worker.js")));
});
