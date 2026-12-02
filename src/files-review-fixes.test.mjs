// B7 review fixes (independent review of b7-engine fd42aa8), regression tests that fail without the fixes:
//   1 (HIGH) an aborted upload's queued write must never land in an unrelated file (fd reuse), also through the real route with a
//     single, busy thread pool (UV_THREADPOOL_SIZE=1, child process);
//   3 the footer of a send is <= 900 characters, shortened deterministically;
//   8 a staged file held by a send is never swept between prepare and markSent;
//   9 the PDF pre-check runs in a worker with a timeout: a PDF that stalls the library never stalls the bridge;
//   text encodings: UTF-16 (BOM) and Windows-1256 Arabic accepted as `transcoded`, sent as UTF-8; other non-UTF-8 refused.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { FOOTER_MAX_CHARS, FOOTER_RE, buildFooter, createFilesService } from "./app-bridge-files.js";
import { STAGED_TTL_MS, createFilesStore } from "./files-store.js";
import { decodeText, precheckPdfIsolated, precheckText, sniffKind, textForSend } from "./files-precheck.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const tmp = (p = "basht-rv-") => fs.mkdtempSync(path.join(os.tmpdir(), p));
const busyPool = (n) => Promise.all(Array.from({ length: n }, () => new Promise((r) => crypto.pbkdf2("x", "y", 1_500_000, 32, "sha256", r))));

test("fix 1: abort() with a write still queued closes the descriptor only after it settled: an fd reused by another open() stays clean", async () => {
  for (let round = 0; round < 5; round++) {
    const dir = tmp();
    const st = createFilesStore({ stateDir: dir }).init();
    const w = st.beginUpload();
    const busy = busyPool(8); // every thread of the pool is busy: the write below waits in the queue
    const p = w.append(Buffer.from("UPLOADED-BYTES-FROM-ABORTED-REQUEST\n")).catch((e) => e.code);
    const done = w.abort(); // what the route did on a client abort, without waiting for the queued write
    const victims = [];
    for (let i = 0; i < 4; i++) { const v = path.join(dir, `victim${i}.json`); const fd = fs.openSync(v, "w"); fs.writeSync(fd, '{"ok":true}'); victims.push([v, fd]); }
    await busy; await p; await done;
    for (const [v, fd] of victims) { fs.closeSync(fd); assert.equal(fs.readFileSync(v, "utf8"), '{"ok":true}', `round ${round}: ${path.basename(v)}`); }
    assert.deepEqual(fs.readdirSync(st.stagingDir), [], "the part is gone");
    await assert.rejects(w.append(Buffer.from("late")), { code: "storage" }, "no append after abort");
  }
});

test("fix 1 (route, UV_THREADPOOL_SIZE=1, busy pool, repeated): a client cutting the body never writes into another file", () => {
  const script = `
    import fs from "node:fs"; import crypto from "node:crypto"; import os from "node:os"; import path from "node:path"; import net from "node:net";
    import express from "express";
    import { createFilesService, registerFileRoutes } from ${JSON.stringify(pathToFileURL(path.join(HERE, "app-bridge-files.js")).href)};
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "basht-rv-route-"));
    const service = createFilesService({ stateDir: dir, sweeper: false, pdfLib: null });
    const app = express(); const r = express.Router();
    registerFileRoutes(r, { service, isOpen: () => true, closed: (res) => res.status(404).end(), hashMatchesSignature: () => true, signatureRejected: (res) => res.status(401).end() });
    app.use(r);
    const srv = app.listen(0); await new Promise((ok) => srv.on("listening", ok));
    const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
    const bad = [];
    for (let round = 0; round < 4; round++) {
      const s = net.connect(srv.address().port, "127.0.0.1"); await new Promise((ok) => s.on("connect", ok));
      s.write("POST /files HTTP/1.1\\r\\nHost: x\\r\\nContent-Length: 100000\\r\\nContent-Type: application/octet-stream\\r\\n\\r\\n");
      await sleep(50);
      const busy = new Promise((ok) => crypto.pbkdf2("x", "y", 1_500_000, 32, "sha256", ok));
      s.write("SECRET-UPLOAD-CHUNK-" + round); await sleep(50);
      s.destroy(); await sleep(50);
      const fds = []; for (let i = 0; i < 5; i++) { const v = path.join(dir, "victim" + round + "-" + i + ".json"); const fd = fs.openSync(v, "w"); fs.writeSync(fd, '{"ok":true}'); fds.push([v, fd]); }
      await busy; await sleep(100);
      for (const [v, fd] of fds) { fs.closeSync(fd); if (fs.readFileSync(v, "utf8") !== '{"ok":true}') bad.push(path.basename(v)); }
    }
    for (let i = 0; i < 40 && fs.readdirSync(path.join(dir, "app-staging")).length; i++) await sleep(25);
    console.log(JSON.stringify({ bad, staging: fs.readdirSync(path.join(dir, "app-staging")) }));
    srv.close(); process.exit(0);`;
  const r = spawnSync(process.execPath, ["--input-type=module", "-e", script], { cwd: path.join(HERE, ".."), env: { ...process.env, UV_THREADPOOL_SIZE: "1" }, encoding: "utf8", timeout: 60_000 });
  assert.equal(r.status, 0, r.stderr);
  const out = JSON.parse(r.stdout.trim().split("\n").at(-1));
  assert.deepEqual(out, { bad: [], staging: [] });
});

test("fix 3: buildFooter <= 900 characters with 3 Office files full of warnings; command and coverage kept; deterministic", () => {
  const id = (c) => c.repeat(32);
  const many = { truncated: true, nextCursor: "x12:1234567", warnings: ["hidden_content", "formulas_uncached", "external_links_ignored", "dde_neutralised", "sheets_truncated", "rows_truncated",
    "text_truncated", "ocr_used", "scanned_images_only", "pages_truncated"] };
  const items = ["a", "b", "c"].map((c, i) => ({ rec: { id: id(c), kind: "xlsx", extract: many }, n: i + 1, derived: true }));
  const f = buildFooter(items, true);
  assert.ok(f.length <= FOOTER_MAX_CHARS, String(f.length));
  assert.equal(f, buildFooter(items, true));
  const lines = f.split("\n");
  assert.equal(lines.length, 3);
  lines.forEach((l, i) => {
    assert.ok(l.includes(`basht-extract ${id("abc"[i])}`), "the command stays");
    assert.match(l, /partial \((?:[a-z_]+_truncated, )*[a-z_]+_truncated(?:, [a-z_]+)*(?:, \+\d+)?\)|partial \(\+\d+\)/, "coverage stays; *_truncated first");
  });
  assert.match(`hi\n\n${f}`, FOOTER_RE, "history still strips it");
  // a short footer is not shortened
  const one = buildFooter([{ rec: { id: id("d"), kind: "docx", extract: { warnings: ["hidden_content", "text_truncated"] } }, n: 1, derived: true }], true);
  assert.ok(one.includes("partial (hidden_content, text_truncated)"));
});

test("fix 8: a staged file held by a send survives the sweeper past its expiry until the send is answered; expiry checked once at prepare", async () => {
  let t = 1_000_000_000;
  const dir = tmp();
  const svc = createFilesService({ stateDir: dir, now: () => t, sweeper: false, pdfLib: null });
  const st = svc.store;
  const w = st.beginUpload(); await w.append(Buffer.from("held text")); const fin = w.finish();
  st.commitStaged({ id: fin.id, kind: "txt", size: fin.size, sha256: fin.sha256, extract: { kind: "txt", truncated: false, warnings: [] } });
  t += STAGED_TTL_MS - 1000;
  const p = svc.prepare([fin.id], "55555555-5555-4555-8555-555555555555");
  assert.ok(!p.error, JSON.stringify(p));
  t += 10_000; // expired while the send is under way
  assert.deepEqual(st.sweep(), { parts: 0, staged: 0, orphans: 0 }, "held: not swept");
  svc.markSent(p.records, "55555555-5555-4555-8555-555555555555");
  assert.equal(st.get(fin.id).state, "sent");
  p.release(); p.release(); // idempotent
  assert.equal(st.isHeld(fin.id), false);
  // an unsent expired file is swept once nobody holds it
  const w2 = st.beginUpload(); await w2.append(Buffer.from("other")); const f2 = w2.finish();
  st.commitStaged({ id: f2.id, kind: "txt", size: f2.size, sha256: f2.sha256, extract: null });
  const p2 = svc.prepare([f2.id], "66666666-6666-4666-8666-666666666666");
  t += STAGED_TTL_MS + 1;
  assert.equal(st.sweep().staged, 0);
  p2.release();
  assert.equal(st.sweep().staged, 1);
});

test("fix 5: the message-total rule — native kinds count their ORIGINAL size (also when transcoded), Office the derived text sent", async () => {
  const dir = tmp();
  const svc = createFilesService({ stateDir: dir, sweeper: false, pdfLib: null });
  const st = svc.store;
  const cp = Buffer.from([0xc7, 0xe1, 0xd3, 0xe1, 0xc7, 0xe3, 0x2c, 0x31, 0x0a]); // Windows-1256 "السلام,1"
  const w = st.beginUpload(); await w.append(cp); const fin = w.finish();
  st.commitStaged({ id: fin.id, kind: "csv", size: fin.size, sha256: fin.sha256, extract: { kind: "csv", truncated: false, warnings: ["transcoded"] } });
  const work = tmp(); const der = path.join(work, "d.md"); fs.writeFileSync(der, "# derived text 123");
  const w2 = st.beginUpload(); await w2.append(Buffer.from("PK\x03\x04 office original that is longer than its text")); const f2 = w2.finish();
  st.commitStaged({ id: f2.id, kind: "docx", size: f2.size, sha256: f2.sha256, extract: null, derivativePath: der });
  const p = svc.prepare([fin.id, f2.id], "77777777-7777-4777-8777-777777777777");
  assert.equal(p.bytes, cp.length + Buffer.byteLength("# derived text 123"));
  const sent = Buffer.from(p.attachments[0].content, "base64");
  assert.equal(sent.toString("utf8"), "السلام,1\n", "sent as UTF-8");
  assert.ok(sent.length > cp.length, "the sent bytes differ from the counted original");
  assert.ok(fs.readFileSync(st.originalPath(st.get(fin.id))).equals(cp), "the stored original is unchanged");
  p.release();
});

test("encodings: BOM -> UTF-8/UTF-16, else strict UTF-8, else plausible Windows-1256 Arabic; anything else refused", () => {
  const ar = "الاسم,المبلغ\nمحمد,100\n";
  const u16le = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(ar, "utf16le")]);
  const u16be = Buffer.concat([Buffer.from([0xfe, 0xff]), Buffer.from(ar, "utf16le").swap16()]);
  const cp1256 = Buffer.from([0xc7, 0xe1, 0xc7, 0xd3, 0xe3, 0x2c, 0xc7, 0xe1, 0xe3, 0xc8, 0xe1, 0xdb, 0x0a]);
  assert.deepEqual([decodeText(u16le).text, decodeText(u16le).encoding], [ar, "utf-16le"]);
  assert.deepEqual([decodeText(u16be).text, decodeText(u16be).encoding], [ar, "utf-16be"]);
  assert.equal(decodeText(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(ar)])).transcoded, false);
  assert.equal(decodeText(cp1256).encoding, "windows-1256");
  for (const b of [u16le, cp1256]) {
    assert.deepEqual(sniffKind(b, "csv"), { kind: "csv" });
    assert.deepEqual(precheckText(b, "csv").extract.warnings, ["transcoded"]);
    assert.equal(textForSend(b).buf.toString("utf8"), decodeText(b).text);
  }
  for (const bad of [Buffer.from([0x63, 0x61, 0x66, 0xe9, 0x20, 0xe0]), Buffer.from([0xff, 0xfe, 0x41]), Buffer.concat([Buffer.from("MZ"), Buffer.alloc(30)]), Buffer.from([0x41, 0x01, 0xc7, 0xe1, 0xd3])]) {
    assert.deepEqual(sniffKind(bad, "txt"), { error: "unsupported_type" }, bad.toString("hex"));
  }
});

test("fix 9: the PDF pre-check runs in a worker: a stalling PDF is ended at the timeout (corrupt) and the event loop keeps running", async () => {
  const dir = tmp();
  const lib = path.join(dir, "fake-clawpdf.mjs");
  // a fake library: a PDF carrying %SLOW makes it spin for ever (what a crafted PDF could do to PDFium); %BOOM throws at load
  fs.writeFileSync(lib, `export async function openPdf(u8) {
    const s = Buffer.from(u8).toString("latin1");
    if (s.includes("%SLOW")) { for (;;) { /* stall */ } }
    return { pageCount: s.includes("%MANY") ? 40 : 1, getPageText: () => (s.includes("%SCAN") ? "" : "text"), destroy() {} };
  }`);
  const url = pathToFileURL(lib).href;
  let ticks = 0; const iv = setInterval(() => { ticks++; }, 20);
  const t0 = Date.now();
  const r = await precheckPdfIsolated(Buffer.from("%PDF-1.4 %SLOW"), url, { timeoutMs: 500 });
  clearInterval(iv);
  assert.deepEqual(r, { error: "corrupt", timedOut: true });
  assert.ok(Date.now() - t0 < 5000);
  assert.ok(ticks >= 10, `the main loop kept running (${ticks} ticks)`);
  assert.deepEqual((await precheckPdfIsolated(Buffer.from("%PDF-1.4 %MANY"), url)).extract.warnings, ["pages_truncated"]);
  assert.deepEqual((await precheckPdfIsolated(Buffer.from("%PDF-1.4 %SCAN"), url)).extract.warnings, ["scanned_images_only"]);
  assert.deepEqual(await precheckPdfIsolated(Buffer.from("%PDF-1.4"), pathToFileURL(path.join(dir, "missing.mjs")).href), { error: "engine_unavailable" });
  // through the service: the default path is the worker (a module URL), bounded by pdfTimeoutMs
  const svc = createFilesService({ stateDir: dir, sweeper: false, pdfLib: url, pdfTimeoutMs: 500 });
  const st = svc.store;
  for (const [body, want] of [["%PDF-1.4 %SLOW", { error: "corrupt" }], ["%PDF-1.4 ok", null]]) {
    const w = st.beginUpload(); await w.append(Buffer.from(body)); w.finish();
    const got = await svc.inspect(w.partPath, null);
    if (want) assert.deepEqual(got, want); else assert.equal(got.kind, "pdf");
    await w.abort();
  }
});

// Codex P2 (PR #3): a promotion interrupted after the original was renamed into app-files but before the final metadata was written
test("an interrupted promotion (original renamed, final metadata missing) is completed by get(): the file stays reachable and the bytes are intact", async () => {
  const fs = await import("node:fs"); const os = await import("node:os"); const path = await import("node:path");
  const { createFilesStore } = await import("./files-store.js");
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "promo-"));
  const s = createFilesStore({ stateDir: d, now: () => 5_000 }).init();
  const w = s.beginUpload(); await w.append(Buffer.from("a,b\n1,2\n")); const fin = w.finish();
  const rec = s.commitStaged({ id: fin.id, kind: "csv", size: fin.size, sha256: fin.sha256, extract: { kind: "csv", truncated: false, warnings: [] } });
  fs.renameSync(path.join(s.stagingDir, `${rec.id}.ready`), path.join(s.filesDir, `${rec.id}.csv`)); // the crash: renamed, no final metadata
  assert.equal(fs.existsSync(path.join(s.filesDir, `${rec.id}.meta.json`)), false);
  const again = createFilesStore({ stateDir: d, now: () => 6_000 }).init(); // a restart
  const got = again.get(rec.id);
  assert.ok(got, "reachable after the restart"); assert.equal(got.where, "files"); assert.equal(got.state, "sent");
  assert.equal(fs.readFileSync(again.originalPath(got), "utf8"), "a,b\n1,2\n");
  assert.equal(fs.existsSync(path.join(s.stagingDir, `${rec.id}.ready.json`)), false, "the staged record is gone: nothing left to sweep wrongly");
});

// Codex P2 (PR #3), the exact repro: after the interrupted promotion and a restart, markSent() must ALSO work (not only get())
test("an interrupted promotion: after a restart markSent() returns the recovered sent record (idempotent), the bytes intact, the staged record gone", async () => {
  const fs = await import("node:fs"); const os = await import("node:os"); const path = await import("node:path");
  const { createFilesStore } = await import("./files-store.js");
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "promo2-"));
  const s = createFilesStore({ stateDir: d, now: () => 5_000 }).init();
  const w = s.beginUpload(); await w.append(Buffer.from("a,b\n1,2\n")); const fin = w.finish();
  const rec = s.commitStaged({ id: fin.id, kind: "csv", size: fin.size, sha256: fin.sha256, extract: { kind: "csv", truncated: false, warnings: [] } });
  fs.renameSync(path.join(s.stagingDir, `${rec.id}.ready`), path.join(s.filesDir, `${rec.id}.csv`)); // the crash between the rename and the metadata
  const again = createFilesStore({ stateDir: d, now: () => 6_000 }).init();
  const K = "11111111-1111-4111-8111-111111111111";
  const sent = again.markSent(rec.id, K);                 // used to leave it unrecoverable (get() was null)
  assert.ok(sent, "markSent finds the file");
  assert.equal(sent.where, "files"); assert.equal(sent.state, "sent");
  assert.equal(fs.readFileSync(again.originalPath(sent), "utf8"), "a,b\n1,2\n");
  assert.equal(again.markSent(rec.id, K).where, "files", "idempotent");
  assert.equal(again.get(rec.id).state, "sent");
  assert.equal(fs.existsSync(path.join(s.stagingDir, `${rec.id}.ready.json`)), false);
});

// Independent review (PR #3): the sweeper must FINISH an interrupted promotion, not delete the staged record it needs; and every crash window
// after the original moved (derivative / sheets / metadata still to do) is recovered, with the usage counters right.
test("interrupted promotion + an old staged record + a derivative: a restart's sweep() does not delete it; get() completes it (derivative moved, usage counted)", async () => {
  const fs = await import("node:fs"); const os = await import("node:os"); const path = await import("node:path");
  const { createFilesStore } = await import("./files-store.js");
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "promo3-"));
  let t = 1_000_000;
  const s = createFilesStore({ stateDir: d, now: () => t }).init();
  const w = s.beginUpload(); await w.append(Buffer.from("PK-fake-docx-bytes")); const fin = w.finish();
  const deriv = path.join(d, "derived.md"); fs.writeFileSync(deriv, "# derived text\n");
  const rec = s.commitStaged({ id: fin.id, kind: "docx", size: fin.size, sha256: fin.sha256, extract: { kind: "docx", truncated: false, warnings: [] }, derivativePath: deriv });
  assert.ok(rec.derived);
  // the crash: the ORIGINAL was renamed into app-files; the derivative, the metadata and the staged record are still where staging keeps them
  fs.renameSync(path.join(s.stagingDir, `${rec.id}.ready`), path.join(s.filesDir, `${rec.id}.docx`));
  for (const f of [`${rec.id}.ready.json`, `${rec.id}.ready.md`]) fs.utimesSync(path.join(s.stagingDir, f), new Date(t - 2 * 3600_000), new Date(t - 2 * 3600_000)); // older than PART_TTL_MS
  t += 3 * 3600_000;
  const again = createFilesStore({ stateDir: d, now: () => t }).init();   // the restart ...
  const swept = again.sweep();                                            // ... whose first act is the sweep (startSweeper runs it at once)
  assert.equal(swept.orphans, 0, "the pieces of an interrupted promotion are not orphans");
  const got = again.get(rec.id);
  assert.ok(got && got.where === "files" && got.state === "sent", "completed, not lost");
  assert.equal(fs.readFileSync(again.originalPath(got), "utf8"), "PK-fake-docx-bytes");
  assert.equal(fs.readFileSync(again.derivedPath(got), "utf8"), "# derived text\n", "the derivative came along");
  assert.deepEqual(fs.readdirSync(path.join(d, "app-staging")).filter((f) => f.startsWith(rec.id)), [], "nothing of it is left in staging");
  assert.equal(again.usage().count, 1, "it counts again");
  assert.equal(again.usage().staged.count, 0);
});

test("markSent moves the ORIGINAL first: a failure after it (here the derivative's rename) leaves a state get() recovers", async () => {
  const fsm = await import("node:fs"); const fs = fsm.default; const os = await import("node:os"); const path = await import("node:path");
  const { createFilesStore } = await import("./files-store.js");
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "promo4-"));
  const s = createFilesStore({ stateDir: d, now: () => 5_000 }).init();
  const w = s.beginUpload(); await w.append(Buffer.from("PK-bytes")); const fin = w.finish();
  const deriv = path.join(d, "dv.md"); fs.writeFileSync(deriv, "# dv\n");
  const rec = s.commitStaged({ id: fin.id, kind: "docx", size: fin.size, sha256: fin.sha256, extract: { kind: "docx", truncated: false, warnings: [] }, derivativePath: deriv });
  const K = "11111111-1111-4111-8111-111111111111";
  const orig = fs.renameSync;
  let failed = false;
  fs.renameSync = (a, b) => { if (!failed && String(a).endsWith(".ready.md")) { failed = true; throw Object.assign(new Error("EIO"), { code: "EIO" }); } return orig(a, b); };
  try { assert.throws(() => s.markSent(rec.id, K)); } finally { fs.renameSync = orig; }
  assert.ok(failed, "the derivative's rename was the step that failed");
  assert.ok(fs.existsSync(path.join(s.filesDir, `${rec.id}.docx`)), "the original had moved FIRST");
  const got = s.get(rec.id);                       // get() finishes the job (derivative, metadata, usage)
  assert.ok(got && got.where === "files" && got.state === "sent", "recovered");
  assert.equal(fs.readFileSync(s.derivedPath(got), "utf8"), "# dv\n");
  assert.equal(s.markSent(rec.id, K).where, "files", "and markSent is idempotent after it");
  assert.equal(s.usage().staged.count, 0);
});
