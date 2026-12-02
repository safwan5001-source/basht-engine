// B7 (CONTRACT §1, §2.3): the byte sniff (closed list of kinds, bytes over names), the text and PDF pre-checks, the Extract shape.
// The PDF pre-check runs against a fake clawpdf always, and against the REAL clawpdf when it can be found (the engine's installation,
// or BASHT_TEST_CLAWPDF_DIR); fixtures are built at run time.
import assert from "node:assert/strict";
import { test } from "node:test";
import { ENGINE_MAX_CHARS, TEXT_WARN_CHARS, WARNING_CODES, cleanExtract, defaultClawpdfDirs, findClawpdfUrl, loadClawpdf, precheckPdf, precheckPdfIsolated, precheckText, sniffKind, zipNames } from "./files-precheck.js";
import { docx, makeOle, makePdf, makeZip, pptx, xlsx } from "./fixtures/files-fixtures.mjs";

const B = (s) => Buffer.from(s);

test("sniff: the bytes decide; a hint only picks among text kinds and must agree with the bytes otherwise", () => {
  const cases = [
    [makePdf(["hello"]), null, { kind: "pdf" }],
    [makePdf(["hello"]), "pdf", { kind: "pdf" }],
    [makePdf(["hello"]), "txt", { error: "unsupported_type" }], // a PDF declared as text
    [B("plain words\n"), null, { kind: "txt" }],
    [B("plain words\n"), "md", { kind: "md" }],
    [B("a,b\n1,2\n"), "csv", { kind: "csv" }],
    [B('{"a":[1,2]}'), null, { kind: "json" }],
    [B('{"a":'), null, { kind: "txt" }],
    [B('{"a":1}'), "json", { kind: "json" }],
    [B("plain"), "pdf", { error: "unsupported_type" }], // text declared as PDF (lab L1-g3)
    [B("plain"), "docx", { error: "unsupported_type" }],
    [B("plain"), "exe", { error: "unsupported_type" }],
    [B(""), null, { error: "empty" }],
    [Buffer.concat([B("MZ"), Buffer.alloc(64)]), "txt", { error: "unsupported_type" }], // a binary renamed .txt (NUL bytes)
    [B("<!DOCTYPE html><script>x</script>"), "txt", { error: "unsupported_type" }],
    [B("﻿<html><body>x"), null, { error: "unsupported_type" }],
    [B('<?xml version="1.0"?>\n<svg xmlns="http://www.w3.org/2000/svg"/>'), null, { error: "unsupported_type" }],
    [B("{\\rtf1\\ansi x}"), null, { error: "unsupported_type" }],
    [docx(), null, { kind: "docx" }], [docx(), "docx", { kind: "docx" }], [docx(), "xlsx", { error: "unsupported_type" }],
    [xlsx(), null, { kind: "xlsx" }], [pptx(), null, { kind: "pptx" }],
    [docx({ "word/vbaProject.bin": "x" }), null, { error: "macro_rejected" }], // docm
    [xlsx({ "xl/vbaProject.bin": "x" }), "xlsx", { error: "macro_rejected" }], // xlsm
    [pptx({ "ppt/activeX/activeX1.bin": "x" }), null, { error: "macro_rejected" }],
    [docx({ "../evil.txt": "x" }), null, { error: "unsafe" }],
    [makeZip({ "a.txt": "x" }), null, { error: "unsupported_type" }], // a plain archive
    [makeZip({ "xl/workbook.bin": "x" }), null, { error: "unsupported_type" }], // xlsb
    [Buffer.concat([B("PK\x03\x04"), Buffer.alloc(40, 1)]), null, { error: "corrupt" }], // no central directory
    [makeOle(["Root Entry", "Workbook"]), "xls", { kind: "xls" }],
    [makeOle(["Root Entry", "Workbook"]), null, { kind: "xls" }],
    [makeOle(["Root Entry", "Workbook", "_VBA_PROJECT"]), "xls", { error: "macro_rejected" }],
    [makeOle(["Root Entry", "EncryptedInfo", "EncryptedPackage"]), "xlsx", { error: "encrypted" }], // a password-protected xlsx
    [makeOle(["Root Entry", "WordDocument"]), null, { error: "unsupported_type" }], // legacy .doc
    [makeOle(["Root Entry", "PowerPoint Document"]), null, { error: "unsupported_type" }], // legacy .ppt
  ];
  for (const [buf, hint, want] of cases) assert.deepEqual(sniffKind(buf, hint), want, `${buf.subarray(0, 12).toString("latin1")} / ${hint}`);
  assert.equal(zipNames(Buffer.from("nothing")), null);
});

test("text pre-check: chars, the 55,000 warning, Windows-1256 Arabic transcoded (warning), malformed json refused", () => {
  assert.deepEqual(precheckText(B("hello"), "txt").extract, { kind: "txt", truncated: false, warnings: [], chars: 5, charsRead: 5 });
  const long = precheckText(B("ا".repeat(TEXT_WARN_CHARS)), "md").extract;
  assert.deepEqual([long.truncated, long.warnings, long.chars, long.charsRead], [true, ["text_truncated"], TEXT_WARN_CHARS, TEXT_WARN_CHARS]);
  assert.equal(precheckText(B("x".repeat(70_000)), "txt").extract.charsRead, ENGINE_MAX_CHARS);
  assert.deepEqual(precheckText(B("x".repeat(TEXT_WARN_CHARS - 1)), "txt").extract.warnings, []);
  const cp1256 = Buffer.from([0xc7, 0xe1, 0xd3, 0xe1, 0xc7, 0xe3]); // Arabic in Windows-1256: not UTF-8
  assert.deepEqual(precheckText(cp1256, "csv").extract.warnings, ["transcoded"]);
  assert.deepEqual(precheckText(B('{"a":'), "json"), { error: "corrupt" });
  assert.ok(precheckText(B('﻿{"a":1}'), "json").extract);
});

test("cleanExtract keeps the closed Extract shape only (unknown codes and fields dropped, truncated derived from the codes)", () => {
  const e = cleanExtract({ warnings: ["rows_truncated", "evil", { code: "formulas_uncached" }, "rows_truncated"], rows: 300000, sheets: 3, path: "/data/x", textLayer: "bad", nextCursor: "c:1", extra: 1 }, "xlsx");
  assert.deepEqual(e, { kind: "xlsx", truncated: true, warnings: ["rows_truncated", "formulas_uncached"], sheets: 3, rows: 300000, nextCursor: "c:1" });
  assert.deepEqual(cleanExtract(null, "docx"), { kind: "docx", truncated: false, warnings: [] });
  assert.equal(cleanExtract({ nextCursor: "../../etc" }, "docx").nextCursor, undefined);
  assert.equal(WARNING_CODES.length, 13); assert.ok(WARNING_CODES.includes("transcoded"));
});

/** A fake clawpdf: pages of text ("" = no text layer). */
const fakeLib = (pages, { fail } = {}) => ({
  async openPdf() {
    if (fail) throw Object.assign(new Error(fail === "password" ? "PDF requires a password" : "bad xref"), { name: fail === "password" ? "PdfPasswordError" : "PdfFormatError" });
    return { pageCount: pages.length, getPageText: (n) => pages[n - 1], destroy() {} };
  },
});

test("PDF pre-check (fake clawpdf): pages_truncated over 20 pages, text_truncated from 55,000 chars, scanned_images_only without a text layer", async () => {
  const pdf = makePdf(["x"]);
  assert.deepEqual((await precheckPdf(pdf, fakeLib(["hello"]))).extract, { kind: "pdf", truncated: false, warnings: [], pages: 1, pagesRead: 1, chars: 5, charsRead: 5, textLayer: "full" });
  const thirty = (await precheckPdf(pdf, fakeLib(Array(30).fill("page")))).extract;
  assert.deepEqual([thirty.pages, thirty.pagesRead, thirty.warnings, thirty.truncated], [30, 20, ["pages_truncated"], true]);
  const big = (await precheckPdf(pdf, fakeLib(Array(10).fill("y".repeat(6000))))).extract;
  assert.deepEqual([big.chars, big.charsRead, big.warnings], [60000, 60000, ["text_truncated"]]);
  const scan = (await precheckPdf(pdf, fakeLib(Array(25).fill("")))).extract;
  assert.deepEqual([scan.textLayer, scan.warnings], ["none", ["pages_truncated", "scanned_images_only"]]);
  const mixed = (await precheckPdf(pdf, fakeLib(["a", "", "b"]))).extract;
  assert.deepEqual([mixed.textLayer, mixed.warnings], ["partial", ["scanned_images_only"]], "text pages + a scanned page: flagged, never complete (Codex P2)");
  assert.deepEqual(await precheckPdf(pdf, fakeLib([], { fail: "password" })), { error: "encrypted" });
  assert.deepEqual(await precheckPdf(pdf, fakeLib([], { fail: "format" })), { error: "corrupt" });
  assert.deepEqual(await precheckPdf(pdf, fakeLib([])), { error: "corrupt" });
});

const clawDirs = process.env.BASHT_TEST_CLAWPDF_DIR ? [process.env.BASHT_TEST_CLAWPDF_DIR, ...defaultClawpdfDirs()] : defaultClawpdfDirs();
const realLib = await loadClawpdf(clawDirs);
test("PDF pre-check with the REAL clawpdf (the engine's own library): run-time fixtures", { skip: realLib ? false : "clawpdf not installed here (set BASHT_TEST_CLAWPDF_DIR)" }, async () => {
  const one = (await precheckPdf(makePdf(["hello world"]), realLib)).extract;
  assert.deepEqual([one.pages, one.textLayer, one.warnings], [1, "full", []]);
  const many = (await precheckPdf(makePdf(Array.from({ length: 30 }, (_, i) => `page ${i + 1}`)), realLib)).extract;
  assert.deepEqual([many.pages, many.pagesRead, many.warnings], [30, 20, ["pages_truncated"]]);
  const lines = Array.from({ length: 60 }, () => "w".repeat(95)).join("\n"); // ~5,700 chars a page
  const dense = (await precheckPdf(makePdf(Array(12).fill(lines)), realLib)).extract;
  assert.ok(dense.chars >= 55_000, String(dense.chars)); assert.deepEqual(dense.warnings, ["text_truncated"]);
  const scan = (await precheckPdf(makePdf(["", "", ""]), realLib)).extract;
  assert.deepEqual([scan.textLayer, scan.warnings], ["none", ["scanned_images_only"]]);
  assert.deepEqual(await precheckPdf(Buffer.from("%PDF-1.4\ngarbage"), realLib), { error: "corrupt" });
  // the production path: the same library in a worker thread (review fix 9), a 2,000-page PDF built at run time
  const url = findClawpdfUrl(clawDirs);
  assert.ok(url);
  const huge = (await precheckPdfIsolated(makePdf(Array.from({ length: 2000 }, (_, i) => `p${i}`)), url)).extract;
  assert.deepEqual([huge.pages, huge.pagesRead, huge.warnings], [2000, 20, ["pages_truncated"]]);
  assert.deepEqual(await precheckPdfIsolated(Buffer.from("%PDF-1.4\ngarbage"), url), { error: "corrupt" });
});
