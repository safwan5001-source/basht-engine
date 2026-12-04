// B7 outgoing files (src/outbox-files.js): the `[[file: outbox/…]]` marker route of lab L7, unit + hostile cases.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { OUTBOX_MAX_FILES, OUTBOX_TYPES, createOutbox, extractOutboxFiles, judgeOutboxFile, openOutboxFile, parseOutboxPath } from "./outbox-files.js";

const PDF = Buffer.from("%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n", "latin1");
const ZIP = Buffer.concat([Buffer.from("PK\x03\x04", "latin1"), Buffer.alloc(60, 1)]);
const PNG = Buffer.concat([Buffer.from("\x89PNG\r\n\x1a\n", "latin1"), Buffer.alloc(20, 2)]);
const JPG = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3]);
function ws() {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "outbox-")));
  const w = path.join(root, "ws"), m = path.join(w, "outbox", "2026-12");
  fs.mkdirSync(m, { recursive: true });
  fs.writeFileSync(path.join(w, "MEMORY.md"), "secret memory");
  fs.mkdirSync(path.join(root, "state")); fs.writeFileSync(path.join(root, "state", "openclaw.json"), "{\"token\":1}");
  return { root, w, m };
}
const put = (m, name, data) => { fs.writeFileSync(path.join(m, name), data); return `outbox/2026-12/${name}`; };

test("legit files: listed with opaque deterministic refs, markers stripped, text kept; code fences and inline markers left alone", async () => {
  const { w, m } = ws();
  put(m, "report-7f3.xlsx", ZIP); put(m, "summary.pdf", PDF); put(m, "notes.md", "# hi\n"); put(m, "chart.png", PNG); put(m, "p.jpg", JPG);
  put(m, "d.docx", ZIP); put(m, "s.pptx", ZIP); put(m, "t.csv", "a,b\n1,2\n"); put(m, "x.txt", "plain"); put(m, "j.json", "{}");
  const ob = createOutbox({ workspaceRoot: w, refKey: "k" });
  const text = ["Here is the report.", "[[file: outbox/2026-12/report-7f3.xlsx]]", "", "", "", "and the summary:", "   [[file:outbox/2026-12/summary.pdf]]  ",
    "```", "[[file: outbox/2026-12/notes.md]]", "```", "inline [[file: outbox/2026-12/notes.md]] stays", "[[file: ./outbox/2026-12/chart.png]]\r"].join("\n");
  const r = ob.extractOutboxFiles(text, { messageId: "msg-1" });
  assert.deepEqual(r.files.map((f) => [f.name, f.mime, f.size]), [["report-7f3.xlsx", OUTBOX_TYPES.xlsx, ZIP.length], ["summary.pdf", "application/pdf", PDF.length], ["chart.png", "image/png", PNG.length]]);
  for (const f of r.files) { assert.match(f.ref, /^[0-9a-f]{32}$/); assert.ok(!f.ref.includes("report")); }
  assert.ok(!r.text.includes("[[file: outbox/2026-12/report-7f3.xlsx]]") && !r.text.includes("summary.pdf]]"));
  assert.ok(r.text.includes("```\n[[file: outbox/2026-12/notes.md]]\n```"), "a marker inside a code fence is text");
  assert.ok(r.text.includes("inline [[file: outbox/2026-12/notes.md]] stays"));
  assert.ok(!/\n{3,}/.test(r.text));
  const again = ob.extractOutboxFiles(text, { messageId: "msg-1" });
  assert.deepEqual(again.files.map((f) => f.ref), r.files.map((f) => f.ref), "deterministic for the same message and file");
  const other = ob.extractOutboxFiles(text, { messageId: "msg-2" });
  assert.notEqual(other.files[0].ref, r.files[0].ref, "bound to the message id");
  assert.deepEqual(ob.extractOutboxFiles("no markers here"), { text: "no markers here", files: [], rejected: [] });
  // every allowed kind passes its magic check
  for (const n of ["d.docx", "s.pptx", "t.csv", "x.txt", "j.json", "p.jpg", "notes.md"]) assert.ok(!judgeOutboxFile(`outbox/2026-12/${n}`, { workspaceRoot: w }).error, n);
  // open: an open handle with the right size and type; text kinds carry charset
  const o = await ob.openOutboxFile(r.files[1].ref);
  assert.equal(o.size, PDF.length); assert.equal(o.mime, "application/pdf"); assert.equal(o.name, "summary.pdf");
  assert.deepEqual(await o.fh.readFile(), PDF); await o.fh.close();
  const md = ob.extractOutboxFiles("[[file: outbox/2026-12/x.txt]]").files[0];
  const om = await ob.openOutboxFile(md.ref); assert.equal(om.mime, "text/plain; charset=utf-8"); await om.fh.close();
  assert.deepEqual(await ob.openOutboxFile("0".repeat(32)), { error: "not_found" }, "a ref never listed");
  assert.deepEqual(await ob.openOutboxFile("../../etc/passwd"), { error: "not_found" });
  // the standalone forms share one outbox per workspace
  const s = extractOutboxFiles("[[file: outbox/2026-12/summary.pdf]]", { workspaceRoot: w });
  const so = await openOutboxFile(s.files[0].ref, { workspaceRoot: w }); assert.equal(so.size, PDF.length); await so.fh.close();
});

test("hostile: symlinks, hard links, traversal, absolute, case and unicode tricks, FIFO, device, huge, fake PDF, wrong type", () => {
  const { root, w, m } = ws();
  fs.symlinkSync(path.join(w, "MEMORY.md"), path.join(m, "link.md"));
  fs.linkSync(path.join(w, "MEMORY.md"), path.join(m, "hard.md"));
  fs.symlinkSync(path.join(root, "state"), path.join(w, "outbox", "evil"));
  fs.mkdirSync(path.join(m, "real")); fs.writeFileSync(path.join(m, "real", "ok.txt"), "x");
  fs.symlinkSync(path.join(m, "real"), path.join(m, "inner")); // a symlinked dir that stays inside the outbox: refused too
  put(m, "tool.exe", "MZ"); put(m, "fake.pdf", "this is text"); put(m, "nul.txt", Buffer.from("a\0b")); put(m, "fake.png", "nope");
  put(m, "Report.PDF", PDF); // upper-case extension is the same type
  execFileSync("mkfifo", [path.join(m, "fifo.txt")]);
  const big = path.join(m, "big.txt"); fs.writeFileSync(big, ""); fs.truncateSync(big, 21 * 1024 * 1024);
  const cases = {
    "outbox/2026-12/link.md": "symlink", "outbox/2026-12/hard.md": "hard_link", "outbox/evil/openclaw.json": "outside_outbox",
    "outbox/2026-12/inner/ok.txt": "symlink", "outbox/2026-12/tool.exe": "type_not_allowed", "outbox/2026-12/fake.pdf": "content_mismatch",
    "outbox/2026-12/nul.txt": "content_mismatch", "outbox/2026-12/fake.png": "content_mismatch", "outbox/2026-12/fifo.txt": "not_a_file",
    "outbox/2026-12/big.txt": "too_large", "outbox/2026-12/missing.pdf": "not_found", "outbox/../MEMORY.md": "bad_path", "outbox/2026-12/../../MEMORY.md": "bad_path",
    "/etc/passwd": "bad_path", "outbox//etc/passwd": "bad_path", "Outbox/2026-12/summary.pdf": "bad_path", "OUTBOX/2026-12/x.pdf": "bad_path",
    "outbox\\2026-12\\x.pdf": "bad_path", "outbox/2026-12/.hidden.pdf": "bad_path", "outbox/2026-12/rеport.pdf": "bad_path",
    "outbox/2026-12/report​.pdf": "bad_path", "outbox/2026-12/x.pdf́": "bad_path", "outbox/a/b/c/d/x.pdf": "bad_path", "outbox/x.pdf\0.txt": "bad_path",
    "outbox/2026-12/MEMORY": "type_not_allowed", "outbox/2026-12/x.html": "type_not_allowed", "outbox/2026-12/x.svg": "type_not_allowed",
    "media/inbound/x.pdf": "bad_path", "outbox": "bad_path",
  };
  for (const [rel, err] of Object.entries(cases)) assert.equal(judgeOutboxFile(rel, { workspaceRoot: w }).error, err, rel);
  assert.ok(!judgeOutboxFile("outbox/2026-12/Report.PDF", { workspaceRoot: w }).error);
  if (fs.existsSync("/dev/null")) {
    // a device node cannot be made without root; a symlink to one is refused before it is opened
    fs.symlinkSync("/dev/zero", path.join(m, "zero.txt"));
    assert.equal(judgeOutboxFile("outbox/2026-12/zero.txt", { workspaceRoot: w }).error, "symlink");
  }
  // in a message: every refused marker is removed from the text and reported with its code (never thrown)
  const r = createOutbox({ workspaceRoot: w }).extractOutboxFiles(Object.keys(cases).map((c) => `[[file: ${c}]]`).join("\n"));
  assert.equal(r.files.length, 0);
  assert.equal(r.rejected.length, Object.keys(cases).length);
  assert.equal(r.text, "", "every marker line is removed, accepted or not");
});

test("the outbox itself: a symlinked outbox, or one not directly in the workspace, is unavailable", () => {
  const { root, w } = ws();
  fs.rmSync(path.join(w, "outbox"), { recursive: true });
  fs.mkdirSync(path.join(root, "elsewhere", "2026-12"), { recursive: true });
  fs.writeFileSync(path.join(root, "elsewhere", "2026-12", "a.pdf"), PDF);
  fs.symlinkSync(path.join(root, "elsewhere"), path.join(w, "outbox"));
  assert.equal(judgeOutboxFile("outbox/2026-12/a.pdf", { workspaceRoot: w }).error, "unavailable");
  fs.rmSync(path.join(w, "outbox"));
  assert.equal(judgeOutboxFile("outbox/2026-12/a.pdf", { workspaceRoot: w }).error, "unavailable", "no outbox yet");
  assert.equal(judgeOutboxFile("outbox/2026-12/a.pdf", { workspaceRoot: "relative" }).error, "unavailable");
});

test("bound refs: a file swapped, grown, re-linked or replaced by a symlink after listing is not served", async () => {
  const { w, m } = ws();
  const ob = createOutbox({ workspaceRoot: w });
  put(m, "a.pdf", PDF);
  const ref = () => ob.extractOutboxFiles("[[file: outbox/2026-12/a.pdf]]").files[0]?.ref;
  const r1 = ref();
  fs.appendFileSync(path.join(m, "a.pdf"), "more");
  assert.deepEqual(await ob.openOutboxFile(r1), { error: "not_found" }, "grown after listing");
  const r2 = ref(); fs.rmSync(path.join(m, "a.pdf")); fs.symlinkSync(path.join(w, "MEMORY.md"), path.join(m, "a.pdf"));
  assert.deepEqual(await ob.openOutboxFile(r2), { error: "not_found" }, "swapped for a symlink");
  fs.rmSync(path.join(m, "a.pdf")); put(m, "a.pdf", PDF);
  const r3 = ref(); fs.linkSync(path.join(m, "a.pdf"), path.join(w, "copy.pdf"));
  assert.deepEqual(await ob.openOutboxFile(r3), { error: "not_found" }, "hard-linked after listing");
  fs.rmSync(path.join(w, "copy.pdf"));
  const r4 = ref(); const o = await ob.openOutboxFile(r4); assert.equal(o.size, PDF.length); await o.fh.close();
});

test("at most OUTBOX_MAX_FILES accepted per message; parseOutboxPath is pure", () => {
  const { w, m } = ws();
  const lines = [];
  for (let i = 0; i < OUTBOX_MAX_FILES + 2; i++) lines.push(`[[file: ${put(m, `f${i}.txt`, `file ${i}`)}]]`);
  const r = createOutbox({ workspaceRoot: w }).extractOutboxFiles(lines.join("\n"));
  assert.equal(r.files.length, OUTBOX_MAX_FILES);
  assert.deepEqual(r.rejected.map((x) => x.error), ["too_many", "too_many"]);
  assert.deepEqual(parseOutboxPath("outbox/2026-12/a.PDF"), { segs: ["outbox", "2026-12", "a.PDF"], name: "a.PDF", ext: "pdf" });
});

test("review F9: the open-time parent re-check — a listed file whose directory became a symlink (same file, same identity) is not served", async () => {
  const { w, m } = ws();
  const ob = createOutbox({ workspaceRoot: w });
  put(m, "a.pdf", PDF);
  const ref = ob.extractOutboxFiles("[[file: outbox/2026-12/a.pdf]]").files[0].ref;
  // the same inode, one link, same size and mtime: only the path to it changed (outbox/2026-12 is now a symlink to outbox/moved)
  fs.renameSync(m, path.join(w, "outbox", "moved"));
  fs.symlinkSync(path.join(w, "outbox", "moved"), m);
  assert.deepEqual(await ob.openOutboxFile(ref), { error: "not_found" });
  // and a fresh listing through the symlinked directory is refused too
  assert.equal(judgeOutboxFile("outbox/2026-12/a.pdf", { workspaceRoot: w }).error, "symlink");
});
