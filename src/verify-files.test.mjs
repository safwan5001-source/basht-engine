// B7 (CONTRACT §5): scripts/verify-files.mjs, the read-only comparison of <stateDir>/app-files with the API's index.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { parseExpected, verifyFiles } from "../scripts/verify-files.mjs";

const SCRIPT = new URL("../scripts/verify-files.mjs", import.meta.url).pathname;
const sha = (b) => crypto.createHash("sha256").update(b).digest("hex");
const id = (n) => n.toString(16).padStart(32, "0");
function store() {
  const state = fs.mkdtempSync(path.join(os.tmpdir(), "verify-"));
  const dir = path.join(state, "app-files"); fs.mkdirSync(dir, { mode: 0o700 });
  const add = (i, ext, body, meta = {}) => {
    fs.writeFileSync(path.join(dir, `${id(i)}.${ext}`), body);
    fs.writeFileSync(path.join(dir, `${id(i)}.meta.json`), JSON.stringify({ v: 1, id: id(i), ext, size: Buffer.byteLength(body), sha256: sha(body), ...meta }));
    return { id: id(i), sha256: sha(body), size: Buffer.byteLength(body) };
  };
  return { state, dir, add };
}
const snapshot = (dir) => fs.readdirSync(dir).sort().map((n) => `${n}:${fs.statSync(path.join(dir, n)).mtimeMs}`);
const run = (state, stdin, args = []) => spawnSync(process.execPath, [SCRIPT, "--state-dir", state, ...args], { input: stdin, encoding: "utf8" });

test("all match: ok, exit 0, nothing written", () => {
  const { state, dir, add } = store();
  const exp = [add(1, "pdf", "%PDF-1 a"), add(2, "docx", "PK\x03\x04 b")];
  fs.writeFileSync(path.join(dir, `${id(2)}.derived.md`), "derived text"); // derivatives are not originals
  const before = snapshot(dir);
  const r = run(state, JSON.stringify(exp));
  assert.equal(r.status, 0, r.stderr);
  const out = JSON.parse(r.stdout);
  assert.equal(out.ok, true); assert.equal(out.checked, 2);
  assert.deepEqual(snapshot(dir), before, "read-only");
  assert.equal(run(state, JSON.stringify({ files: exp })).status, 0, "{files:[…]} form");
});

test("differences: missing, mismatched (API), corrupt (engine meta), extra, unreadable (symlink/garbled meta) -> exit 1 with ids only", () => {
  const { state, dir, add } = store();
  const ok = add(1, "pdf", "%PDF-1 a");
  const changed = add(2, "txt", "hello");
  fs.writeFileSync(path.join(dir, `${id(2)}.txt`), "HELLO"); // bytes changed after both recorded: corrupt AND mismatched
  add(3, "csv", "a,b"); // on the engine, not in the API's list: extra
  const linked = add(4, "md", "x"); fs.rmSync(path.join(dir, `${id(4)}.md`)); fs.symlinkSync("/etc/hostname", path.join(dir, `${id(4)}.md`));
  fs.writeFileSync(path.join(dir, `${id(5)}.meta.json`), "{garbled");
  const gone = add(6, "json", "{}"); fs.rmSync(path.join(dir, `${id(6)}.json`));
  const expected = [ok, { ...changed }, linked, { id: id(5), sha256: sha("z"), size: 1 }, gone, { id: id(7), sha256: sha("q"), size: 1 }, { ...ok, id: id(8) }];
  const r = run(state, JSON.stringify(expected));
  assert.equal(r.status, 1, r.stderr);
  const out = JSON.parse(r.stdout);
  assert.deepEqual(out.missing, [id(6), id(7), id(8)]);
  assert.deepEqual(out.mismatched, [id(2)]);
  assert.deepEqual(out.corrupt, [id(2)]);
  assert.deepEqual(out.extra, [id(3)]);
  assert.deepEqual(out.unreadable, [id(4), id(5)]);
  assert.equal(out.ok, false);
  assert.ok(!r.stdout.includes("hello") && !r.stdout.includes(dir), "no content and no paths in the output");
  // --quick: size only (a same-size change is not seen)
  const q = verifyFiles({ stateDir: state, expected: [ok, changed], quick: true });
  assert.ok(!q.mismatched.includes(id(2)));
});

test("bad usage / input -> exit 2; unreadable store -> exit 3; no store yet -> every expected id missing", () => {
  const { state } = store();
  for (const bad of ["not json", "{}", JSON.stringify([{ id: "x", sha256: sha("a"), size: 1 }]), JSON.stringify([{ id: id(1), sha256: "abc", size: 1 }]),
    JSON.stringify([{ id: id(1), sha256: sha("a"), size: -1 }]), JSON.stringify([{ id: id(1), sha256: sha("a"), size: 1 }, { id: id(1), sha256: sha("a"), size: 1 }])]) {
    assert.equal(run(state, bad).status, 2, bad);
  }
  assert.equal(run(state, "[]", ["--bogus"]).status, 2);
  assert.equal(spawnSync(process.execPath, [SCRIPT, "--state-dir", "relative"], { input: "[]", encoding: "utf8" }).status, 2);
  const s2 = fs.mkdtempSync(path.join(os.tmpdir(), "verify-")); fs.writeFileSync(path.join(s2, "app-files"), "not a dir");
  assert.equal(run(s2, "[]").status, 3);
  const s3 = fs.mkdtempSync(path.join(os.tmpdir(), "verify-"));
  const r = run(s3, JSON.stringify([{ id: id(9), sha256: sha("a"), size: 1 }]));
  assert.equal(r.status, 1); assert.deepEqual(JSON.parse(r.stdout).missing, [id(9)]);
  assert.equal(run(s3, "[]").status, 0);
  assert.deepEqual(parseExpected("[]"), { list: [] });
});
