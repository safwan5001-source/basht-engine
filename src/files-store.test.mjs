// B7 (CONTRACT §2.1): the app-files store — permissions, O_NOFOLLOW, atomic publish, the sweeper that deletes only its own names,
// usage counters, delete, and the read-only verify-files index. Real files in a temp dir; no engine.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { KINDS, PART_TTL_MS, STAGED_TTL_MS, createFilesStore, publicMeta, verifyFilesIndex } from "./files-store.js";

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "basht-files-store-"));
const mode = (p) => fs.statSync(p).mode & 0o777;
const sha = (b) => crypto.createHash("sha256").update(b).digest("hex");
async function upload(store, bytes, kind = "txt", extra = {}) {
  const w = store.beginUpload();
  await w.append(bytes);
  const fin = w.finish();
  return store.commitStaged({ id: fin.id, kind, size: fin.size, sha256: fin.sha256, extract: { kind, truncated: false, warnings: [] }, ...extra });
}

test("init: app-files and app-staging are 0700 directories (a pre-existing looser mode is tightened); a symlink in their place is refused", () => {
  const d = tmp();
  fs.mkdirSync(path.join(d, "app-files"), { mode: 0o755 });
  fs.chmodSync(path.join(d, "app-files"), 0o755);
  const s = createFilesStore({ stateDir: d }).init();
  assert.equal(mode(s.filesDir), 0o700); assert.equal(mode(s.stagingDir), 0o700);
  const d2 = tmp(); const elsewhere = tmp();
  fs.symlinkSync(elsewhere, path.join(d2, "app-staging"));
  assert.throws(() => createFilesStore({ stateDir: d2 }).init(), { code: "storage" });
  assert.throws(() => createFilesStore({ stateDir: "relative/dir" }), { code: "storage" });
});

test("upload -> staged -> sent: 0600 files, atomic names, metadata without paths; the sha256 and size are the bytes'", async () => {
  const d = tmp();
  const s = createFilesStore({ stateDir: d, now: () => 1_000 }).init();
  const body = Buffer.from("hello, world\n");
  const w = s.beginUpload();
  assert.match(w.id, /^[0-9a-f]{32}$/);
  assert.equal(mode(path.join(s.stagingDir, `${w.id}.part`)), 0o600);
  await w.append(body.subarray(0, 5)); await w.append(body.subarray(5));
  const fin = w.finish();
  assert.deepEqual(fin, { id: w.id, size: body.length, sha256: sha(body) });
  const meta = s.commitStaged({ id: fin.id, kind: "txt", size: fin.size, sha256: fin.sha256, extract: { kind: "txt", truncated: false, warnings: [] }, idem: "11111111-1111-4111-8111-111111111111" });
  assert.equal(meta.state, "staged"); assert.equal(meta.expiresAt, 1_000 + STAGED_TTL_MS);
  assert.ok(!fs.existsSync(path.join(s.stagingDir, `${fin.id}.part`)));
  for (const f of [`${fin.id}.ready`, `${fin.id}.ready.json`]) assert.equal(mode(path.join(s.stagingDir, f)), 0o600, f);
  assert.ok(!JSON.stringify(meta).includes("11111111-1111"), "the idempotency key itself is never stored");
  const pub = publicMeta(meta, 2_000);
  assert.deepEqual(Object.keys(pub).sort(), ["createdAt", "derived", "expiresAt", "id", "kind", "mime", "sendBytes", "sha256", "size", "state"]);
  assert.equal(publicMeta(meta, 1_000 + STAGED_TTL_MS + 1).state, "expired");
  assert.deepEqual(s.usage(), { count: 1, bytes: body.length, staged: { count: 1, bytes: body.length } });
  // sent: moved (rename) into app-files, the staged names are gone; the client message id is stored only as a hash
  const K = "22222222-2222-4222-8222-222222222222";
  const sent = s.markSent(fin.id, K);
  assert.equal(sent.state, "sent"); assert.equal(sent.where, "files");
  assert.ok(fs.existsSync(path.join(s.filesDir, `${fin.id}.txt`)));
  assert.ok(fs.existsSync(path.join(s.filesDir, `${fin.id}.meta.json`)));
  assert.equal(mode(path.join(s.filesDir, `${fin.id}.txt`)), 0o600);
  assert.deepEqual(fs.readdirSync(s.stagingDir), []);
  assert.ok(!fs.readFileSync(path.join(s.filesDir, `${fin.id}.meta.json`), "utf8").includes(K));
  assert.equal(s.sentWith(s.get(fin.id), K), true); assert.equal(s.sentWith(s.get(fin.id), "33333333-3333-4333-8333-333333333333"), false);
  assert.deepEqual(s.usage(), { count: 1, bytes: body.length, staged: { count: 0, bytes: 0 } });
  assert.equal(s.markSent(fin.id, K).state, "sent", "idempotent");
});

test("a JSON document and its metadata never share a name; derivative copied in (never moved) and promoted with its original", async () => {
  const d = tmp();
  const s = createFilesStore({ stateDir: d }).init();
  const j = await upload(s, Buffer.from('{"a":1}'), "json");
  s.markSent(j.id, "44444444-4444-4444-8444-444444444444");
  assert.equal(fs.readFileSync(path.join(s.filesDir, `${j.id}.json`), "utf8"), '{"a":1}');
  assert.equal(s.get(j.id).kind, "json");
  const work = tmp(); const der = path.join(work, "out.md"); fs.writeFileSync(der, "# derived\n");
  const x = await upload(s, Buffer.from("PK\x03\x04fake"), "xlsx", { derivativePath: der });
  assert.ok(fs.existsSync(der), "the extractor's file is not moved");
  assert.equal(fs.readFileSync(s.derivedPath(s.get(x.id)), "utf8"), "# derived\n");
  s.markSent(x.id, "44444444-4444-4444-8444-444444444444");
  assert.equal(fs.readFileSync(path.join(s.filesDir, `${x.id}.derived.md`), "utf8"), "# derived\n");
  // a derivative that is a symlink, empty or missing is refused, and nothing of that upload stays
  const link = path.join(work, "link.md"); fs.symlinkSync(der, link);
  for (const bad of [link, path.join(work, "missing.md")]) {
    const w = s.beginUpload(); await w.append(Buffer.from("x")); const fin = w.finish();
    assert.throws(() => s.commitStaged({ id: fin.id, kind: "docx", size: 1, sha256: fin.sha256, derivativePath: bad }), { code: "corrupt" });
    assert.deepEqual(fs.readdirSync(s.stagingDir).filter((n) => n.startsWith(fin.id)), []);
  }
});

test("openRead never follows a symlink; get() ignores names that are not this store's", () => {
  const d = tmp();
  const s = createFilesStore({ stateDir: d }).init();
  const target = path.join(tmp(), "secret.txt"); fs.writeFileSync(target, "secret");
  const id = "ab".repeat(16);
  fs.symlinkSync(target, path.join(s.stagingDir, `${id}.ready`));
  fs.writeFileSync(path.join(s.stagingDir, `${id}.ready.json`), JSON.stringify({ id, kind: "txt", size: 6, sha256: "0".repeat(64), state: "staged", createdAt: 0, expiresAt: 1 }));
  assert.equal(s.get(id), null, "a symlinked original is not a file of this store");
  assert.equal(s.openRead(path.join(s.stagingDir, `${id}.ready`)), null);
  for (const bad of ["../x", "AB".repeat(16), "a".repeat(31), "", null]) assert.equal(s.get(bad), null);
});

test("sweeper: only its own names in app-staging, by age; never app-files, never <stateDir>/media, never foreign names, symlinks or directories", async () => {
  const d = tmp();
  let t = 10_000_000;
  const s = createFilesStore({ stateDir: d, now: () => t }).init();
  const old = (p, ageMs) => { const when = (t - ageMs) / 1000; fs.utimesSync(p, when, when); };
  // engine media and a sent file: never touched, however old
  fs.mkdirSync(path.join(d, "media", "inbound"), { recursive: true });
  const media = path.join(d, "media", "inbound", `${"c".repeat(32)}.part`); fs.writeFileSync(media, "engine"); old(media, 100 * PART_TTL_MS);
  const sent = await upload(s, Buffer.from("sent")); s.markSent(sent.id, "55555555-5555-4555-8555-555555555555");
  old(path.join(s.filesDir, `${sent.id}.txt`), 100 * STAGED_TTL_MS);
  // staging: an old part, a fresh part, a staged set past 24 h, a fresh staged set, an orphan, foreign names, a symlink, a directory
  const oldPart = path.join(s.stagingDir, `${"1".repeat(32)}.part`); fs.writeFileSync(oldPart, "x"); old(oldPart, PART_TTL_MS + 1000);
  const freshPart = path.join(s.stagingDir, `${"2".repeat(32)}.part`); fs.writeFileSync(freshPart, "x"); old(freshPart, PART_TTL_MS - 60_000);
  const stale = await upload(s, Buffer.from("stale"));
  const fresh = await upload(s, Buffer.from("fresh"));
  const orphan = path.join(s.stagingDir, `${"3".repeat(32)}.ready.md`); fs.writeFileSync(orphan, "x"); old(orphan, PART_TTL_MS + 1000);
  const foreign = ["notes.part", `${"4".repeat(31)}.part`, `${"5".repeat(32)}.part.bak`, `${"6".repeat(32)}.tmp`, `${"A".repeat(32)}.part`];
  for (const f of foreign) { const p = path.join(s.stagingDir, f); fs.writeFileSync(p, "x"); old(p, 100 * STAGED_TTL_MS); }
  const outside = path.join(tmp(), "victim.txt"); fs.writeFileSync(outside, "victim");
  fs.symlinkSync(outside, path.join(s.stagingDir, `${"7".repeat(32)}.part`));
  fs.mkdirSync(path.join(s.stagingDir, `${"8".repeat(32)}.ready`));
  // in flight: an upload being received is never swept, whatever its age
  const live = s.beginUpload(); await live.append(Buffer.from("x")); old(live.partPath, PART_TTL_MS * 5);
  t += STAGED_TTL_MS - 1;
  old(freshPart, PART_TTL_MS - 60_000); // fresh at the sweep's time
  // the stale set was created at the earlier t: now past 24 h only for it if we move it back
  const metaPath = path.join(s.stagingDir, `${stale.id}.ready.json`);
  fs.writeFileSync(metaPath, JSON.stringify({ ...JSON.parse(fs.readFileSync(metaPath, "utf8")), createdAt: t - STAGED_TTL_MS - 1 }));
  const r = s.sweep();
  assert.deepEqual(r, { parts: 1, staged: 1, orphans: 1 });
  assert.ok(!fs.existsSync(oldPart)); assert.ok(fs.existsSync(freshPart));
  assert.equal(s.get(stale.id), null); assert.ok(s.get(fresh.id));
  for (const n of [`${stale.id}.ready`, `${stale.id}.ready.json`]) assert.ok(!fs.existsSync(path.join(s.stagingDir, n)));
  assert.ok(!fs.existsSync(orphan));
  for (const f of foreign) assert.ok(fs.existsSync(path.join(s.stagingDir, f)), f);
  assert.ok(fs.lstatSync(path.join(s.stagingDir, `${"7".repeat(32)}.part`)).isSymbolicLink(), "a symlink is neither followed nor removed");
  assert.equal(fs.readFileSync(outside, "utf8"), "victim");
  assert.ok(fs.statSync(path.join(s.stagingDir, `${"8".repeat(32)}.ready`)).isDirectory());
  assert.ok(fs.existsSync(live.partPath), "an upload in flight is never swept");
  assert.ok(fs.existsSync(media), "engine media untouched");
  assert.ok(s.get(sent.id), "a sent file is permanent");
  await live.abort(); assert.ok(!fs.existsSync(live.partPath));
});

test("remove: original, derivative and metadata, staged or sent; idempotent; usage follows; rescan rebuilds the counters", async () => {
  const d = tmp();
  const s = createFilesStore({ stateDir: d }).init();
  const a = await upload(s, Buffer.from("aaaa"));
  const b = await upload(s, Buffer.from("bbbbbb"));
  s.markSent(b.id, "66666666-6666-4666-8666-666666666666");
  assert.deepEqual(s.usage(), { count: 2, bytes: 10, staged: { count: 1, bytes: 4 } });
  assert.deepEqual(s.remove(a.id), { deleted: true });
  assert.deepEqual(s.remove(a.id), { deleted: false });
  assert.deepEqual(s.remove(b.id), { deleted: true });
  assert.deepEqual(s.usage(), { count: 0, bytes: 0, staged: { count: 0, bytes: 0 } });
  assert.deepEqual([...fs.readdirSync(s.filesDir), ...fs.readdirSync(s.stagingDir)], []);
  const c = await upload(s, Buffer.from("ccc"), "md", { idem: "77777777-7777-4777-8777-777777777777" });
  const again = createFilesStore({ stateDir: d }).init();
  assert.deepEqual(again.usage(), { count: 1, bytes: 3, staged: { count: 1, bytes: 3 } });
  assert.equal(again.byIdem("77777777-7777-4777-8777-777777777777", sha(Buffer.from("ccc"))).rec.id, c.id, "idempotency survives a restart");
  assert.deepEqual(again.byIdem("77777777-7777-4777-8777-777777777777", sha(Buffer.from("other"))), { conflict: true });
  assert.equal(again.byIdem("88888888-8888-4888-8888-888888888888", sha(Buffer.from("ccc"))), null);
});

test("roomFor: staged-bytes quota and the volume's free-space reserve", () => {
  const d = tmp();
  const s = createFilesStore({ stateDir: d, maxStagedBytes: 100, minFreeBytes: 1000, statfs: () => ({ bavail: 2, bsize: 1000 }) }).init();
  assert.equal(s.roomFor(50), null);
  assert.equal(s.roomFor(101), "quota");
  assert.equal(s.roomFor(100), null);
  const tight = createFilesStore({ stateDir: d, minFreeBytes: 1000, statfs: () => ({ bavail: 1, bsize: 1500 }) }).init();
  assert.equal(tight.roomFor(600), "storage");
});

test("verify-files is read-only: reports missing, size and hash mismatches, missing metadata; changes nothing", async () => {
  const d = tmp();
  const s = createFilesStore({ stateDir: d }).init();
  const ok = await upload(s, Buffer.from("fine")); s.markSent(ok.id, "99999999-9999-4999-8999-999999999999");
  const bad = await upload(s, Buffer.from("orig")); s.markSent(bad.id, "99999999-9999-4999-8999-999999999999");
  fs.writeFileSync(path.join(s.filesDir, `${bad.id}.txt`), "evil"); // same size, other bytes
  const gone = await upload(s, Buffer.from("gone")); s.markSent(gone.id, "99999999-9999-4999-8999-999999999999");
  fs.unlinkSync(path.join(s.filesDir, `${gone.id}.txt`));
  const stray = "e".repeat(32); fs.writeFileSync(path.join(s.filesDir, `${stray}.pdf`), "%PDF-");
  const staged = await upload(s, Buffer.from("staged"));
  const before = fs.readdirSync(s.filesDir).sort();
  const r = verifyFilesIndex(d);
  assert.equal(r.ok, false);
  const by = Object.fromEntries(r.items.map((i) => [i.id, i]));
  assert.deepEqual(by[ok.id].problems, []); assert.equal(by[ok.id].state, "sent");
  assert.deepEqual(by[bad.id].problems, ["sha256_mismatch"]);
  assert.deepEqual(by[gone.id].problems, ["original_missing"]);
  assert.deepEqual(by[stray].problems, ["meta_missing"]);
  assert.equal(by[staged.id].state, "staged"); assert.equal(by[staged.id].ok, true);
  assert.deepEqual(fs.readdirSync(s.filesDir).sort(), before, "nothing repaired or removed");
  assert.ok(!JSON.stringify(r).includes(s.filesDir), "no path in the report");
  assert.equal(verifyFilesIndex(d, { hash: false }).items.find((i) => i.id === bad.id).ok, true, "without hashing only size/presence");
  assert.deepEqual(Object.keys(KINDS).sort(), ["csv", "docx", "json", "md", "pdf", "pptx", "txt", "xls", "xlsx"]);
});

// Codex P2 (PR #3): the staged-byte cap is enforced at COMMIT (serialized), not only at admission, and counts derivatives
test("commitStaged enforces the staged-byte cap itself: two uploads that both passed roomFor cannot together exceed it; a derivative counts; nothing is left behind", async () => {
  const d = tmp();
  const s = createFilesStore({ stateDir: d, maxStagedBytes: 100, minFreeBytes: 0, statfs: () => ({ bavail: 1e9, bsize: 4096 }) }).init();
  const mk = async (n) => { const w = s.beginUpload(); await w.append(Buffer.alloc(n, 0x61)); return w.finish(); };
  const a = await mk(60), b = await mk(60);                  // both admitted while usage was 0 (60 <= 100)
  assert.equal(s.roomFor(60), null);
  s.commitStaged({ id: a.id, kind: "txt", size: a.size, sha256: a.sha256, extract: { kind: "txt", truncated: false, warnings: [] } });
  assert.throws(() => s.commitStaged({ id: b.id, kind: "txt", size: b.size, sha256: b.sha256, extract: { kind: "txt", truncated: false, warnings: [] } }),
    (e) => e.code === "quota");
  assert.equal(s.usage().staged.bytes, 60, "the refused one added nothing");
  assert.equal(s.get(b.id), null);
  const left = fs.readdirSync(path.join(d, "app-staging")).filter((f) => f.startsWith(b.id));
  assert.deepEqual(left, [], "no .part / .ready / .md of the refused upload remains");
  // a derivative (an Office / OCR text) counts toward the same budget
  const c = await mk(10);
  const deriv = path.join(d, "derived.md"); fs.writeFileSync(deriv, Buffer.alloc(45, 0x62));   // 10 + 45 = 55 > the 40 left
  assert.throws(() => s.commitStaged({ id: c.id, kind: "txt", size: c.size, sha256: c.sha256, extract: { kind: "txt", truncated: false, warnings: [] }, derivativePath: deriv }),
    (e) => e.code === "quota");
  assert.deepEqual(fs.readdirSync(path.join(d, "app-staging")).filter((f) => f.startsWith(c.id)), []);
  assert.equal(s.usage().staged.bytes, 60);
});
