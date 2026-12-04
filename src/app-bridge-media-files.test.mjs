// B7 (CONTRACT §2.2 "history"): extractMedia with files open learns the engine's `attachment` / `attachment_error` blocks (shapes from
// lab L1/L7), names the owner's documents doc-<n>.<ext>, and drops the bridge's own footer; with files closed it is exactly as before.
import assert from "node:assert/strict";
import { test } from "node:test";
import { extractMedia, mediaHandler, publicMedia } from "./app-bridge-media.js";

const KEY = "agent:main:app:owner:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const UUID = "493e54bf-b43f-4a51-b8d9-a56b9e561970";
const reply = { role: "assistant", __openclaw: { id: "msga01" }, content: [{ type: "text", text: "here" },
  { type: "attachment", attachment: { artifactId: `artifact_managed_media_${UUID}`, url: `/api/chat/media/outgoing/x/${UUID}/full`, kind: "document", label: "r2.xlsx",
    mimeType: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", sizeBytes: 1593 } },
  { type: "attachment_error", code: "delivery-failed", kind: "document", label: "openclaw.json", mimeType: "application/json" }] };
const userRow = { role: "user", __openclaw: { id: "msgu01", media: [{ url: `media://inbound/doc-1---${UUID}.txt`, contentType: "text/plain", kind: "document", fileName: "doc-1.txt", sizeBytes: 5 },
  { url: `media://inbound/doc-2---${UUID}.pdf`, contentType: "application/pdf", kind: "document", sizeBytes: 9 }] },
  content: "please read\n\n[BASHT doc-2.pdf: the engine may read only part of this document. Coverage: partial (pages_truncated).]" };

test("files open: an attachment block is a file item (artifact, never the engine URL); attachment_error is listed unavailable", () => {
  const { text, media } = extractMedia(reply, KEY, undefined, { files: true });
  assert.equal(text, "here");
  assert.equal(media.length, 2);
  const [a, e] = media;
  assert.deepEqual([a.kind, a.mime, a.name, a.size, a.avail, a.doc], ["file", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "r2.xlsx", 1593, true, true]);
  assert.deepEqual(publicMedia(a, a.avail), { ref: a.ref, kind: "file", name: "r2.xlsx", mime: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", size: 1593, available: true });
  assert.ok(!JSON.stringify(publicMedia(a, true)).includes("/api/chat"));
  assert.deepEqual(publicMedia(e, e.avail), { ref: e.ref, kind: "file", name: "file", mime: null, size: null, available: false });
  // an attachment with a type off the allow-list is listed, unavailable; one without an artifact id is unavailable
  const odd = extractMedia({ ...reply, content: [{ type: "attachment", attachment: { artifactId: "x", mimeType: "application/x-msdownload", label: "a.exe" } }, { type: "attachment", attachment: {} }] }, KEY, undefined, { files: true });
  assert.deepEqual(odd.media.map((m) => m.avail), [false, false]);
});

test("files open: the owner's documents are named doc-<n>.<ext> and the footer is not shown", () => {
  const { text, media } = extractMedia(userRow, KEY, undefined, { files: true });
  assert.equal(text, "please read");
  assert.deepEqual(media.map((m) => [m.kind, m.name]), [["file", "doc-1.txt"], ["file", "doc-2.pdf"]]);
});

test("files closed: exactly as before batch 7 (blocks dropped, engine ids as names, footer text kept)", () => {
  assert.deepEqual(extractMedia(reply, KEY).media, []);
  const u = extractMedia(userRow, KEY);
  assert.deepEqual(u.media.map((m) => m.name), [`doc-1---${UUID}.txt`, `doc-2---${UUID}.pdf`]);
  assert.ok(u.text.includes("[BASHT doc-2.pdf"));
});

test("/media serves a delivered document only in base64 form, type-checked; the engine's url-mode download is not_found (later batch)", async () => {
  const call = async (download) => {
    const out = { status: 0, body: null, headers: {} };
    const res = { status(s) { out.status = s; return this; }, json(j) { out.body = j; return this; }, set(h) { Object.assign(out.headers, h); return this; }, end(b) { out.body = b; return this; } };
    const ctx = { readable: () => true, filesOn: () => true, cache: { get: () => null, put() {} }, findMessage: async () => reply, gatewayCall: async () => download };
    const { media } = extractMedia(reply, KEY, undefined, { files: true });
    await mediaHandler(ctx, () => KEY)({ query: { ref: media[0].ref, msg: "msga01" } }, res);
    return out;
  };
  const mime = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
  const zip = Buffer.concat([Buffer.from("PK\x03\x04", "latin1"), Buffer.alloc(20)]);
  const ok = await call({ artifact: { mimeType: mime }, encoding: "base64", data: zip.toString("base64") });
  assert.equal(ok.status, 200); assert.equal(ok.headers["Content-Type"], mime); assert.ok(ok.body.equals(zip));
  assert.equal((await call({ artifact: { mimeType: mime, download: { mode: "url" } }, url: "/api/chat/media/outgoing/x/full?mediaTicket=t" })).status, 404);
  assert.equal((await call({ artifact: { mimeType: mime }, encoding: "base64", data: Buffer.from("not a zip").toString("base64") })).status, 415);
  assert.equal((await call({ artifact: { mimeType: "application/pdf" }, encoding: "base64", data: zip.toString("base64") })).status, 415);
});
