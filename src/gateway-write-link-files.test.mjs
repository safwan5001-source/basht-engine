// B7 (CONTRACT §2.2): the write link's closed `type:"file"` attachments, its per-attachment size rule, the frame check as the last
// gate (lab L2 numbers), and the send-error mapping of the engine's attachment refusals. Fake gateway, no OpenClaw.
import assert from "node:assert/strict";
import { after, test } from "node:test";
import { FILE_MIMES, MAX_ATTACHMENTS, WRITE_LINK_CONFIG, attachmentsTooLarge, createGatewayWriteLink, validChatSendParams } from "./gateway-write-link.js";
import { classifySendError } from "./app-bridge-threads.js";

const keepAlive = setInterval(() => {}, 1000);
after(() => clearInterval(keepAlive));
const until = async (fn, ms = 4000) => { const t = Date.now(); while (!fn()) { if (Date.now() - t > ms) throw new Error("timeout"); await new Promise((r) => setTimeout(r, 2)); } };
const KEY = "app:owner:0123456789abcdef0123456789abcdef";
const K = "9a9f4cbf-3890-428f-ba8d-b5b33713034c";
const b64 = (n, fill = 0x41) => Buffer.alloc(n, fill).toString("base64");
const doc = (n, mimeType = "text/plain", fileName = "doc-1.txt", bytes = 30) => ({ type: "file", mimeType, fileName: fileName.replace("1", String(n)), content: b64(bytes) });
const IMG = { type: "image", mimeType: "image/png", fileName: "image-1.png", content: b64(30) };
const base = { sessionKey: KEY, message: "hi", idempotencyKey: K, suppressCommandInterpretation: true };
// the hello-ok the lab recorded (OpenClaw 2026.11.10)
const LAB = { maxPayload: 26_214_400, attachments: { maxBytes: 19_464_192, maxImageBytes: 6_291_456 } };

async function upLink(policy = LAB) {
  const frames = [];
  class FakeWS {
    constructor() { this.readyState = 0; setImmediate(() => { this.readyState = 1; this.onmessage?.({ data: JSON.stringify({ type: "event", event: "connect.challenge", payload: {} }) }); }); }
    send(raw) {
      const f = JSON.parse(raw); frames.push({ raw, f });
      const payload = f.method === "connect" ? { type: "hello-ok", auth: { scopes: [...WRITE_LINK_CONFIG.scopes] }, policy: { tickIntervalMs: 15000, ...policy } } : { ok: true };
      setImmediate(() => this.onmessage?.({ data: JSON.stringify({ type: "res", id: f.id, ok: true, payload }) }));
    }
    close() { this.readyState = 3; }
  }
  const link = createGatewayWriteLink({ url: "ws://127.0.0.1:1", token: "synthetic-token", WebSocketImpl: FakeWS });
  link.start(); await until(() => link.isUp());
  return { link, written: () => frames.filter((x) => x.f.method !== "connect") };
}
const settle = (p) => p.then((v) => ({ ok: v }), (e) => ({ err: e?.code ?? String(e), reason: e?.reason }));

test("type:file: exactly the closed MIME list, names doc-<1..3>.<ext> whose extension matches the MIME", () => {
  assert.deepEqual(Object.keys(FILE_MIMES).sort(), ["application/json", "application/pdf", "text/csv", "text/markdown", "text/plain"]);
  for (const [mime, ext] of Object.entries(FILE_MIMES)) {
    for (const n of [1, 2, 3]) assert.equal(validChatSendParams({ ...base, attachments: [{ type: "file", mimeType: mime, fileName: `doc-${n}.${ext}`, content: b64(9) }] }), true, `${mime} ${n}`);
  }
  // images + documents in one turn, up to MAX_ATTACHMENTS
  assert.equal(validChatSendParams({ ...base, attachments: [IMG, doc(1), doc(2, "application/pdf", "doc-1.pdf"), doc(3, "text/markdown", "doc-1.md")] }), true);
  assert.equal(validChatSendParams({ ...base, message: "", attachments: [doc(1)] }), true, "a document alone, no text");
  const bad = [
    { type: "file", mimeType: "text/plain", fileName: "doc-1.md", content: b64(9) }, // ext does not match
    { type: "file", mimeType: "application/pdf", fileName: "doc-1.txt", content: b64(9) },
    { type: "file", mimeType: "text/plain", fileName: "doc-4.txt", content: b64(9) },
    { type: "file", mimeType: "text/plain", fileName: "doc-0.txt", content: b64(9) },
    { type: "file", mimeType: "text/plain", fileName: "doc-10.txt", content: b64(9) },
    { type: "file", mimeType: "text/plain", fileName: "DOC-1.txt", content: b64(9) },
    { type: "file", mimeType: "text/plain", fileName: "doc-1.TXT", content: b64(9) },
    { type: "file", mimeType: "text/plain", fileName: "report.txt", content: b64(9) }, // an owner's name never reaches the engine
    { type: "file", mimeType: "text/plain", fileName: "../doc-1.txt", content: b64(9) },
    { type: "file", mimeType: "text/plain", fileName: "doc-1.txt\n", content: b64(9) },
    { type: "file", mimeType: "Text/Plain", fileName: "doc-1.txt", content: b64(9) },
    { type: "file", mimeType: "text/plain; charset=utf-8", fileName: "doc-1.txt", content: b64(9) },
    { type: "file", mimeType: "text/html", fileName: "doc-1.html", content: b64(9) },
    { type: "file", mimeType: "image/svg+xml", fileName: "doc-1.svg", content: b64(9) },
    { type: "file", mimeType: "application/vnd.openxmlformats-officedocument.wordprocessingml.document", fileName: "doc-1.docx", content: b64(9) },
    { type: "file", mimeType: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", fileName: "doc-1.xlsx", content: b64(9) },
    { type: "file", mimeType: "application/zip", fileName: "doc-1.zip", content: b64(9) },
    { type: "file", mimeType: "application/octet-stream", fileName: "doc-1.bin", content: b64(9) },
    { type: "file", mimeType: "image/png", fileName: "image-1.png", content: b64(9) }, // an image dressed as a file
    { type: "image", mimeType: "text/plain", fileName: "doc-1.txt", content: b64(9) }, // a document dressed as an image
    { type: "file", mimeType: "text/plain", fileName: "doc-1.txt", content: "" },
    { type: "file", mimeType: "text/plain", fileName: "doc-1.txt", content: "abc" },
    { type: "file", mimeType: "text/plain", fileName: "doc-1.txt", content: "!!!!" },
    { type: "file", mimeType: "text/plain", fileName: "doc-1.txt", content: b64(9), extra: 1 },
    { type: "document", mimeType: "text/plain", fileName: "doc-1.txt", content: b64(9) },
    { type: "file", mimeType: "text/plain", content: b64(9) },
    { type: "file", mimeType: ["text/plain"], fileName: "doc-1.txt", content: b64(9) },
    { type: "file", mimeType: "text/plain", fileName: { toString: () => "doc-1.txt" }, content: b64(9) },
  ];
  for (const a of bad) assert.equal(validChatSendParams({ ...base, attachments: [a] }), false, JSON.stringify(a).slice(0, 140));
  assert.equal(validChatSendParams({ ...base, attachments: Array(MAX_ATTACHMENTS + 1).fill(doc(1)) }), false, "the count cap holds for files too");
});

test("attachmentsTooLarge is PER ATTACHMENT: image above maxImageBytes, any attachment above maxBytes; never a sum", () => {
  const L = { maxPayload: 26_214_400, maxBytes: 19_464_192, maxImageBytes: 6_291_456 };
  const f = (n) => ({ type: "file", mimeType: "application/pdf", fileName: "doc-1.pdf", content: b64(n) });
  const i = (n) => ({ ...IMG, content: b64(n) });
  assert.equal(attachmentsTooLarge([f(15_000_000)], L), null, "a 15 MB document is not an image: maxImageBytes does not apply");
  assert.equal(attachmentsTooLarge([f(19_464_192)], L), null);
  assert.equal(attachmentsTooLarge([f(19_464_193)], L), "file_too_large");
  assert.equal(attachmentsTooLarge([i(6_291_456)], L), null);
  assert.equal(attachmentsTooLarge([i(6_291_457)], L), "image_too_large");
  assert.equal(attachmentsTooLarge([f(6_291_456), f(6_291_456), f(6_291_456)], L), null, "18 MiB in three: the frame check decides the total");
  assert.equal(attachmentsTooLarge([], L), null);
});

test("frame check is the LAST gate (lab L2): 1×15,000,000 and 3×6,291,456 (18 MiB) go out; 3×6,666,667 and 3×6,553,476 are frame_too_large, never written", async () => {
  const { link, written } = await upLink();
  const pdf = (n, bytes) => ({ type: "file", mimeType: "application/pdf", fileName: `doc-${n}.pdf`, content: b64(bytes) });
  assert.ok((await settle(link.chatSend({ sessionKey: KEY, message: "x", idempotencyKey: K, attachments: [pdf(1, 15_000_000)] }))).ok);
  assert.ok((await settle(link.chatSend({ sessionKey: KEY, message: "x", idempotencyKey: K, attachments: [pdf(1, 6_291_456), pdf(2, 6_291_456), pdf(3, 6_291_456)] }))).ok);
  // with an 8,000-character Arabic message on top (≈16 KB), 18 MiB still fits under maxPayload − 4096
  assert.ok((await settle(link.chatSend({ sessionKey: KEY, message: "س".repeat(8000), idempotencyKey: K, attachments: [pdf(1, 6_291_456), pdf(2, 6_291_456), pdf(3, 6_291_456)] }))).ok);
  const n = written().length;
  for (const each of [6_666_667, 6_553_476]) {
    const r = await settle(link.chatSend({ sessionKey: KEY, message: "x", idempotencyKey: K, attachments: [pdf(1, each), pdf(2, each), pdf(3, each)] }));
    assert.deepEqual(r, { err: "too_large", reason: "frame_too_large" }, String(each));
  }
  const big = await settle(link.chatSend({ sessionKey: KEY, message: "x", idempotencyKey: K, attachments: [pdf(1, 19_464_193)] }));
  assert.deepEqual(big, { err: "too_large", reason: "file_too_large" });
  assert.equal(written().length, n, "nothing refused was written");
  link.stop();
});

test("the frame is rebuilt from validated primitives: a file attachment's extra or inherited fields never reach it", async () => {
  const { link, written } = await upLink();
  const a = { type: "file", mimeType: "text/csv", fileName: "doc-2.csv", content: b64(12) };
  assert.ok((await settle(link.chatSend({ sessionKey: KEY, message: "", idempotencyKey: K, attachments: [a] }))).ok);
  assert.deepEqual(JSON.parse(written().at(-1).raw).params.attachments, [a]);
  const proto = Object.assign(Object.create({ evil: 1 }), a);
  assert.equal((await settle(link.chatSend({ sessionKey: KEY, message: "x", idempotencyKey: K, attachments: [proto] }))).err, "bad_params");
  link.stop();
});

test("classifySendError (files on): empty/invalid base64 -> definite 400 (filesReason engine_attachment), save failure -> definite 503 not_written (engine_storage); files off: unchanged", () => {
  const e = (code, message, reason) => Object.assign(new Error(message), { code, refused: true, reason });
  const empty = e("INVALID_REQUEST", "UnsupportedAttachmentError: attachment doc-1.txt: empty payload");
  const b64bad = e("INVALID_REQUEST", "Error: attachment doc-1.txt: invalid base64 content");
  const save = e("UNAVAILABLE", "[Gateway Error] Failed to save intercepted media to disk");
  const prep = e("UNAVAILABLE", "Failed to prepare attachments");
  const size = e("INVALID_REQUEST", "attachment doc-1.pdf exceeds size limit (20971521 > 20971520 bytes)");
  const on = { files: true };
  assert.deepEqual(classifySendError(empty, on), { status: 400, error: "bad_request", reason: "bad_request", filesReason: "engine_attachment" });
  assert.deepEqual(classifySendError(b64bad, on), { status: 400, error: "bad_request", reason: "bad_request", filesReason: "engine_attachment" });
  assert.deepEqual(classifySendError(save, on), { status: 503, error: "not_written", reason: "engine_storage" });
  assert.deepEqual(classifySendError(prep, on), { status: 503, error: "not_written", reason: "engine_storage" });
  assert.deepEqual(classifySendError(size, on), { status: 413, error: "too_large", reason: "engine_limit" });
  assert.deepEqual(classifySendError({ code: "too_large", reason: "file_too_large" }, on), { status: 413, error: "too_large", reason: "file_too_large" });
  // flag off: exactly as before batch 7 (unknown outcome)
  for (const x of [empty, b64bad, save, prep]) assert.deepEqual(classifySendError(x), { status: 502, error: "outcome_unknown", reason: "engine_refused" });
  // an UNAVAILABLE that is not a save failure stays unknown with files on
  assert.deepEqual(classifySendError(e("UNAVAILABLE", "something else"), on), { status: 502, error: "outcome_unknown", reason: "engine_refused" });
  assert.deepEqual(classifySendError({ code: "ack_lost" }, on), { status: 502, error: "outcome_unknown", reason: "ack_lost" });
});
