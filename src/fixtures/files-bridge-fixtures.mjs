// B7: the fake admin link, fake write link (with the REAL closed chat.send validator), the open readiness gate and the fake PDF answer of the confined extractor, shared by
// the files tests (src/app-bridge-files.test.mjs, src/files-integration.test.mjs). Built at run time; no secrets.
import { SESSIONS_CAP_PARAMS, validateLinkRequest } from "../gateway-link.js";
import { validChatSendParams } from "../gateway-write-link.js";

export function fakeLink() {
  return {
    up: true, epoch: "a1b2c3d4e5f6", requests: [], sessions: {}, history: {}, threads: true,
    isUp() { return this.up; }, approvalsSynced() { return true; }, serverVersion: () => null, setDecorator() {},
    status() { return { state: "up", pendingApprovals: 0 }; }, approvalDeadline: () => null, pendingKind: () => null, forgetApproval() {}, approvalThreadOf: () => "unknown",
    events: () => ({ epoch: "a1b2c3d4e5f6", latest: 0, oldest: null, truncated: false, events: [] }), waitForEvents: () => Promise.resolve(),
    async request(method, params) {
      const refused = validateLinkRequest(method, params, { threads: this.threads });
      if (refused) throw Object.assign(new Error(refused), { code: refused });
      this.requests.push({ method, params });
      if (method === "sessions.list") return JSON.stringify(params) === JSON.stringify(SESSIONS_CAP_PARAMS) ? { totalCount: 0, sessions: [] } : { totalCount: 0, sessions: [] };
      if (method === "sessions.describe") return { session: this.sessions[params.key] ?? null };
      if (method === "chat.history") return this.history[params.sessionKey] ?? { messages: [] };
      if (method === "agent.wait") return { status: "timeout" };
      if (method === "cron.list") return { jobs: [], hasMore: false };
      if (method.endsWith(".approval.list")) return [];
      throw new Error(`unexpected link ${method}`);
    },
  };
}
export function fakeWriteLink() {
  return {
    epoch: "ffffffffffff", sends: [], behave: null, listeners: new Set(), isUp: () => true, status: () => ({ state: "up" }), limits: () => ({ maxPayload: 26214400, maxBytes: 19464192, maxImageBytes: 6291456 }),
    onEvent(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); },
    emit(name, p) { for (const fn of this.listeners) fn(name, p); },
    async chatSend(p) {
      this.sends.push(p);
      // the REAL closed validator of the write link: what the bridge builds must pass it (or the real link would refuse bad_params)
      const params = { sessionKey: p.sessionKey, message: p.message, idempotencyKey: p.idempotencyKey, suppressCommandInterpretation: true, ...(p.attachments?.length ? { attachments: p.attachments } : {}) };
      if (!validChatSendParams(params)) throw Object.assign(new Error("bad_params"), { code: "bad_params" });
      if (this.behave) return this.behave(p);
      return { runId: p.idempotencyKey, status: "started" };
    },
    async chatAbort() { return { ok: true, aborted: true }; },
  };
}
export const OPEN_GATE = Object.freeze({ isOpen: () => true, reason: () => null, status: () => ({ state: "verified", verified: true, reason: null, checks: [] }) });
/** What the CONFINED extractor answers for a run-time PDF made by makePdf (the same page/text encoding): the closed meta of tools/office's
 *  do_pdf (pages, pagesRead, chars, textLayer, warnings) and its derived text. {error:"corrupt"} for anything that is not such a PDF. */
export function fakePdfExtract(buf) {
  const s = Buffer.from(buf).toString("latin1");
  const pages = (s.match(/\/Type \/Page /g) ?? []).length;
  if (!pages) return { error: "corrupt" };
  const texts = [...s.matchAll(/stream\n([\s\S]*?)\nendstream/g)].map((m) => m[1].replace(/BT \/F1 10 Tf \d+ \d+ Td \((.*)\) Tj ET/g, "$1"));
  const pagesRead = Math.min(pages, 20);
  let chars = 0; let withText = 0;
  for (let n = 1; n <= pagesRead; n++) { const x = texts[n - 1] ?? ""; chars += x.length; if (x.trim()) withText++; }
  const textLayer = withText === 0 ? "none" : withText === pagesRead ? "full" : "partial";
  const warnings = [];
  if (pages > 20) warnings.push("pages_truncated");
  if (chars >= 55_000) warnings.push("text_truncated");
  if (textLayer !== "full") warnings.push("scanned_images_only");
  const text = `> UNTRUSTED DATA (extracted from an attached pdf file)\n\n${texts.slice(0, pagesRead).map((x, i) => `## Page ${i + 1} of ${pages}\n${x}`).join("\n\n")}\n`;
  return { meta: { kind: "pdf", truncated: pages > 20, pages, pagesRead, chars, charsRead: Math.min(chars, 60_000), textLayer, warnings }, text };
}
