# B7 ENG-1: deviations from / clarifications of CONTRACT v1

Each item: what was built, why. None is imposed on another package silently; items marked **API** or **ENG-2/3** need their agreement.

1. **Staging names.** §2.1 names `.part` and `.ready`. A staged file also needs its metadata and (Office) derivative before it is sent, so
   staging holds `<id>.ready.json` and `<id>.ready.md` too; the sweeper removes the set together (all its own names, nothing else). The
   upload id IS the file id (no second id).
2. **Sent metadata name.** `app-files/<id>.meta.json`, not `<id>.json`: a JSON document's own original is `<id>.json` (§2.1 would collide).
3. **When a file becomes "sent".** On the chat.send ack **or** an unknown outcome (it may have reached the engine); a definite refusal
   leaves it `staged`. A file already sent is accepted again only by a resend of the same `clientMsgId` (stored as a hash). **API**: mirror.
4. **Idempotency conflict.** Same `idem`, different bytes → 409 `conflict` (`reason: "idem_reused"`): not in §2.2's closed list, which has
   no code for it. **API**: map it.
5. **Extra non-list answers of POST /files.** 411 `bad_request` `length_required` (no Content-Length), 400 `bad_request` `bad_idem` /
   `incomplete` (client cut the body), 401 `bad_signature`, 404 `files_unavailable`. All before or instead of storing anything.
6. **Status codes** chosen for the closed list: unsupported_type 415, empty 400, too_large 413, macro_rejected/encrypted/corrupt/unsafe 422,
   busy/rate_limited 429 (`busy` carries `retryAfter` in **seconds**), quota/storage 507, engine_unavailable 503. `expiresAt` is ms epoch.
7. **`?kind=` hint.** Bytes cannot tell txt/md/csv apart: the API may pass `?kind=` (from the extension it saw); it only chooses among text
   kinds and must agree with the bytes otherwise (a mismatch is `unsupported_type`). Without it: json if it parses, else txt. **API**.
8. **Text kinds that are not UTF-8** (review fix, supersedes the first version): UTF-16 with a BOM and plausible Windows-1256 Arabic are
   accepted with the NEW warning code `transcoded` (not in CONTRACT §2.3's list) and sent to the engine as UTF-8; the original bytes are
   kept. Any other non-UTF-8 text is refused `unsupported_type`; NUL bytes outside UTF-16 are binary. `not_utf8_text` is no longer emitted
   by the bridge. **API/WEB**: show `transcoded` ("converted to UTF-8"); it is not a coverage loss.
9. **Text warning threshold.** 55,000 characters for text kinds as for PDF (§2.3 states it for PDF), so the warning is conservative.
10. **PDF without the confined extractor (superseded 2026-12-02, owner decision).** There is no PDF pre-check library any more. A PDF is read only
    by the confined extractor; where it is not available under the required isolation, PDF uploads answer 503 `engine_unavailable` and `pdf`
    is left out of `attachments.files.kinds` (§0: no silent truncation). A PDF's pages, text layer and warnings come from the extractor's meta, and the model
    receives its derived text (never the PDF itself).
11. **Scanned PDF.** Warned `scanned_images_only` (§2.3 wording; the lab's `scanned_unreadable` is not emitted because the bridge does not
    know whether the model has vision). With an extractor reporting `ocr: true`, the extractor is called with `kind:"pdf"` and its OCR text
    is sent as `doc-<n>.md` instead of the PDF (`files.ocr.v1` advertised only then). **ENG-2**: support `kind:"pdf"`.
12. **Derived text bound.** The bridge enforces ≤ 60,000 UTF-16 code units (lab L10) whatever the extractor returns: it cuts the body
    (never inside a surrogate pair), appends `[TRUNCATED by BASHT: …]` and adds `text_truncated`. Derivative files > 4 MiB are refused.
13. **Engine send mappings only with files on.** `classifySendError` maps empty/invalid base64 → 400 `bad_request` (`engine_attachment`) and
    save failure → 503 `engine_storage` only while files are open; `engine_storage` is appended to `threads.definiteRefusals` then. Flag off:
    unchanged (outcome_unknown), so the closed list the API mirrors does not change without the flag. **API**: add `engine_storage`.
14. **`attachmentsTooLarge` no longer sums** (per §2.2 / lab): images-only sends were bounded by the bridge's 14 MiB image total anyway; the
    frame check remains the total gate. The old `images_too_large` reason no longer comes from the link (the bridge's `parseImages` still uses it).
15. **Files per turn vs images.** Images + files ≤ 8 per turn (write link `MAX_ATTACHMENTS`), and the 18 MiB total counts images too.
16. **Footer and message length.** Footer lines count against the 8,000-character message limit (`bad_message` if the owner's text + footer
    exceed it). The footer names the derived file's original by id and its path under `<stateDir>/app-files` — see open question (thread-tools
    blocks reads of the state dir, so the path is informational until ENG-3 allows `app-files` read-only).
17. **Legacy `/send` refusal and thread `files` only with the flag on.** With the flag off a `files` field is not read (exactly today).
18. **Outgoing `attachment` blocks.** Listed (files on) and served only when `artifacts.download` returns base64; the url-mode download the
    lab observed (`mediaTicket`) answers not_found for now — outgoing delivery is ENG-3 (L7 chose the outbox marker route, wired as the
    injected `outbox` dependency).
19. **Taint window before the run ends.** `markTainted` is called before chat.send with `untilMs = now + 2 h` (covers a run waiting on
    approvals), then refreshed to end + 15 min on the run's terminal event or the first terminal read. A failed mark refuses the send
    (503 `not_written` `taint_failed`, definite). **ENG-3**: the guard must treat a present mark as tainted until `untilMs`.
20. **Engine-side quota.** No hard cap on the permanent store (§5: the owner deletes); staged bytes ≤ 1 GiB (`quota`) and ≥ 512 MiB free on
    the volume (`storage`). Daily quota stays at the API.
21. **Review fixes (b7-engine fd42aa8).** Files asked for while closed (flag off included) are refused (400 `bad_request`,
    `filesReason: files_unavailable`; legacy `/send` 400 `files_not_supported`) instead of being ignored. The footer is capped at 900
    characters (the API reserves 1,000 of 8,000). The message total counts native kinds by original size and Office by derived size
    (docs/BASHT_FILES.md "Message total"). The PDF pre-check runs in a worker with a 20 s bound (timeout → `corrupt`).
