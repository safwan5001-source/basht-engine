# B7 ENG-3: deviations from / clarifications of CONTRACT v1 (§2.2 outgoing, §5, §7)

1. **Prerequisite carried from deferred PR #65 (E0 only)** in its own commit: the approval preview/flagged text the taint card reuses.
   Files: `src/plugins/basht-resume-guard.mjs`, `src/basht-resume-guard.test.mjs`, `src/protection-plugins.js` (+test), `src/exit-code.js`
   (+test), `src/server.js` (only the `exitCodeOf` hunk), `src/persona/AGENTS.md`, `src/agent-persona.test.mjs`,
   `docs/BASHT_THREADS_RELEASE.md`. Not carried: E1/E2 and `docs/BASHT_B6_ENGINE_CONTRACT_CHANGES.md` (E1/E2 text only).
2. **Gated set is a closed FREE list, not a list of acting tools.** In a tainted session everything is gated except named read-only tools
   (exact names). Stricter than §7's list: `web_fetch`, media generation, unknown plugin/MCP tools are gated too.
3. **`message_received` signal only while `BASHT_FILES=on`, only for app sessions** (`agent:main:app:owner[:<tid>]`, owner decision
   2026-12-01: WhatsApp and every other session unchanged), audio excluded.
4. **Window:** ENG-1's 2 h initial mark + end+15 min refresh confirmed; the mark is last-writer-wins (the refresh shortens it); the guard
   adds per-run stickiness so no run loses its taint mid-way.
5. **No outbox write exemption** (§4 of the security doc): links planted earlier make it unprovable.
6. **Outgoing refs** are bound to the file identity (dev/ino/size/mtime) and, when given, the message id; ENG-1 calls without a message
   id and binds by re-deriving from the message. Listing MIME is plain; the served type of text kinds adds `charset=utf-8`.
   `extractOutboxFiles` also returns `rejected:[{name, error}]` (ignored by ENG-1's `outboxOf`).
7. **Thread-tools read carve-out** for `<stateDir>/app-files/**` (ENG-1 request): read/ls/grep/glob only; `file://` and `@`-prefixed
   absolute forms stay blocked (stricter, an artefact of the existing candidate resolution).
8. **Staged sweeper** is opt-in by `BASHT_STAGED_SWEEP` (`dry-run` | `on`), not by `BASHT_FILES`; not wired into `server.js` (the wrapper
   line is documented).
9. **verify-files** lives in `scripts/`; its tests are `src/verify-files.test.mjs` (the npm test glob does not run `scripts/*.test.mjs`).
10. **Security review fixes (b7-fix-guard):** web_search, x_search, progress_card and URL-taking pdf/view_image are gated under taint;
    the exact `basht-extract` command is free; exec cards show `Shell: […]` and the command's start and end; with `BASHT_FILES=on` a
    missing `app-taint` dir is tainted (the wrapper creates it) and the app-* dirs are in the tamper catalog; files marks are sticky
    (non-owner runs blocked after the window); plugin-owned tools never ride the free list; app keys are canonicalised (trim + lowercase);
    a call without a key uses its run's recorded key. Images in `images[]` do not taint (documented residual).
