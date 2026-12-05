# BASHT B7 — Production acceptance record

Date: 2026-12-04 (UTC). Status: **accepted by the owner for natural use; closed with the open items in §6**.

This is the record of what was released, what was verified in production, by whom, and what remains open. It contains no secret
values, file names, file contents or conversation text. Runbook: `docs/BASHT_B7_RELEASE.md`.

## 1. What is live

| Component | Version / state |
|---|---|
| Engine (Railway service `OpenClaw`, OpenClaw 2026.11.10) | pinned to `4688f2a` (PR #9 merge), deployment `c21282b6`; `BASHT_FILES=on`; `BASHT_DOCS_URL` and `BASHT_DOCS_TOKEN` (Railway reference, never printed) |
| `basht-docs` (private Railway service) | front uid 10001 / parser uid 10002, seccomp, HMAC auth; the self-test reports `level=seccomp`, `auth=on` |
| API `safwan-api` | deployment `d464a196` on app `main` `b085fb9`; `BASHT_FILES=on`; migration 0009 applied |
| Web `@safwan/web` | no flag of its own; reads `files_v1` from the API `engine-status` |
| Staged-file sweeper | `BASHT_STAGED_SWEEP` stays **dry-run** (see §6) |
| Agent instructions | the approved attachments section appended to `/data/workspace/AGENTS.md` (1,623 chars, sha256 prefix `50c646ff`), with a backup; `agents.defaults.bootstrapMaxChars` raised 20000 → 32000 first because the file was already truncated at 20,000 chars |
| Skill | `basht-office-documents` synced into `/data/workspace/skills` |

Backups taken before the changes: `pre-B7-0009-2026-12-04`, `pre-B7-FILES-on-2026-12-04`.

## 2. Gate (fail-closed) in force

`filesOpen = store ready AND threadsOpen()`: files open only while the independent-threads protection is verified. Attachments taint the
conversation (cards for exec / write / send / automation); extractor output is wrapped in `<!-- BASHT-UNTRUSTED-DOCUMENT … -->` with a warning
banner. The office sandbox requires `seccomp` and the engine logs `[files] office sandbox level=seccomp required=seccomp ok` at start.

## 3. Evidence collected

Source of each item: Railway logs and metrics read by the development session; the agent's own exec for the engine-side client; the owner's
statement for the app test.

| # | Check | Result |
|---|---|---|
| E1 | Engine start-up | sandbox `seccomp` ok; threads protection verified; sweeper started in dry-run |
| E2 | Sweeper first pass | `scanned=93 eligible=0 removed=0 failed=0 skipped=young=93` (dry-run; nothing removed) |
| E3 | `basht-docs` start-up | `separation verified: front uid 10001, parse uid 10002 … auth=on`; healthcheck ok. Earlier restarts at 20:11 and 20:18 UTC refused to start because the token was not yet set; that is the designed fail-closed behaviour, stable since 20:25 |
| E4 | `basht-docs` auth failures | none logged after 20:25 UTC |
| E5 | Production extraction through the agent's exec (engine → `basht-docs`) | five kinds extracted `outcome=ok` (pdf ×2, txt, csv, json) at 22:00 UTC, plus one more pdf at 22:07 |
| E6 | The owner's first real upload (22:52 UTC) | API `POST /files` 201 → `basht-docs` extract `kind=pdf size=49730 outcome=ok` → engine `attachment taint: turn with files` → API `GET /files/{id}` 200 ×2 |
| E7 | Leakage | no `DOCS_TOKEN`, `BASHT_DOCS`, `Bearer` or canary strings in engine logs since the release; `basht-docs` logs carry only request id, kind, size, outcome, duration (no file names) |
| E8 | API errors in the window | one 502 on `/basht/events` at 21:31:01 (the engine restart of the release window); one 503 on `GET /assistant/state` at 21:55 — the same endpoint returned 503 earlier the same day (14:25, 17:04, 17:05) before the release, so it is not related to B7 (unrelated module; not investigated here) |
| E9 | Engine memory | 3 h window: avg 3.85 GB, max 5.05 GB, current 4.06 GB; limit 24 GB. The earlier HQ alert threshold of 4.5 GB was crossed in peaks; HQ owns the monitoring and any action |
| E10 | Owner test | the owner reports the application test succeeded (natural use) |

## 4. Verification not done by the development session

- `/app/v1/status` content was not read directly (it needs the app token, which must not be handled here); the same state is visible through the
  API `engine-status` consumed by the web.
- The production injection-document test through the app was **not** run by the owner. The engine-side client was exercised in production on
  benign kinds (E5), and the injection scenarios (D9) were run in the lab on the real runtime before the release (see the canary kit README).
  A re-run of the injection PDF in production was attempted through the agent but its approval card was left unanswered and it was abandoned; it
  can be repeated on request.
- Memory behaviour under sustained file traffic is only one real upload deep (E6).

## 5. Rollback (unchanged)

Unset `BASHT_FILES` on the API and on the engine (the engine needs one deployment by HQ in its window); DB backups above. The staged-file
sweeper stays dry-run, so nothing is deleted by it.

## 6. Open items

1. **Sweeper dry-run for one full week from the first real upload (2026-12-04 22:52 UTC)**: review the counts on or after **2026-12-11 22:52 UTC**
   and the owner decides whether to set `BASHT_STAGED_SWEEP=on`.
2. Watch the engine RSS (HQ): peaks above 4.5 GB were seen on the day of release.
3. The OpenClaw 2026.12.2 update remains a separate track, not part of B7.
4. Cleanup by the owner: empty Railway project `basht-selftest-diag-tmp`, branch `claude/b7-selftest-diag-tmp`, optional `b7-reference` tag.
5. The `validate` isolation level is the documented, owner-approved one (`docs/BASHT_DOCS_SERVICE.md`); no change here.
