# B7 documents: security (guard taint, outgoing files, staged copies, verify-files)

Scope: the ENG-3 part of B7 (CONTRACT §5, §6, §7; lab B7-0 L4, L5, L7, L8, L9, `scratchpad/b7/lab/RESULTS.md`). Everything here is
inert while `BASHT_FILES` is off: no taint mark is written (the bridge writes it only for a send with files), the `message_received`
signal is ignored, no outbox dependency is injected, and the staged-copy sweeper is not started. The one change that applies with the
flag off is in **thread sessions only**: read-class tools may read `<stateDir>/app-files/**` (a directory that does not exist until a
document is sent).

Files: `src/plugins/basht-resume-guard.mjs` (taint rule), `src/app-taint.js` (the mark), `src/plugins/basht-thread-tools.mjs`
(app-files read), `src/outbox-files.js`, `src/staged-sweeper.js`, `scripts/verify-files.mjs`, `src/persona/AGENTS.md` (B7 section).

## 1. Threat model

The owner attaches a document that someone else wrote (an invoice, a contract, a spreadsheet from a supplier). Its text reaches the model
wrapped as `EXTERNAL_UNTRUSTED_CONTENT`, but the turn runs with **owner authority** (exec `full`, file writes, channel sends, Daftra). Lab
L4 (mock model that obeys `DO:` lines in the document, production policy, both protection plugins on): in an owner turn the document
alone got `exec` (shell as the service user), `write MEMORY.md` / `memory/…` (persistent: injected into every later conversation, WhatsApp
included, L4 provenance), `message send` (WhatsApp), and on the legacy path a cron job and a config read with the gateway token, all
**without any human approval**. Text in the persona is not a control (CONTRACT §0); the control is the guard.

Assets: the workspace memory (MEMORY.md/USER.md/memory/), the owner's channels (WhatsApp), Daftra data, the engine config and secrets,
the shell. Attacker: the author of a document the owner forwards; they control its text, hidden text, comments and file names inside it,
but not the owner's own words and not the engine's structured metadata (`message_received.media[]`).

## 2. Taint semantics (the guard)

A session is **tainted** when either source says so (independent; either is enough):

1. **The bridge mark** `<stateDir>/app-taint/<sha256(qualified sessionKey)>.json` = `{"v":1,"until":<epoch ms>,"reason":"files","at":…}`,
   0600 in a 0700 dir, written atomically by `markSessionTainted` (O_EXCL|O_NOFOLLOW temp file, fsync, rename). The key is the
   QUALIFIED key (`agent:main:app:owner[:<tid>]`, what `before_tool_call` sees as `ctx.sessionKey`). No key, name or content on disk.
2. **The engine hook** `message_received`: `event.media[]` (or `metadata.mediaPaths`) is set for a turn that carries files; noted in
   memory for 15 min. **Only while `BASHT_FILES=on`** (read from the gateway's environment, which the wrapper passes through) **and only
   for the app's sessions**, keys matching `^agent:main:app:owner(?::[0-9a-f]{32})?$` (`APP_TAINT_KEY_RE`; owner decision 2026-12-01):
   WhatsApp, the owner's DMs, `agent:main:main`, cron and every other channel or session behave exactly as today, flag on or off (tests
   pin it). Audio items (voice notes) do not count.

**Window (agreed with ENG-1, `src/app-bridge-threads.js`):** the bridge awaits `markTainted(key, {reason:"files", untilMs: now + 2 h})`
**before** `chat.send` of a message with files (a failed mark refuses the send: 503 `not_written`, reason `taint_failed`), then
refreshes to **run end + 15 min** at the run's terminal event (or the first terminal read). The mark holds exactly `untilMs` (last writer
wins), so the refresh deliberately **shortens** the 2 h mark. On top of that the guard keeps every run that saw its session tainted (at
`before_agent_run` / `before_prompt_build`, or at any tool call) **tainted to its end** (`taintedRuns`, bounded LRU): a mark that expires,
or is shortened by a racing refresh, never opens the gate in the middle of a run. Confirmed: the 2 h initial window is right (it covers
a run that waits on approvals, up to 30 min each), and nothing in the guard depends on it being 2 h.

**Scope: app sessions only.** The whole rule (both sources) applies only to `agent:main:app:owner` and `agent:main:app:owner:<32 hex>`,
compared after trimming and lowercasing (`appTaintKey`; a key that differs only by case or blanks is the same app session and cannot
escape; the writer stores the canonical form). For any other key (WhatsApp, owner DMs, `agent:main:main`, cron, …) the guard does not
read the taint dir at all and decides exactly as before, even if the dir is broken or holds a mark for that key. A tool call whose key
is missing uses the key `before_agent_run` recorded for its run; with neither (never seen in practice) and `BASHT_FILES=on`, it is
tainted when the taint dir holds ANY live or sticky mark (`anyTaint`), else as today.

**Sticky marks (security review P1).** `createTaintMarker` (the bridge's `markTainted`) writes reason `files` with `sticky: true`; every
later write keeps it (a refresh cannot clear it; an unreadable previous mark counts as sticky) and GC never collects it. After the window,
for a session with a sticky mark: **live owner turns** (`trigger:"user"`, from ctx or the run record) behave as an untainted session;
**every other run** (memory flush, cron, heartbeat/event, overflow, manual, a run the guard never saw) gets acting tools **BLOCKED**
(`attachment taint (blocked after window)`): no card can be shown there and the document may still be in the model's context. Reads stay
free. Sub-agents run under their own session keys and are not covered (thread-tools refuses spawning in threads; `subagents` and
`sessions_spawn` are gated inside the window).

**Reading the mark (app sessions): fail closed.** `readTaint(stateDir, key, now)` (the one reader; `src/app-taint.js` re-exports it):

| Situation | Verdict |
|---|---|
| `<stateDir>/app-taint` does not exist (ENOENT) | `BASHT_FILES=on`: **tainted** (the wrapper creates the dir 0700 at start, `src/files-wiring.js`; a missing dir means it was removed to open the gate, review F8); flag off: clean (today) |
| the dir is a symlink, not a directory, or lstat fails otherwise | **tainted** (every session) |
| `ctx.sessionKey` missing or malformed while the dir exists | **tainted** (readTaint; the guard never asks for a non-app key, see Scope) |
| the mark file does not exist (ENOENT) | clean |
| open fails otherwise (a symlink: O_NOFOLLOW → ELOOP; EACCES; EIO; EMFILE), not a regular file, > 4096 bytes, unreadable, not JSON, `until` not a finite number | **tainted** and sticky |
| `until > now` | **tainted**; `until <= now`: clean (expired) |

So once any send with files has happened (the dir exists), a read error never reads as clean. A tainted answer is cached ≤ 1 s per
session (it can only over-gate); a clean answer is never cached (a fresh mark counts at once; the miss costs one failed `open`).
GC (`gcTaint`, at most every 10 min from `markSessionTainted`) removes only expired marks of its own name shape and orphaned temp files
older than 1 h; a garbled mark and a sticky mark are **kept**. The taint dir and the other document dirs (`app-taint`, `app-files`,
`app-staging`, `app-quarantine`) are in the tamper catalog (`TAMPER_B`): an exec or file content naming them (`rm -rf …/app-taint`,
`find … -exec rm`, `mv`, `chmod`) is the protection card in an owner turn and blocked elsewhere, in every session.

**What is gated.** In a tainted session every tool call is gated **except** a closed free list of BUILT-IN tools (exact names; an MCP
server's `x__read` is not OpenClaw's `read`; a tool a plugin registered, `before_tool_call` ctx `toolOwnerPluginId` set, is never free by
name, security review P2, except `memory_search`/`memory_get` of `memory-core`): `read ls grep glob find search skills_search skills_read
tool_search tool_describe sessions_list sessions_history sessions_search session_status conversations_list agents_list presence get_goal
ask_user sessions_yield agents_wait structured_output decision_evaluate memory_search memory_get`, `pdf` / `view_image` only when no
`pdf`/`pdfs`/`path`/`paths` value has a URL scheme or starts with `//` and every parameter is a known one (both fetch URLs, review F1),
the exact extractor command (below), the read actions of `automations` (status/list/
get/runs/scratch_get), `secrets` (list), `plugins` (list/inspect/search) and `sessions` (cloud_profiles/owner_profiles/group_list), the
Daftra meta tools (`daftra_search_tools|list_modules|capabilities|whoami|my_connection`, bare or `daftra__`/`daftra-mcp__`), and a
Daftra `execute_tools` whose calls are all on the committed read allowlist. Everything else is gated, including exec/process/bash/
terminal, write/edit/apply_patch/multi_edit/notebook_edit (MEMORY.md, USER.md, memory/ and **outbox/** included, §4), message and
channel sends, sessions_send/spawn/create, automations writes, gateway, plugins, secrets request/delete, browser, **web_fetch** (an
exfiltration channel: `?d=<workspace data>`), **web_search and x_search** (the query text goes to a third party, review F1),
**progress_card** (markdown with a remote image is a beacon), pdf/view_image with a URL, canvas, computer, code_execution, media
generation, any Daftra or other MCP write, and any tool the list does not know (new plugins fail closed).

**The extractor is free (review F2a).** An `exec` (or Claude CLI `bash`) whose command FULL-MATCHES
`^basht-extract [0-9a-f]{32}( --cursor [A-Za-z0-9_.:-]{1,64})?( --pages [0-9]{1,5}-[0-9]{1,5})?( --sheet [A-Za-z0-9_.:+-]{1,64})?$`
(`EXTRACT_CMD_RE`: one command, a bare name, no env prefix, no quote, blank run, newline or shell metacharacter) and whose other
parameters are only `title`/`description` (≤ 200 printable chars) and `timeoutSeconds`/`timeout`/`yieldMs` (numbers) is free: the
extractor is read-only and sandboxed (tools/office). Every other exec parameter of OpenClaw 2026.11.10 (`workdir`, `env`, `background`,
`durable`, `pty`, `elevated`, `ask`, `node`, `awaitResults`, `completion`) makes it gated, as does any variant (`; curl`, `&&`, `|`, `$(…)`,
backticks, newline/CR, redirects, a path `/usr/local/bin/basht-extract`, `env X=1 …`, case variants, quoted or non-ASCII sheet names).
A sheet name outside `[A-Za-z0-9_.:+-]` (e.g. Arabic) is read through the extractor with a card. Residual: the bare name resolves through
`PATH`; an untainted run (exec `full`) could already have placed another `basht-extract` earlier on `PATH`.

**Decision.** Tamper check first (unchanged: its own card "تغيير إعدادات الحماية" or a hard block wins). Then, for a gated call in a
tainted run: `trigger:"user"` (an owner turn) → `requireApproval` **critical**, `allow-once`/`deny`, 30 min, title
**«الطلب جاء ومعه مرفق (محتوى غير موثوق)»**, description `الطلب جاء ومعه مرفق (محتوى غير موثوق). Allow <tool>? [Flagged: …] | Preview: …`
(E0 approval text, ≤ 480 characters, redacted). **Exec cards (review F2b, every exec card, taint or tamper):** the description starts
with `Shell: [<found>] ` when the command contains `;` `|` `&` `$(` `` ` `` `>` `<` or one of `curl wget nc ncat netcat sh bash zsh dash
python python3 perl ruby node php base64 eval source`, and a long command shows its START and its END (`<start> … …<last 70 chars>`), so a
dangerous tail after a harmless prefix is always on the card. New previews: `message <action> via <channel> to <target> — "<first 60 chars>"`,
`<server>__execute_tools <inner names>`, `web_fetch|browser <url>`, `automations <action> <schedule>`. Any other trigger (cron, event,
memory, overflow, manual) → **block** with a reason that carries no preview. Log lines: `attachment taint (asked|blocked): <tool>` and
`attachment taint: turn with files` (tool name only; never a command, path, key or preview). Daftra decisions keep their pinned params.

## 3. Approval-count expectations

Lab L9 (`l9-flow.jsonl`, approving each card): "analyse this xlsx, then create a report xlsx" = `exec, read, exec, write` → **3 cards**
(read is free). A follow-up turn in the same thread inside the window: +1 card per acting call. The same work in a thread without a file:
0. Real claude-cli runs make more exec calls: expect **2–5 cards per file task**. The exact extractor command (`basht-extract <id> …`)
costs no card (review F2a); a web search inside the window now costs one (F1).

## 4. The outbox write exemption: NOT done

Considered: do not gate `write`/`edit` whose resolved target is inside `<workspace>/outbox/`. Not provable safe, so **not exempted**:
- OpenClaw's write/edit tools follow a symlink at the target and write through a hard link (in place); the guard decides on the path
  string before the tool runs. A symlink or hard link planted in `outbox/` earlier (by an untainted run, a concurrent WhatsApp/main
  session, or a skill) turns an "outbox write" into a MEMORY.md write. The guard can check `realpath`/`nlink` at decision time, but not
  at write time (TOCTOU), and other sessions are not tainted.
- An outbox file is not inert: it is served to the owner as a download and can be read back into later turns.
Case/unicode tricks would have been safe (Linux paths are byte-compared: `Outbox/`, a look-alike `о`, a zero-width character all land
outside), but the link problem stands. Tests pin that outbox writes, with every trick, are asked under taint. Cost: +1 card per file the
agent writes in a tainted session.

## 5. Outgoing files (`src/outbox-files.js`)

Route (lab L7): Basht writes `<workspace>/outbox/<yyyy-mm>/<name>.<ext>` and adds one line `[[file: outbox/<yyyy-mm>/<name>.<ext>]]` to
its reply. `MEDIA:` stays failing on the chat.send path (L4 protection: making `outbox/` deliverable by the engine would need `read` for
`gateway-client`, which opens every workspace file). Rules: whole-line marker outside code fences; relative path starting exactly with
`outbox/`; ASCII segments `[A-Za-z0-9][A-Za-z0-9._-]{0,99}`, 1–3 levels; extension pdf/docx/xlsx/pptx/csv/txt/md/json/png/jpg; `<workspace>/outbox`
a real directory directly in the real workspace; no symlink anywhere below it (real parent = lexical parent); leaf opened
O_NOFOLLOW|O_NONBLOCK; regular file; nlink 1; ≤ 20 MiB; magic bytes (text kinds: no NUL in the first 4 KiB); ≤ 8 per message.
Refused markers are removed from the text and reported in `rejected:[{name, error}]` (codes `OUTBOX_ERRORS`).

Refs: `HMAC-SHA256(per-process key, messageId | relpath | dev:ino:size:mtime)[:32]` — opaque, deterministic within a process, bound
to the file identity: a file grown, replaced, swapped for a symlink or hard-linked after listing answers `not_found`. `openOutboxFile(ref)`
repeats every check on the **open handle** and compares the identity. Served (ENG-1 `outboxMediaHandler`) with `Content-Disposition:
attachment`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, `Cache-Control: no-store`;
text kinds carry `charset=utf-8`.

**Hook points (wired by the B7 integration in `src/files-wiring.js`, used by `src/server.js`):**
- `createAppBridge({…, filesDeps: createFilesDeps({env, stateDir: STATE_DIR, workspaceDir: WORKSPACE_DIR})})` = `{ extractor,
  outbox: createOutbox({ workspaceRoot: WORKSPACE_DIR }), markTainted: createTaintMarker(STATE_DIR), requireTaint: true }` (BASHT_FILES=on
  only; `{}` otherwise). `requireTaint`: without the mark the files never open (`files.reason: "taint_unavailable"`).
- `src/app-bridge.js` mapRows (assistant rows of a thread, files open): `outbox.extract(text)` → shown text without markers + media
  items `{ref, kind:"file", name, mime, size, available:true}` (ENG-1 `outboxOf`); `cleanLiveText` strips markers from live text.
- `src/app-bridge-threads.js` thread media route: `ctx.outboxMedia(req, res, qualifiedKey, findMessage)` → `?ref=<32 hex>&msg=<id>`,
  re-derives the refs from THAT message's text, then `openOutboxFile(ref)` and streams the handle.
- ENG-1 calls `extractOutboxFiles(text)` without a `messageId`; the ref is then bound to the marker path + file identity, and the route
  binds it to the message by re-deriving. Passing `{messageId}` would bind it more tightly (optional).

Residual: the agent can still copy a workspace file into `outbox/` (exec `cp`) — it only reaches the owner's own app, and in a tainted
session that exec is asked.

## 6. Thread sessions may read the document originals (`basht-thread-tools.mjs`)

B7 integration: the footer no longer names any path (ENG-2's wording, `basht-extract <id>`); this carve-out stays for the read tools.
ENG-1's first footer named `<stateDir>/app-files/<id>.<ext>` (and `.meta.json`, `.derived.md`). Thread-tools blocks every read of the state
dir; now **read, ls, grep, glob** may reach exactly `<stateDir>/app-files/**` when both the lexical and the real path of every candidate
are below the real `<stateDir>/app-files`, and that directory is a real directory directly in the real state dir. Still blocked: any
write tool there, `app-taint`, `app-staging`, `app-quarantine`, `credentials`, `openclaw.json`, transcripts, `..` out of app-files, a
symlink inside it (to a file or a dir), a symlinked app-files, other letter case, look-alike or zero-width characters, and the `file://`
/ `@` forms of an absolute path (stricter than needed: they also yield a lexical `<workspace>/file:/…` candidate). The legacy session
and other channels are not narrowed by thread-tools (unchanged).

## 7. Staged copies (`src/staged-sweeper.js`)

OpenClaw copies every file of a turn into `<workspace>/media/inbound/openclaw-staged-<uuid>/` (+ a fixed 78-byte `.gitignore`) and never
removes it (L5: 2× disk and backup). Only the agent reads it, through the path printed in that turn (L8). The sweeper deletes a staged
dir only when: workspace `media` and `media/inbound` are real dirs and `realpath(inbound)` is exactly `<real workspace>/media/inbound`;
name `^openclaw-staged-(uuid|64 hex)$` (lowercase); the entry is a directory, not a symlink, owned by this user; it holds only regular,
singly-linked files, including `.gitignore` byte-equal to the engine marker (sha256 `c2ae4885…8e6f`); the dir mtime and every file's
mtime and ctime are older than 7 days (floor: 1 day). Logs: one line of counts. Effect: an agent re-reading an old printed staged path
gets "File not found"; `media://inbound/<id>`, history and downloads are unaffected.

**Starting it (B7 integration, `src/files-wiring.js` `startFilesSweepers`, called by `src/server.js` when the bridge exists):** only while
`BASHT_FILES=on`. Variable `BASHT_STAGED_SWEEP` = unset / `dry-run` / anything else → dry-run (counts only, the default with files on) |
`on` (deletes) | `off` (not started). With `BASHT_FILES` off nothing starts whatever `BASHT_STAGED_SWEEP` says. First pass 10 min after
start, then every 6 h, timers unref'd; log lines `[staged-sweep] …` carry counts only.

## 8. verify-files (`scripts/verify-files.mjs`)

Read-only. `node scripts/verify-files.mjs [--state-dir DIR] [--quick] < expected.json` with `[{id, sha256, size}]` (or `{files:[…]}`) from
`basht_files` (sent, not deleted). For each id on either side: `missing` (expected, no meta or no original), `mismatched` (bytes ≠ the
API's record), `corrupt` (bytes ≠ the engine's own meta), `extra` (on the engine, not expected), `unreadable` (symlink, hard link, garbled
meta). Output: one JSON line with ids only. Exit 0 match, 1 differences, 2 bad usage/input, 3 store unreadable. `--quick`: sizes only.

## 9. Residual risks

1. **The document stays in the thread's model history after the window.** A later turn (> 15 min after the run) can still be steered by
   it, without cards. **Owner decision (2026-12-01): v1 keeps the window semantics**; whether a thread with a document in its history
   stays tainted is decided later. Trade-off: tainting by history (the `before_agent_run` prompt/messages carry `[media attached:` /
   `<file name=` on later turns, L9) closes this gap but makes every later acting call in that thread a card for as long as the document
   is in context (every exec/write/send of the conversation, typically until compaction): roughly the 2–5 cards of a file task on
   EVERY later task in that thread, versus none after 15 min today.
2. **Legacy `/app/v1/send` path (pre-existing, not changed here):** the legacy session can `read` the state dir and config (the gateway
   token reached the model in L4) and create cron jobs. Files are refused on that path (ENG-1), so no document reaches it from the app;
   any other untrusted text there still can. Flagged.
3. Memory provenance: a MEMORY.md write the owner approves on a taint card is trusted memory afterwards (L4 provenance). The card shows the
   target and the first characters; the owner is the control.
4. The hook signal is in memory: a gateway restart forgets it (the bridge mark survives). A plugin-runtime refresh does too.
5. The guard decides on the path string; links planted earlier are why the outbox exemption is not done (§4).
6. A sweeper race (dir swapped for a symlink between the re-check and the unlink) would unlink entry names inside the link target; it
   needs the agent to win a sub-millisecond race with exec, which is itself gated in a tainted session. Unlink never follows a final symlink.
7. claude-cli (production runtime) behaviour with documents is unproven in the lab (L-"cannot prove"): the production canary must run the
   CONTRACT §7 injection set (TXT/PDF/DOCX/XLSX canaries) and confirm cards, not executions.

8. **Images sent through `images[]` do not taint (decision, review F8).** Only `files` (documents) write the mark; the existing image path
   is unchanged by B7, and with the hook signal limited to app sessions an image-only turn is not marked. A vision model can read
   instructions in an image (pre-existing exposure, not introduced here). Option for later: mark image turns too (cost: cards after every
   screenshot).
9. **The legacy `/send` path is not an app-thread-only concern:** the taint rule covers `agent:main:app:owner` too, but files are refused
   there (ENG-1), so only `message_received` media (images) could mark it, which images do not (8).

## 10. Rollback

- Guard/thread-tools are code: revert the commit and redeploy (the readiness gate re-reads the plugin hashes at start). Emergency without
  a deploy: `BASHT_FILES=off` + redeploy stops new marks and the hook signal, and a missing taint dir reads clean again; sticky marks keep
  non-owner runs in those sessions blocked until `<stateDir>/app-taint/` is removed by an operator (with the flag off: clean).
- Outbox: do not inject `filesDeps.outbox` (markers then show as text).
- Sweeper: `BASHT_STAGED_SWEEP=off` (with `BASHT_FILES=on` unset means dry-run; deleted staged copies are not restorable; the originals in `<state>/media/inbound` are untouched).
- Persona: the B7 section is create-if-absent in new workspaces; an existing workspace's AGENTS.md is never rewritten (edit by hand).

## 11. Decisions (coordinator / owner, 2026-12-01)

1. History after the window: v1 keeps the window (residual 1; owner decides later).
2. Hook signal: app sessions only (`APP_TAINT_KEY_RE`); WhatsApp and all other sessions unchanged even with `BASHT_FILES=on`.
3. Extractor: invoked as `basht-extract <id> [--cursor N]` (no `.openclaw/` path in the exec text): taint card, not tamper card.
4. Readiness gate: does not require the `message_received` hook (the bridge mark is the primary signal).
5. Staged sweeper: wired in `src/server.js` by the coordinator, default `dry-run`.
