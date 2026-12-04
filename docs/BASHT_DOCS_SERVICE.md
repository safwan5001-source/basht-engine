# basht-docs — the private document-reading service

**Decision (owner, 2026-12-04):** documents (PDF / Word / Excel / PowerPoint) are hostile input. They are parsed on a **separate Railway
service** with no production data, no volume and no public domain (its only secret is the call token, held by the front and the launcher — never by the parser), by the **existing, unchanged extractor**
(`tools/office/safe_extract.py` + `worker.py`). The OpenClaw (engine) service parses nothing. This replaces the `kernel`
(Landlock) requirement that Railway's kernel cannot provide (`6.18.60-railway`: seccomp yes, Landlock no).

```
 app → engine (OpenClaw service)                     basht-docs (own VM, own image: Dockerfile.docs)
        │  src/office-extract.js (remote mode)         ┌─ launcher.py  root, no parser/HTTP: proves the separation, runs jobs (reduced caps)
        │  tools/docs-client/remote_extract.py         │    ├─ FRONT  server.py --front   uid 10001, holds the token, HTTP, HMAC check
        │   signs every request (HMAC, BASHT_DOCS_TOKEN)│    └─ JOB    executor.py          uid 10002, no sockets/ptrace/signals to the front:
        │  http://basht-docs.railway.internal:8080 ──► │         POST /extract   → safe_extract.py (UNCHANGED)
        │                                              │         POST /validate  → validate_output.py --in-service (same script)
        └◄ derivative.md, csv/*, pages | checks ◄──────┘         GET  /probe     → the extractor's probe + the proven separation
```

## What the isolation is (and is not)
| Layer | Where | Proof |
|---|---|---|
| Separate machine, no volume / production data / public domain; the only secret is the call token (never in the image) | Railway service settings + `Dockerfile.docs` (no `VOLUME`, no secret-like ENV) | `scripts/check-dockerfiles.mjs`; domains list empty |
| Required worker level `seccomp` (`DOCS_REQUIRE_SANDBOX`, `kernel` allowed, `audit-hook-only` refused at start); a host that cannot prove it parses nothing (`engine_unavailable/sandbox_required`) | extractor `prove_sandbox` + front | `test_a_host_that_cannot_prove_the_level_parses_nothing`, `test_requirement_cannot_be_set_by_the_request_or_lowered` |
| Worker blocked from network, subprocess, fork, dlopen, native socket/exec/fork; write only inside its dir | extractor worker (seccomp + audit hook; Landlock where the kernel has it) | build gate (`--selftest`) + `test_the_worker_is_isolated_*` |
| Scrubbed environment: the service's variables never reach the extractor; the extractor's worker env is empty | `server.child_env`, `safe_extract.child_env` | `test_extractor_gets_a_scrubbed_environment_and_leaves_no_residue` |
| **Authentication** between engine and service: every request but `/healthz` is HMAC-signed (below); the answer is signed back | `server.Auth`, `remote_extract.sign/response_mac` | `AuthTests`, `Client` (tests), `office-extract-remote.test.mjs` |
| **The parser cannot reach the token**: it lives only in the root launcher and the front's memory (arrives over a socket pair, never an env var/file/argv; front non-dumpable); the job runs as **another uid** | `launcher.py` (drops front → 10001, jobs → 10002), `executor.py` | `test_token_is_in_no_environment_command_line_file_or_log`, `test_the_job_is_the_parse_uid_with_no_capability_network_or_reach` |
| **The parser cannot reach the internal network or other requests**: a seccomp filter on every job denies `socket`/`socketpair`/`connect`/`bind`/`listen`/`accept*`/`send*`/`recv*` (inet, inet6, **unix**, netlink, raw), `ptrace`, `process_vm_*`, `io_uring_*`, `bpf`, `unshare`, `setns`, `userfaultfd`, `perf_event_open`, SysV IPC and POSIX queues, kernel keyrings, `mount`/`fsopen`/`move_mount`/`chroot`/`pivot_root`, handle syscalls, `pidfd_getfd`/`kcmp`/`process_madvise`; `clone3` answers ENOSYS and `clone` with any `CLONE_NEW*` flag is refused (no user/net/mount namespace); `RLIMIT_NPROC`; `no_new_privs`; no capabilities; no supplementary groups; request root `0711` (names unlistable), each request dir `0700` owned by the parse uid only while its job runs; after the job **every** process of the parse uid is killed, scratch (`/tmp`, `/var/tmp`, `/dev/shm`) purged, the tree handed back with links/FIFOs/hard links removed (fd-based, `O_NOFOLLOW`) | `executor.py` | same tests + `test_links_fifos_and_odd_modes_*`, `test_every_process_of_the_parse_uid_dies_with_the_job` |
| **Proof at every start**: the launcher runs a probe through the real job path and **refuses to start** unless uid/groups/env/`no_new_privs`/filter/socket+ptrace denial hold and the job cannot open or signal the front or the launcher or list the request root | `launcher.verify_isolation` | `/probe` → `separation.verified`; `test_launcher_refuses_a_configuration_it_cannot_make_safe` |
| Fail closed: front dies → launcher exits (the container restarts); launcher dies → the front dies (parent-death signal); no `DOCS_TOKEN` (32–256 printable chars) → no start | `launcher.py` | `test_the_supervisor_chain_fails_closed`, `test_start_requires_a_strong_token` |
| Optional network namespace (`DOCS_NETNS=1`, only where the host grants `CAP_SYS_ADMIN`; Railway normally does not): defence in depth, never the boundary | `executor._preexec`, `launcher.split_main` | `test_netns_when_asked_and_possible` |

**Honest limit:** on Railway the worker has seccomp but **not Landlock**: a compromised worker could *read* files of its own container
(the image, which holds no secret) and *write* inside its own temp space only through the blocked-syscall policy (the self-test shows
`native_write_outside` is allowed at this level). That is why the machine itself carries nothing worth reading: the isolation is
the machine + seccomp, not Landlock.

**Second limit (previously open, now closed):** the front, the extractor and the worker used to share one uid. Now the parser's identity (10002) is not
the front's (10001): it cannot read or signal the front, cannot open any socket (so it cannot reach another service, the private network, or the
front), and the token is not in any process it can read. What remains: the launcher is a small **root** process (reduced capability set: `CHOWN`,
`DAC_OVERRIDE`, `FOWNER`, `KILL`, `SETUID`, `SETGID`; it parses no document and no HTTP; it accepts only strictly-validated job descriptions from the
front over a private socket and acts only on request directories owned by the front uid). A kernel-level escape from the filter is outside this model.
**validate_output.py's level:** its job runs as the parse uid with the group filter and the kernel deny-list above, but *not* inside the worker's own
seccomp/audit-hook sandbox (that wraps only the extractor's worker); it reads the agent's *own* deliverable, and its extractor step does run in the full worker.
**Token reach on the engine side:** the token must be present wherever the client runs — the gateway (JS wrapper) and, because `validate_output.py` / `basht-extract`
are run by the agent through `exec`, the agents' exec environment too. It is the same class as the other engine variables; it only authenticates calls
to a private, read-only parsing service.

**Independent adversarial review (this hardening round) and what changed because of it:** `validate_output.py` honours `--in-service` only inside the
service (`BASHT_DOCS_IN_SERVICE=1`, set for validate jobs only) and the engine without the service or a local parser reports `no_parser_here` (never parses);
the client refuses an empty/partial `/validate` verdict; the seccomp list above (clone flags, IPC, keyrings, mounts); every job's tasks are killed in a
loop until `/proc` shows none, and the hand-back drops any file not owned by the job's uid or with extra links; `collect()` refuses a linked `out`;
the front refuses to run without a token; pre-auth header deadline 8 s and at most 3 connections per peer address. Known, accepted: the replay cache is
in memory (a request captured just before a restart can be replayed inside the ±120 s window; responses are bound to the request nonce and carry no secret),
and the `sandbox` field of an extract answer is relayed from the job (the level that counts is the one the launcher proved at start).

## Limits, timeouts, cleanup
Body ≤ 15,000,000 B (413 from the header; 411 without `Content-Length`/chunked) · request line + headers ≤ 20 s **total** (a header trickle is dropped), body receive ≤ 60 s **total** (enforced per read, so one byte at a time
does not extend it), 15 s socket idle, response send ≤ 120 s total · one extraction at a
time (503 `busy`, `Retry-After: 5`, after a 1 s grace; a refused uploader's body is discarded for ≤ 5 s so the 503 reaches it instead of a reset;
the caller's `--wait-lock N` is honoured by the client by retrying `busy` for ≤ N s, max 60) · a caller that disconnects mid-extraction
stops it (the slot is not held for the full deadline) · extractor deadline 110 s, **group SIGKILL at
120 s** · worker CPU 90 s / 1.5 GiB address space / 200 MiB file / 256 fds · response ≤ 96 MiB · connections ≤ 8 · Railway limits:
**2 GB RAM, 1 vCPU** (measured peak of the whole suite incl. the hostile corpus on the real machine: 0.40 GB).
Every request lives in `/tmp/basht-docs/r-<id>` (0700; the root is `0711`), removed in `finally` (success, refusal, crash, timeout, disconnect); a start-up sweep
removes leftovers and a 60 s sweeper removes anything older than 10 min. Nothing a document produced survives its response. Not logged:
file names, text, bodies (one line per request: id, kind, size, outcome, ms).

## Authentication (engine ⇄ service)
Every request except `/healthz` carries `X-Docs-Auth: v1:<unix ts>:<nonce 32 hex>:<mac 64 hex>` with
`mac = HMAC-SHA256(token, "basht-docs-v1\nMETHOD\nTARGET\nTS\nNONCE\nCONTENT-LENGTH\nBODY-SHA256")` (TARGET exactly as sent; `BODY-SHA256` = header `X-Docs-Body-Sha256`,
empty for GET). It is checked **before** a slot is taken or a body byte is read; skew ≤ 120 s; a nonce is accepted once (only authentic requests reach the
nonce store, so unauthenticated traffic cannot fill it); the body hash is checked against the bytes actually received. Failures are a bare `401` (nothing
says why) and are logged as `auth_failed` only. The **answer is signed back**: the frame ends with a 32-byte `HMAC(token, "basht-docs-v1-resp\nNONCE\nSHA256(frame)")`
(for JSON answers: header `X-Docs-Mac`), so the engine believes nothing from a host that does not hold the token, and a recorded answer cannot be replayed
(bound to the request's nonce). The client refuses to send anything without a usable `BASHT_DOCS_TOKEN` (`docs_auth_not_configured`); the JS extractor is
unavailable without it. The token is **not** a Railway secret reference in the image: it is a variable set by the owner (below).

## Contract
`POST /extract?kind=K[&cursor=][&sheet=][&pages=A-B][&render=A-B][&ocr=auto|off][&max_chars=N]`, body = file bytes →
`4-byte BE header length + JSON header + files + 32-byte response MAC`. The header is the extractor's JSON result with paths relative to the output dir plus
`files:[{name,size}]`. Extractor refusals (`corrupt`, `encrypted`, `macro_rejected`, …) are `200` with `ok:false`; HTTP errors mean the
service could not handle the request. The client (`tools/docs-client/remote_extract.py`) keeps `safe_extract.py`'s command line and result, validates
every frame (names, sizes, trailing bytes, sha256) and **never falls back to a local parser**: no URL / no answer / bad answer = `engine_unavailable`. This holds in the JS wrapper too: any
non-empty `BASHT_DOCS_URL`, valid or not (a typo such as a missing `http://`), selects the remote layout; a malformed one makes the extractor
unavailable instead of parsing locally. Limit: up to 400 output files (a 199-sheet workbook is 201). Option values reach the extractor as a single
`--opt=value` argument, so a sheet named `-Summary` is a value, never a flag.

`POST /validate?kind=K&spec_len=N` (K ∈ xlsx/docx/pptx/pdf/csv/md; body = N bytes of spec JSON, N may be 0, then the file) runs **the same
`skills/basht-office-documents/scripts/validate_output.py`** in the service, started with `--in-service` on a private copy (no duplicated code: the script only
skips the two checks that need the engine's own outbox, `in_outbox` and `not_a_symlink`). On the engine, with `BASHT_DOCS_URL` set, the script runs those two
locally and sends everything else through `remote_extract.py --validate`; **no answer = a failed check, never a local parse**. Answer = the usual
`{ok, checks[]}` frame.

## Wiring (engine service)
* `BASHT_DOCS_URL=http://basht-docs.railway.internal:8080` on the OpenClaw service (a plain variable, **not a secret**) — **in the gateway and in the agents' exec
  environment** (the re-read `basht-extract` and the skill reader read it from their own environment; absent = fail closed).
* `BASHT_DOCS_TOKEN` on the OpenClaw service = a **Railway reference** to `basht-docs`'s `DOCS_TOKEN` (`${{basht-docs.DOCS_TOKEN}}`), so there is one value, generated once, never
  printed. Set **only at release** (with `BASHT_DOCS_URL`), after the owner's final approval; absent = documents off (fail closed). Rotate: generate a new `DOCS_TOKEN`, redeploy
  `basht-docs`, redeploy OpenClaw (the reference follows).
* Required level in this layout: `seccomp` by default (`OFFICE_REQUIRE_SANDBOX=kernel` possible, never lower); `files.office.v1` / `files.ocr.v1`
  are advertised only after the **service's** probe reports it.
* The engine image carries **no OCR, extractor, worker or self-test** any more; its venv remains for the document **writers** only.

## Create / roll back
Service `basht-docs` in the engine project: source `basht-engine` branch/commit, variables `RAILWAY_DOCKERFILE_PATH=Dockerfile.docs` and `DOCS_TOKEN` (random, ≥ 32 characters,
generated by the owner/CI and stored only as this Railway variable; the service refuses to start without it), limits 2 GB / 1 vCPU, **no domain, no volume**. Roll back = remove `BASHT_DOCS_URL` (documents off) — the text kinds keep working. The previous design is kept as the
reference tag/branch `b7-reference` (= `main` at `3d4049a`).

## Not in scope
A new parser · new storage · identity/DB changes · OpenClaw 2026.12.2 (separate track) · B8. Optional later: trimming the writer venv, Landlock if Railway's
kernel ever gains it, a per-job network namespace where the platform allows it, keeping the token out of the agents' exec environment (e.g. a tool-call
path in the gateway instead of the skill script calling the service directly).
