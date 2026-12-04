# basht-docs — the private document-reading service

**Decision (owner, 2026-12-04):** documents (PDF / Word / Excel / PowerPoint) are hostile input. They are parsed on a **separate Railway
service** with no secret, no volume, no production data and no public domain, by the **existing, unchanged extractor**
(`tools/office/safe_extract.py` + `worker.py`). The OpenClaw (engine) service parses nothing. This replaces the `kernel`
(Landlock) requirement that Railway's kernel cannot provide (`6.18.60-railway`: seccomp yes, Landlock no).

```
 app → engine (OpenClaw service)                     basht-docs (own VM, own image: Dockerfile.docs)
        │  src/office-extract.js (remote mode)         ┌─ tools/docs-service/server.py   HTTP front, uid docs (10001), no secret
        │  tools/docs-client/remote_extract.py ──────► │   POST /extract  raw bytes → per-request 0700 dir → safe_extract.py
        │  http://basht-docs.railway.internal:8080     │   GET  /probe    the extractor's own probe (level, OCR)
        └◄ derivative.md, csv/*, profile.json, pages ◄─┘   worker: seccomp + no_new_privs + empty env + rlimits + deadline
```

## What the isolation is (and is not)
| Layer | Where | Proof |
|---|---|---|
| Separate machine, no secret / volume / production data / public domain | Railway service settings + `Dockerfile.docs` (no `VOLUME`, no secret-like ENV) | `scripts/check-dockerfiles.mjs`; domains list empty |
| Required worker level `seccomp` (`DOCS_REQUIRE_SANDBOX`, `kernel` allowed, `audit-hook-only` refused at start); a host that cannot prove it parses nothing (`engine_unavailable/sandbox_required`) | extractor `prove_sandbox` + front | `test_a_host_that_cannot_prove_the_level_parses_nothing`, `test_requirement_cannot_be_set_by_the_request_or_lowered` |
| Worker blocked from network, subprocess, fork, dlopen, native socket/exec/fork; write only inside its dir | extractor worker (seccomp + audit hook; Landlock where the kernel has it) | build gate (`--selftest`) + `test_the_worker_is_isolated_*` |
| Scrubbed environment: the service's variables never reach the extractor; the extractor's worker env is empty | `server.child_env`, `safe_extract.child_env` | `test_extractor_gets_a_scrubbed_environment_and_leaves_no_residue` |
| Unprivileged: front and extractor run as uid 10001; the front refuses root; not dumpable | `Dockerfile.docs` `USER docs`, `server.main` | tests + image check |

**Honest limit:** on Railway the worker has seccomp but **not Landlock**: a compromised worker could *read* files of its own container
(the image, which holds no secret) and *write* inside its own temp space only through the blocked-syscall policy (the self-test shows
`native_write_outside` is allowed at this level). That is why the machine itself carries nothing worth reading: the isolation is
the machine + seccomp, not Landlock.

## Limits, timeouts, cleanup
Body ≤ 15,000,000 B (413 from the header; 411 without `Content-Length`/chunked) · receive ≤ 60 s total, 15 s socket idle · one extraction at a
time (503 `busy`, `Retry-After: 5`, after a 1 s grace; a second uploader's body is never read) · extractor deadline 110 s, **group SIGKILL at
120 s** · worker CPU 90 s / 1.5 GiB address space / 200 MiB file / 256 fds · response ≤ 96 MiB · connections ≤ 8 · Railway limits:
**2 GB RAM, 1 vCPU** (measured peak of the whole suite incl. the hostile corpus on the real machine: 0.40 GB).
Every request lives in `/tmp/basht-docs/r-<id>` (0700), removed in `finally` (success, refusal, crash, timeout, disconnect); a start-up sweep
removes leftovers and a 60 s sweeper removes anything older than 10 min. Nothing a document produced survives its response. Not logged:
file names, text, bodies (one line per request: id, kind, size, outcome, ms).

## Contract
`POST /extract?kind=K[&cursor=][&sheet=][&pages=A-B][&render=A-B][&ocr=auto|off][&max_chars=N]`, body = file bytes →
`4-byte BE header length + JSON header + files`. The header is the extractor's JSON result with paths relative to the output dir plus
`files:[{name,size}]`. Extractor refusals (`corrupt`, `encrypted`, `macro_rejected`, …) are `200` with `ok:false`; HTTP errors mean the
service could not handle the request. The client (`tools/docs-client/remote_extract.py`) keeps `safe_extract.py`'s command line and result, validates
every frame (names, sizes, trailing bytes, sha256) and **never falls back to a local parser**: no URL / no answer / bad answer = `engine_unavailable`.

## Wiring (engine service)
* `BASHT_DOCS_URL=http://basht-docs.railway.internal:8080` on the OpenClaw service (a plain variable, **not a secret**) — **in the gateway and in the agents' exec
  environment** (the re-read `basht-extract` and the skill reader read it from their own environment; absent = fail closed).
* Required level in this layout: `seccomp` by default (`OFFICE_REQUIRE_SANDBOX=kernel` possible, never lower); `files.office.v1` / `files.ocr.v1`
  are advertised only after the **service's** probe reports it.
* The engine image carries **no OCR, extractor, worker or self-test** any more; its venv remains for the document **writers** only.

## Create / roll back
Service `basht-docs` in the engine project: source `basht-engine` branch/commit, variable `RAILWAY_DOCKERFILE_PATH=Dockerfile.docs`, limits 2 GB / 1 vCPU,
**no domain, no volume, no secret**. Roll back = remove `BASHT_DOCS_URL` (documents off) — the text kinds keep working. The previous design is kept as the
reference tag/branch `b7-reference` (= `main` at `3d4049a`).

## Not in scope
A new parser · new storage · identity/DB changes · OpenClaw 2026.12.2 (separate track) · B8. Optional later: a call token (would put a secret in a
service whose worker shares its uid at seccomp level — deliberately not done), trimming the writer venv, Landlock if Railway's kernel ever gains it.
