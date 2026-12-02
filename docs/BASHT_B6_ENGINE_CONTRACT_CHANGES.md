# E1 (B6-1 search, engine) — deviations from CONTRACT.md §1

1. **`main` is searched only while it is provably owner-only.** The contract lists `agent:main:main` as always allowed; the engine
   reuses the legacy `readPolicyFromConfig()` / `mainIsOwnerOnly()` policy instead. With the OpenClaw default (`dmScope` main + a
   WhatsApp `pairing`/`open` DM policy) other senders' direct messages are written into `agent:main:main`, so `include: ["main"]`
   then yields no results (answer `200`, empty) rather than risk leaking a non-owner's messages. The API cannot tell the two cases
   apart from `/status`; it simply gets no `main` rows.
2. **Two limit/batch regimes.** The B4 body (no `include`, or `include: []`) keeps its exact behaviour: batches of 100, limit 20, early
   stop, no `source` field (existing test pinned). The extended body (`include` non-empty) uses batches of 200, limit 25, no early
   stop, rows sorted newest first, and carries `source`. `truncated` there is also true when one `sessions.search` call returned its
   whole limit (it may have had more).
3. **Rate limits, two windows:** the B4 body 30/min (new: it had no limit before), the extended body (`include`) its own 120/min
   (the API's Arabic expansion makes up to 4 engine calls per user search). In memory; refused-for-shape requests do not count.
4. **Capability placement:** `search.scope.v2` is advertised only while the thread routes are mounted (flag on and readiness gate
   open), directly before `sessions.multi.v1`; it is not in `EXTRA_FEATURES` (the route does not exist without threads).
5. **Redaction also applies to the B4 body** and runs before the 300-character cut; results whose snippet has no letter/digit left
   after redaction are dropped. Extra roots beyond `/data`, `/app`, `/tmp` are redacted (`/home`, `/root`, `/var`, `/etc`, `/opt`,
   `/usr`, `/mnt`, `/srv`, `/proc`, `/run`, `/workspace`, `~/`, `file:///`). Placeholder tokens: `…` (path), `•••` (secret).
6. `app-bridge.js` was touched (status features list + the `searchScope` ctx callback), beyond the files named in the work package.
7. **Deadline (extended body):** ~25 s overall, checked between batches and session-list pages; on expiry (or a later batch failing)
   the gathered results are returned with `truncated: true`; an error only when nothing could be read.
8. **Redaction hardening (review):** input capped at 4096 chars; paths after any non-word character; `name: value`, Authorization
   schemes and Arabic names; pure-hex threshold 24; assignment scanning is token-based and every other regex is bounded (linear).

# E2 (B6 `around` for thread history)

9. **`history.around.v1`** is advertised right after `search.scope.v2` and before the thread ids (thread routes mounted only);
   `GET /threads/:tid/history?around=<messageId>[&limit=]` answers a centred window with `earlier` and a new `later`. `around` +
   `before` is 400. `later` is passed back as `around` (the next window overlaps; the caller drops repeats by id) rather than as a new
   parameter, so the route has one anchor parameter per direction and no new engine call. The legacy tid reuses `anchoredPage(..., "around")`,
   which now also returns `later` in that mode (additive; legacy `GET /history?around=` does not expose it).
10. **Unverified against a live OpenClaw:** the window shape (rows on both sides of the anchor) is the one the legacy `around` already
    assumes; `anchor.hasNewer` is read when present, otherwise inferred from a full side. Check once on a real engine before the API flag.
