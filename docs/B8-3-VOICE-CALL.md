# B8-3 — Native realtime voice call (engine side)

Status: implemented behind `BASHT_VOICE_CALL` (default **OFF**). Nothing here is deployed or enabled. Verified against fakes only
(no live gateway, no provider call): a live canary is a separate HQ step (see "Before activation").

Reference: the B8-1 measurements (`B8-1-REPORT.md` §8–§9) and the OpenClaw 2026.11.10 gateway protocol v4 handlers
(`talk.client.create`, `talk.client.toolCall`, `talk.client.close`).

## 1. What it is

The browser talks to OpenAI Realtime directly over WebRTC. **No audio passes through this engine.** The engine does three things:

1. **start** — asks its own gateway for a one-shot ephemeral client secret (`talk.client.create`) with parameters fixed in code.
2. **tool** — relays the model's `openclaw_agent_consult` tool call to the agent (`talk.client.toolCall`), waits for the gateway's
   final `chat` event of that run and returns its text. The page submits that text back to the provider on its data channel.
3. **end** — closes the session (`talk.client.close`) and frees the single call slot.

Fixed server-side (the caller chooses none of them): provider `openai`, model `gpt-realtime-2.1`, voice `cedar`, `mode: realtime`,
`transport: webrtc`, `brain: agent-consult`, session key `agent:main:app:owner` (the engine's `APP_SESSION_KEY`).

> `language: "ar"` is part of the identity the engine reports, but `talk.client.create` has a closed schema with **no `language`
> and no `ttl` field** (unlike `talk.session.create`, used by the B8-1 relay probes). Arabic therefore comes from the gateway's
> `talk.realtime.instructions` (HQ), and the maximum duration is enforced by the engine itself (below), not by the provider token.

## 2. Security model

### 2.1 Scopes: read + talk ONLY, on its own connection (fail closed)

In OpenClaw 2026.11.10 (`resolveTalkAgentConsultAuthority`) the consult's tool policy depends on the scopes the **connection**
asked for:

| Connection scopes | Consult runs as |
|---|---|
| `operator.admin` or `operator.write` | owner: the `toolsAllow` list is **not applied** — full owner tools (exec, write, approvals) |
| `operator.read` + `operator.talk` only | `senderIsOwner=false`, `toolsAllow = safe-read-only` = `read, web_search, web_fetch, x_search, memory_search, memory_get` |

The engine's existing links are owner links: the persistent link (`src/gateway-link.js`, `LINK_SCOPES` = read + approvals + **admin**)
and the write link (`src/gateway-write-link.js`, write + admin + approvals). **Neither is ever used for voice.** Voice gets its own
short-lived connection (`src/gateway-voice-link.js`, `VOICE_LINK_CONFIG`):

* client `gateway-client` / `backend`, role `operator`, scopes exactly `["operator.read","operator.talk"]`, caps `[]`;
* opened per call, closed with the call (the gateway ties a browser voice session to the connection that created it and tears it down
  when the connection closes, so a dropped or closed socket is also the last-resort release);
* after `hello-ok`, the granted scopes are checked: anything beyond read + talk (write, admin, approvals, pairing, any other scope),
  a missing read/talk or a non-operator role => the connection is closed, **nothing else is sent**, and `start` answers
  `503 voice_unavailable` with `reason: "scopes_too_broad"` / `"scopes_not_granted"`. `/status` then reports `open:false` with the
  same reason until a later attempt connects with a correct grant;
* only `talk.client.create`, `talk.client.toolCall` and `talk.client.close` can be sent, each with closed params (exact key set,
  exact fixed values: no `capabilities`, no other session key, no other tool name). Everything else is refused locally.

`hello-ok` carries **no owner field**, so the grant check cannot see whether the gateway treats this client as an owner client. That
is decided from `commands.ownerAllowFrom` (sender id `gateway-client`) or an admin scope; the admin scope is checked above, the list
by the activation guard in 2.6.

Tested negatively: a gateway that grants write / admin / approvals / any extra scope, or too little, never gets a call
(`src/app-bridge-voice-call.test.mjs`, `src/gateway-voice-link.test.mjs`); a source test fails if the voice modules name a forbidden
scope or import the admin/write link configuration.

### 2.2 No approval path from voice

Only `openclaw_agent_consult` is relayed (the provider session also lists `openclaw_agent_control`: the engine answers
`403 tool_not_allowed` for it and the page must return a plain failure to the provider). There is no field for an approval id or a
decision. Approvals stay as owner cards in the app (text), never by voice. Do **not** add `gateway-client` to
`commands.ownerAllowFrom` (that would turn the voice client into an owner client): the engine refuses to open the feature if you do (2.6).

### 2.3 The ephemeral secret

Returned once in the response of `start`. Never stored, never logged, never audited: the audit lines carry **lengths, durations and
result codes only** (e.g. `secretChars=…`, `argsChars=…`, `resultChars=…`, `durationSec=…`) — no question or answer text either.
Responses are `Cache-Control: no-store`. Gateway error messages are never relayed (codes only). The only provider header passed to the
page is `OpenAI-Beta`; organisation/project/authorization headers stay on the engine. `offerUrl` must be `https://api.openai.com/…`
or the answer is refused (`provider_mismatch`) and the session hung up.

### 2.4 Prompt injection

The consult result is **data**. The engine returns it as the `text` of the tool result and acts on nothing in it. The page must
submit it as the tool output, not as instructions (the system prompt for the call is set by the gateway, not by the page).

### 2.5 Signed requests only

`start`, `tool` and `end` require a request whose HMAC (`basht-bridge-v1`, `docs/BASHT_APP_BRIDGE.md` "Signing") was **verified**,
including the body hash. An unsigned request (also in signing mode `optional`) is `401 signature_required`. If signing is `off` or has
no secret, the feature is closed (`404 voice_call_unavailable`, reason `signing_required`). `GET /voice/call/status` needs the bearer
token only.

### 2.6 Activation guards (review I3) — read fresh on every `/status` and `start`

| Guard | Closed with | Why |
|---|---|---|
| no voice device token: `BASHT_VOICE_GATEWAY_TOKEN` is unset/blank AND `<state dir>/voice-link/device-token` is absent or unusable, or the value is **equal to the shared gateway token** (compared in memory, never logged) | `no_voice_token` | owner decision: voice needs its OWN read+talk-only credential; there is **no fallback** to the shared token (checked first) |
| the voice identity (`<state dir>/voice-link/device.json`) cannot be loaded or created | `no_voice_device` | the device token is useless without its key; a broken file is never regenerated (a new identity would be a new, unapproved device) |
| `commands.ownerAllowFrom` of the gateway config lists `gateway-client` (any case, also inside a longer entry or an object entry such as `{"id":"gateway-client"}`) or has any glob entry (an entry containing `*`: `*`, `gateway-*`, `*:*`) | `owner_allow_from` | the voice client would be an owner client: the consult would run with owner tools whatever scopes it asked for |
| the config cannot be read or is not plain JSON (comments, JSON5 or trailing commas are not parsed) | `config_unreadable` | cannot tell: fail closed |
| the taint dir (`<state dir>/app-taint`) is not a writable directory | `taint_failed` | every start would be refused; shown in `/status` before the app offers a call |
| the resume guard plugin (`basht-resume-guard`) is not configured | `resume_guard_missing` | the taint mark (2.7) is only read by that plugin; without it the mark protects nothing |
| no taint writer is wired | `taint_unavailable` | same |

While any of them holds, `/status` says `open:false` with the reason, `features` has no `voice.call.v1`, nothing connects, and
`start` answers `404 voice_call_unavailable` + reason (`tool` / `end` find no session: 404 `unknown_session`). The check reads the config file the engine already reads for its
owner policy (`OPENCLAW_CONFIG_PATH`); it costs one small file read.

**The dedicated credential is mandatory (owner decision) and is a PAIRED DEVICE the gateway itself limits to read + talk.**
OpenClaw 2026.11.10 has ONE shared gateway secret, and on the loopback `gateway-client` path it grants whatever scopes the client asks
for: it can never be a read+talk-only credential. The only credential the *gateway* limits is a paired device: the scopes approved at
pairing are a ceiling (a connect asking for more is refused with `AUTH_SCOPE_MISMATCH`), and its token is useless without the device's
private key (a connect with the token but no valid signature is refused with `AUTH_TOKEN_MISMATCH` / `DEVICE_AUTH_*`). So the voice link is
a device identity (`src/voice-device.js`: ed25519, `<state dir>/voice-link/device.json`, 0600, created atomically, never logged) approved
for exactly `operator.read` + `operator.talk`; each call signs the gateway's `connect.challenge` (payload v3) and connects with
`auth.token = <device token>`. The engine on top still verifies the granted scopes (2.1) and never falls back to the shared token.

The device token comes from `BASHT_VOICE_GATEWAY_TOKEN` (read once at start, removed from the environment) or, when that is empty, from
`<state dir>/voice-link/device-token` (0600, written by the pairing step 5.2, read fresh so a pairing done while the engine runs counts
at once). It is never logged, audited or returned by a route. Missing, blank, equal to the shared token => `no_voice_token`; nothing
connects. A device the gateway refuses (revoked, not paired, bad token/signature) => `voice_auth_failed`; a device approved for less
than read + talk => `scopes_not_granted`; for more => `scopes_too_broad` (all re-probed, 3.5).

### 2.7 Taint: the owner's app session is untrusted during and after a call (review I2)

The consult runs in the owner session `agent:main:app:owner` with the safe-read-only tool set (`read, web_search, web_fetch,
x_search, memory_search, memory_get`). A page or search result carrying an injection could make the consult **read** workspace or
memory data and **send it out** (for example in a URL it fetches), and the call's prompts and answers are written to that session.
So the same guard that protects file turns is applied:

* **Before** `talk.client.create` the engine writes the taint mark for `agent:main:app:owner`
  (`src/app-taint.js` `createTaintMarker`, reason `voice`, until = now + the call's reserved seconds + 15 min). If the mark cannot be
  written the call is refused (`503 voice_unavailable`, reason `taint_failed`): no mark, no call. `/status` reports `taint_failed` as
  its reason while the taint dir is not writable (checked cheaply on every status read), so the app does not offer a call that would be refused.
* When the call ends (end, max duration, gateway drop) the mark is **shortened** to end + 15 min, the same window after a run as a file
  turn (`TAINT_AFTER_MS`, `src/app-bridge-threads.js`). A `start` that wrote the mark but then failed (`talk.client.create` refused,
  an unexpected answer) shortens it the same way, so a call that never ran leaves 15 min of taint, not the whole reserved length.
  A mark that cannot be refreshed leaves the longer one in place (fail safe).

**Sticky by default (owner decision).** The mark is written **sticky** whenever `BASHT_VOICE_CALL` is on, so a voice call always leaves the
owner app session tainted: the end-of-call refresh keeps it sticky (a refresh never clears stickiness) and the engine never collects it.
`BASHT_VOICE_CALL_TAINT_STICKY=off` (exactly `off`, any case) writes a plain window (call + 15 min) instead: **discouraged**; any other
value, or unset, means sticky. Consequences of sticky: after the first call started, in that session live owner turns behave as untainted
but non-owner runs stay blocked, and the guard keeps gating as documented in `docs/BASHT_FILES_SECURITY.md` (sticky marks). The mark is
**sticky once any call started** and stays until an operator clears it by the existing mechanism: remove the mark file under
`<state dir>/app-taint/` (one file per session, named by the sha256 of the key; the same operator action as for the files taint,
`docs/BASHT_FILES_SECURITY.md`). There is no route or command for it and none is added here. With `BASHT_FILES=on` a **missing** taint dir
reads as tainted, so remove the single mark file, not the directory.

**What the taint does to the consult, by the code of the resume guard (`src/plugins/basht-resume-guard.mjs`) — EXPECTED, NOT VERIFIED OFFLINE.**
In a tainted session the guard lets only its closed `TAINT_FREE` list through: `read`, `ls`, `grep`, `memory_search` / `memory_get`
(plugin `memory-core`) and similar read-only tools. **`web_fetch`, `web_search` and `x_search` are NOT on that list**, so they are
gated: in an owner turn (`ctx.trigger === "user"`) the call becomes an owner approval card, in any other run it is hard-blocked. The
guard reads the session from `before_tool_call`'s `ctx.sessionKey`. Whether the consult's tool calls carry
`agent:main:app:owner` and which trigger they carry **cannot be established without a live gateway**: it is **to be proven on the live
canary** (5.7). If the context does carry the key, the expected behaviour during a call is:

* the consult **loses web search and web fetch** (the voice agent cannot browse) unless the owner approves a card;
* the card's wording is the attachment one (`الطلب جاء ومعه مرفق (محتوى غير موثوق)`), which is **misleading for voice** (no attachment was sent);
* the consult has a 60 s tool deadline (`BASHT_VOICE_CALL_TOOL_TIMEOUT_SEC`): it will usually expire (504 `tool_timeout`) before the
  owner sees and answers a card, so in practice the gated call is a refusal;
* in a non-`user` run the call is blocked and the guard's block message is returned to the consult; **it may be spoken to the caller**;
* `read` and `memory_*` stay free, and acting tools (exec, writes, channel sends) are gated as for attachments.

If the context does **not** carry the key (or a trigger the guard does not recognise), the taint has no effect on the consult itself:
`web_fetch` stays available during the call. That is the case the canary must rule out.

**Owner decision (taken): keep `web_fetch` / `web_search` / `x_search` gated by the taint.** The protection is kept; they must be
blocked or approval-gated during calls **unless the approval guard is proven working on the live canary**. Until the canary proves the
gating, the residual risk is the one described above: a read-only consult could read workspace/memory data and send it out in a
fetched URL, and the engine cannot rule that out offline. If the canary shows the guard does not see the consult's session, the
fallback options are unchanged and remain a gateway-side configuration: drop `web_fetch` (and, if wanted, `web_search` / `x_search`)
from the consult's safe read-only tool set in the gateway tool policy, at the price of a consult that cannot browse.

*A separate voice session key* was considered and not used: the consult authority and the app's history are keyed to the owner
session, and a separate key changes what the agent knows and where answers appear. Revisit if the canary shows the taint hurts voice.

## 3. Routes

All under `/app/v1`, bearer token + HMAC as every other route. JSON in, JSON out. Error shape: `{ "ok": false, "error": "<code>", ... }`.

### 3.1 `POST /voice/call/start`

Body: none or `{}` — **any field is `400 bad_request` (`reason: "unexpected_field"`)**.

`200`:
```json
{
  "ok": true,
  "sessionId": "<opaque, [A-Za-z0-9_-]{1,128}>",
  "clientSecret": "<ephemeral, one-shot; shown once>",
  "expiresAt": 1900000000000,
  "provider": "openai", "transport": "webrtc",
  "offerUrl": "https://api.openai.com/v1/realtime/calls",
  "offerHeaders": { "OpenAI-Beta": "realtime=v1" },
  "model": "gpt-realtime-2.1", "voice": "cedar", "language": "ar",
  "brain": "agent-consult", "tool": "openclaw_agent_consult",
  "maxDurationSec": 600, "endsAt": 1790000600000,
  "budget": { "dailyMaxSec": 1800, "usedSec": 600, "remainingSec": 1200, "resetsAt": 1790083200000 }
}
```
`expiresAt` is the client secret's expiry in ms (null if the provider gave none; seconds are normalised to ms): the page must start
the WebRTC offer before it. `endsAt` is when the engine hangs the call up. `offerHeaders` is present only when there is something to send.
`budget.usedSec` counts the reservation until the call ends (the unused part is returned by `end`).

Errors: `404 voice_call_unavailable` (`reason`: `no_voice_link` | `signing_required`), `401 signature_required`,
`400 bad_request`, `409 busy` (one call at a time), `429 rate_limited` (6 starts/minute), `429 daily_budget_exhausted`
(`resetsAt`), `503 voice_unavailable` (`reason`: `scopes_too_broad` | `scopes_not_granted` | `link_down` | `timeout`),
`502 voice_unavailable` (`reason`: `provider_error` | `provider_mismatch`), `500 engine_error`.

### 3.2 `POST /voice/call/tool`

Request (exactly these keys):
```json
{ "sessionId": "<from start>", "toolCallId": "<the provider's call_id>", "name": "openclaw_agent_consult",
  "args": { "question": "…", "context": "…optional", "responseStyle": "…optional" } }
```
`name` must be exactly `openclaw_agent_consult` (else `403 tool_not_allowed`, nothing is sent to the gateway). `args`: only
`question` (aliases `prompt`/`query`/`task` are folded into it), `context`, `responseStyle` are forwarded; other keys are dropped;
total length <= `BASHT_VOICE_CALL_MAX_ARGS_CHARS` (`413 args_too_large`); no question = `400 bad_args`.
`toolCallId`: `[A-Za-z0-9_.:-]{1,128}`.

`200` (waits for the agent's final text; ONE deadline of `BASHT_VOICE_CALL_TOOL_TIMEOUT_SEC` — never past the call's `endsAt` — covers both the gateway's ack of the tool call and the wait for the run. No answer succeeds after it, even one already buffered: `504 tool_timeout`):
```json
{ "ok": true, "sessionId": "…", "toolCallId": "…", "status": "final", "text": "<spoken answer>", "truncated": false, "durationMs": 8400 }
```
`text` has control characters removed and is cut at `BASHT_VOICE_CALL_MAX_RESULT_CHARS` (`truncated: true`). Empty `text` is possible.

**Idempotent per `toolCallId`**: the same id with the same args returns the same outcome (`"replayed": true`), one consult only (also
for concurrent duplicates and after a timeout); the same id with other args is `409 tool_call_conflict`.

Errors: `400 bad_request`/`bad_args`, `403 tool_not_allowed`, `404 unknown_session`, `410 session_ended`, `409 tool_call_conflict`,
`413 args_too_large`, `429 tool_busy` (2 in flight), `429 too_many_tool_calls` (40 per call), `502 tool_failed`
(`reason`: `error` | `aborted` | `refused` | `no_run`), `504 tool_timeout`, `401 signature_required`.
On any error the page should hand the provider a short failure as the tool output so the model can answer.

### 3.3 `POST /voice/call/end`

Request `{ "sessionId": "…" }` (no other key). Closes the call on the gateway (`talk.client.close`, bounded to 5 s) and the connection,
settles the budget, frees the slot.

`200`: `{ "ok": true, "sessionId": "…", "ended": true, "durationSec": 42, "budget": { … } }`; a repeated end for a call that already
ended is `200` with `"ended": false, "alreadyEnded": true`; an unknown id is `404 unknown_session`.
`talk.client.close` has no `disposition` in 2026.11.10 (that is `talk.session.close`, for relay sessions): closing the connection is
what guarantees the session is dropped.

### 3.4 `GET /voice/call/status`

Bearer only. `{ ok, enabled, open, reason?, busy, active: { sessionId, endsAt, remainingSec } | null, budget: {…},
limits: { maxDurationSec, toolTimeoutSec, maxArgsChars, maxResultChars, concurrent: 1 }, fixed: { provider, model, voice, language } }`.

### 3.5 Capability in `GET /status`

`voiceCall` is always present: flag off => `{ "enabled": false, "open": false, "reason": "disabled" }`. Flag on =>
`{ enabled: true, open, reason?, busy, maxDurationSec, dailyMaxSec, dailyRemainingSec }` (no session id, no secret).
`features` gains `"voice.call.v1"` only while `open` is true, i.e. only while a call could really start (a start would not be answered 429/404). `open` is false when, in this order: `no_voice_token`, no gateway link wired (`no_voice_link`), signing
not active (`signing_required`), no taint writer (`taint_unavailable`), a missing voice credential (`no_voice_token`, first; `no_voice_device`), an activation guard (`resume_guard_missing`, `owner_allow_from`,
`config_unreadable`, `taint_failed`, 2.6), the last connection attempt saw a wrong grant (`scopes_too_broad` / `scopes_not_granted`) or a refused device credential (`voice_auth_failed`), or the
daily budget is below the minimum for a call (`daily_budget_exhausted`).

**Re-probe (review M2).** `scopes_too_broad` / `scopes_not_granted` / `voice_auth_failed` used to last until a `start` was tried, and a closed capability is
never tried by the app. While one of them stands, a `/status` read re-checks it **at most once per 60 s**: a connect + `hello-ok`
only (the grant is judged exactly as for a call), then the socket is closed. Nothing is created or sent, no taint mark is written, the
daily budget is untouched. A good grant clears the issue (unless a newer `start` connected in the meantime: a stale probe result, success or failure, is ignored); the read that starts the probe still shows the old reason, the next one the
new state. A failed `start` counts as the last probe.

### 3.6 Flag off

Flag off (unset, or any value other than exactly `on`): the four routes are **not mounted** (the bridge's own
`404 {"ok":false,"error":"not_found"}`), no gateway connection is ever opened, `/status` says `enabled:false`. Flag on but closed:
`404 {"ok":false,"error":"voice_call_unavailable","reason":"…"}` (like `files_unavailable`).

## 4. Limits and release (no leaked slot)

| Control | Default | Env |
|---|---|---|
| Concurrent calls | 1 (409 `busy`) | — |
| Max call duration | 600 s (30–3600) | `BASHT_VOICE_CALL_MAX_SEC` |
| Daily budget (UTC day, seconds, persisted in `<state dir>/voice-call-usage.json`: a day and a number) | 1800 s (60–86400) | `BASHT_VOICE_CALL_DAILY_MAX_SEC` |
| Minimum budget left to start | 20 s | — |
| Starts per minute | 6 | — |
| Per tool call deadline (the ack of `talk.client.toolCall` and the wait for the run share it; the link's own cap per request is 330 s, above the 300 s maximum) | 60 s (5–300) | `BASHT_VOICE_CALL_TOOL_TIMEOUT_SEC` |
| Tool args size | 4000 chars (200–16000) | `BASHT_VOICE_CALL_MAX_ARGS_CHARS` |
| Tool result size | 4000 chars (200–16000) | `BASHT_VOICE_CALL_MAX_RESULT_CHARS` |
| Consults in flight / per call | 2 / 40 | — |
| Flag | off | `BASHT_VOICE_CALL=on` |
| Voice device token (**mandatory**: the token of a device paired for exactly read + talk; no fallback to the shared token, otherwise `no_voice_token`) | none: closed | `BASHT_VOICE_GATEWAY_TOKEN`, or the file `<state dir>/voice-link/device-token` |
| Sticky taint mark (see 2.7; sticky unless explicitly `off`, which is discouraged) | sticky | `BASHT_VOICE_CALL_TAINT_STICKY=off` |

A value that is not a whole number is ignored (default) with a warning naming the variable; one outside its range is clamped.
The slot is released on `end`, when the maximum duration (or the remaining daily budget) elapses, and when the gateway connection
drops. Release closes the session on the gateway, then the socket.

## 5. HQ prerequisites (nothing is provisioned by this change) — in this order

Read-only checks first (nothing changes), then provisioning, then the flag, then verification. Every closed state below shows in
`GET /status` `voiceCall.reason` (the exact strings the BFF maps: `no_voice_token`, `no_voice_link`, `signing_required`,
`no_voice_device`, `taint_unavailable`, `resume_guard_missing`, `owner_allow_from`, `config_unreadable`, `taint_failed`, `scopes_too_broad`,
`scopes_not_granted`, `voice_auth_failed`, `daily_budget_exhausted`).

**A. Read-only checks (no change)**

1. **Gateway version/protocol**: OpenClaw 2026.11.10 (protocol v4, `talk.client.*` methods present).
2. **`commands.ownerAllowFrom`** in the gateway config does **not** contain `gateway-client` (any case, any object entry) nor any
   glob entry (`*`, `gateway-*`, `*:*`), and the config is **plain JSON** (else `config_unreadable` / `owner_allow_from`).
3. **Resume guard**: the `basht-resume-guard` plugin is configured (same prerequisite as `BASHT_FILES`), else `resume_guard_missing`.
4. **State dir** is writable by the engine (`<state dir>/app-taint` creatable), else `taint_failed`.
5. **Signing active**: `BASHT_BRIDGE_SIGNING_SECRET` (>= 32 chars) with mode `optional` or `required`, else `signing_required`.

**B. Provision**

6. **Voice credential (hard prerequisite): pair the voice device for exactly read + talk.** With `BASHT_VOICE_CALL=on` the engine creates its
   voice identity on first start and exposes a one-time, setup-password-protected pairing step. No shell is needed:
   Why this is a pairing STEP and not just a token: on OpenClaw 2026.11.10 a loopback backend client that presents the SHARED token and no
   `Origin` header skips device auth altogether (it is granted any scopes it asks for, nothing is paired, no device token is issued: observed
   live). The pairing step therefore connects with a loopback `Origin` so the gateway enforces pairing (NOT_PAIRED + requestId; the approved
   scopes are the ceiling), and refuses a hello that carries no device token. Calls never use the shared token: they present the device token +
   signature, for which the gateway enforces the ceiling (verified: read+talk accepted; +write / +admin => `AUTH_SCOPE_MISMATCH`; token without
   the signature or with another identity => `AUTH_TOKEN_MISMATCH`).
   **From a phone, no terminal:** open `/setup` (signs in with `SETUP_PASSWORD`), card **Voice call device (read + talk only)**: press *1. Request pairing*, then *2. Approve and finish* (it approves exactly that request id, never "latest", and repeats the pairing call). The numbered steps below are the same thing as API calls.
   1. `POST /setup/api/voice/pair` (basic auth with `SETUP_PASSWORD`). The engine asks the gateway to pair the voice device for
      **exactly `operator.read` + `operator.talk`**; the answer is `{ ok, state: "pending", deviceId, requestId }` (nothing is stored yet).
   2. Approve that request (the owner/HQ decision): `POST /setup/api/devices/approve` with `{ "requestId": "<id>" }`, or `openclaw devices
      approve <id>`. Check that the request lists `deviceId` and only read + talk before approving.
   3. `POST /setup/api/voice/pair` again: `{ ok, state: "paired", scopes: ["operator.read","operator.talk"] }`. The device token is stored
      in `<state dir>/voice-link/device-token` (0600) and is **never returned or logged**; `GET /status` turns to `open:true` on the next
      read (no restart). If the gateway granted anything beyond read + talk the engine refuses and stores nothing (`scopes_too_broad`, HTTP 409):
      revoke that device and pair again.
   **Ceiling check.** hello-ok only reports the scopes the connect asked for, so the engine also reads the device's persisted record from the
   gateway's pairing store and requires `approvedScopes`, `scopes` and the operator token's scopes to be EXACTLY read + talk: before it stores
   the token (else `scopes_too_broad` / `pairing_failed` + `detail: ceiling_unverifiable`, nothing stored) and before EVERY voice connection (calls
   and re-probes: `scopes_too_broad` / `scopes_not_granted`, or `voice_auth_failed` when it cannot be read).
   Without the pairing route (a shell): approve with `openclaw devices approve <id>` and give the engine the device token through
   `BASHT_VOICE_GATEWAY_TOKEN` as a Railway *secret reference*, never a literal; it must **differ** from `OPENCLAW_GATEWAY_TOKEN`.
   **Rotate**: `openclaw devices rotate --device <deviceId> --role operator --scope operator.read --scope operator.talk` (keep the scope list
   exactly read + talk) and store the new token the same way; **revoke**: `openclaw devices revoke --device <deviceId> --role operator`
   (the next call closes with `voice_auth_failed`). The shared gateway token is only used by the pairing step to ASK for the pairing; a call
   never sees it. Unset, blank or equal to the shared token => `no_voice_token`, closed, no fallback. The gateway must not list
   `gateway-client` in `commands.ownerAllowFrom` (A.2).
7. **Gateway Talk config** (`talk.realtime.*`): provider `openai` with a Platform API key available to the gateway (the browser session is
   created with an ephemeral secret minted by the gateway); `instructions` carrying BASHT's persona and Arabic; **`consultRouting:
   force-agent-consult`** (owner-approved; B8-1 §9; HQ applies it, no engine code change); `silenceDurationMs` / `vadThreshold` tuning.
   `talk.client.create` takes none of these from the engine.
8. **Web/BFF** (outside this repo): CSP `connect-src` to `https://api.openai.com` on the call page only; microphone permission; the page
   enforces `endsAt` and calls `end` on hang-up/`pagehide`; maps the reason strings above.

**C. Switch on**

9. `BASHT_VOICE_CALL=on` (leave `BASHT_VOICE_CALL_TAINT_STICKY` unset: sticky is the approved default) and redeploy.

**D. Verify (live canary, before any user relies on it)**

10. `GET /status`: `voiceCall.open:true`, no `reason`, `voice.call.v1` in `features`. A reason means a step above is missing.
11. **Taint gating proof (owner decision 3, 2.7)**: during a call, ask for a web search / page fetch. Confirm the guard sees the
    consult (`agent:main:app:owner` + trigger): `web_fetch` / `web_search` / `x_search` must be approval-gated or blocked, and record what
    is spoken when blocked. If they are **not** gated, the owner decision stands as "keep gated": do not switch on for users until the
    gating works or the tools are dropped from the consult's tool policy.
12. **Approvals end-to-end test** from B8-1 §9 (no approval is possible by voice), and an `exec`-style request by voice must be refused.
13. After the first call confirm the mark exists (sticky) under `<state dir>/app-taint/` and that `/status` still shows `open:true`.

## 6. Rollback

Set `BASHT_VOICE_CALL` to anything but `on` (or unset it) and redeploy: the routes disappear, no connection is ever opened, `/status`
reports `enabled:false`, and the existing voice loop (`/speak`, `/transcribe`) is untouched. A call in progress at that moment ends
with the process (the gateway drops a session whose connection closed).

## 7. Known limits and open risks

* **The engine cannot hang up the browser↔OpenAI media leg.** On `end` / deadline the engine closes the gateway session and
  connection, which stops the tool path (tool calls answer `410`) — the page must also hang up its WebRTC connection at `endsAt`.
  Backstop: an OpenAI project spend limit. The daily budget counts **reserved seconds** (the call's maximum duration is charged at
  `start`, the unused part is returned at the end), i.e. it limits what the engine will start, not what a misbehaving page does after
  `endsAt`.
* No `language`/`ttl` in `talk.client.create`: Arabic and tone come from gateway config; the secret's own lifetime is the provider's.
* The consult runs in the owner session `agent:main:app:owner`: it queues with the app's own turns in that session (and the legacy
  one-run rule), and its prompts/answers are written to it by the gateway. That session is tainted during and 15 min after a call (2.7);
  the taint is sticky by default (owner decision) and keeps `web_fetch` / `web_search` / `x_search` gated for the consult: **to be proven on the live canary** (5.11); until then the residual exfiltration risk of a read-only consult stands (2.7).
* A tool timeout stops waiting; the gateway run is not cancelled (cancelling needs write scope, deliberately not held). Closing the
  voice session at `end` may abort registered voice consults (unverified).
* Transcript, steer and say routes (`talk.client.transcript|steer|say`) are not relayed in this step.
* The daily counter is per engine instance (**a single replica is assumed**: a second replica has its own file and its own budget) and **resets at UTC midnight**. `start` returns `endsAt` (epoch ms) so the page can enforce the end.
* Latency from B8-1: the final answer after a consult starts ~9–14.5 s after the user stops; the default 60 s deadline covers it.
* Not exercised against a live gateway or provider here: the gateway protocol was read from the 2026.11.10 package and the B8-1
  reference flow; the live canary and the approvals end-to-end test are required before activation.
