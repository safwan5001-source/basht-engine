# BASHT independent conversations: engine flags, release gate, rollback (P2-B4-1)

This is the operator document for batch 4 on the engine (this repo). The contract itself (routes, codes, keys) is in
`docs/BASHT_APP_BRIDGE.md` ("B4: independent conversations"). Nothing here was run against production; the owner approved
development only. **Merge, deploy, enabling the flag and any production config write each need the owner's own approval.**

## Flags and what they switch

| Switch | Where | Default | Effect |
|---|---|---|---|
| `BASHT_THREADS=on` | engine (Railway variable of this service) | **unset = off** | Exactly `on` turns on: the write link (a second loopback WebSocket), the readiness gate and `threadsProtection` in `/status`, and, **only while the gate has verified every protection** (see "Readiness gate"), `/app/v1/threads/*`, the capability ids `sessions.multi.v1`, `send.ws.v1`, `events.thread.v1` and `threads` in `/status`; `thread` on approvals/events, the global one-run cap on legacy `/send` (plus `busyThread`), the typed `archived` errorCode on legacy runs, `writeLinkProfile` and `threads` in `/status`. Any other value is off |
| `BASHT_THREADS` | API (`app/config.py`, P2-B4-2) | off | The API's own switch; the app also needs `sessions.multi.v1` and `send.ws.v1` in the engine's `/status` |
| D-B4-9 plugin | gateway config `plugins.load.paths` + `plugins.entries` | **not loaded** | See "D-B4-9 plugin" below |
| D-B4-11 plugin | gateway config `plugins.load.paths` + `plugins.entries` | **not loaded** | Approved 2026-11-29; loaded at the final enablement (below) |
| `BASHT_AGENT_ADMIN_TOOLS` | engine (Railway variable) | **unset = no change** | D-B4-12, approved 2026-11-29: `deny` makes the wrapper add `gateway`, `openclaw`, `plugins` to `tools.deny` before every gateway start and record what it added; `allow` removes exactly what was recorded (see "D-B4-12" below). **Required (`deny`) while `BASHT_THREADS=on`**: anything else keeps the thread routes closed |
| `BASHT_THREADS_VERIFY_EVERY_MS` | engine (Railway variable) | unset = 300000 (5 min) | How often the readiness gate re-verifies while open (integer ms, clamped to 30 s … 1 h; while closed it retries after 1, 2, 4 … minutes, capped at this interval, and at once on a gateway start, restart or change event, at most one change-event pass per 30 s) |

Always on (not behind the flag; legitimate traffic is unchanged): the wrapper-level session-key check on every bridge RPC
(`src/session-rpc-guard.js`) and the admin link's closed `sessions.describe` params.

With the flag off the engine is the batch-3 engine for every existing route (tests: "flag off …" in `src/app-bridge-threads.test.mjs`
and `src/gateway-link-threads.test.mjs`; the whole pre-existing suite passes unchanged).

## D-B4-10 (approved 2026-11-28: option A): the write link's scopes

`src/gateway-write-link.js` `WRITE_LINK_CONFIG` is the single place. Approved configuration (Option A): `[operator.write, operator.admin,
operator.approvals]`, `gateway-client`/`backend`, no caps, `suppressCommandInterpretation: true` on every `chat.send`; methods
closed to `chat.send`/`chat.abort`, params closed. Why: the lab (P2-B4-1-LAB L1 and L1-alt) found that without `operator.admin` the
turns run with `senderIsOwner:false`, memory written from them is untrusted and quarantines `MEMORY.md` (sticky), and `/model`,
`/compact` still execute; `suppressCommandInterpretation` is admin-only. This contradicts the approved §4.4 ("no `chat.send` on the
admin link"), hence the open decision. If the owner picks **Option B** instead: change `WRITE_LINK_CONFIG` to
`scopes: [operator.write, operator.approvals]`, `suppressCommandInterpretation: false`, and get a **separately approved** production
config write `commands.ownerAllowFrom += "gateway-client"` (it makes every `gateway-client` connection a command owner). Under B the
engine executes `/status`, `/model`, `/think`, `/compact` from that link; the bridge filter (leading `/` or `!` after stripping
whitespace and format marks) is then the only barrier, and the owner cannot send text that starts with `/` or `!`.

## Enable (after merge and an engine deploy with the flag off, each approved)

1. Release gate (below), then set `BASHT_THREADS=on` on the engine service (a redeploy = an engine restart, so the gate applies).
2. Check: `/status` `threadsProtection.verified` is `true` (every check `ok`), `features` has the three ids, `writeLinkProfile` is
   the decided profile and `threads.writeLink` is `"up"`; one legacy app turn; one WhatsApp turn. A gate that stays closed names the
   failing check and its reason (`threadsProtection.checks`); the threads stay off and everything else keeps working, so fix the
   protection (or roll back) rather than the gate.
3. Only then the API flag (P2-B4-2/4 procedures).
4. Plan v2.2 §9.4: until the guard is verified and enabled, `BASHT_THREADS` stays off for real use. The four owner pre-enablement
   conditions are met in development (see "Pre-enablement conditions" below); what remains is the production verification there
   (W2-a…d), then W2 itself, both with the owner's approval and the gate.

## Rollback

- **Flag:** remove `BASHT_THREADS` (or set anything but `on`) and redeploy (gate first). The routes go back to 404, the write link is
  not created. Conversations created meanwhile stay in the engine's SQLite; the legacy app never shows them. Sends left `unknown` in
  the API stay unknown until reconciled after re-enabling; nothing is retried in either direction.
- **Code:** Railway rollback to the batch-3 deployment. No data is written by this step (no migration, no config write).
- **Plugin:** `plugins.entries.basht-resume-guard.enabled false`, keeping the load path (see below). Never remove the path as a rollback.
  With `BASHT_THREADS=on` this closes the thread routes within one gate pass (`resume_guard:guard_disabled`); legacy is unaffected.
- **Readiness gate:** nothing to roll back; it only reads. A closed gate is the safe state. To stop the threads entirely, use the flag.
- **D-B4-12 (exact):** set the Railway variable `BASHT_AGENT_ADMIN_TOOLS=allow` (the next gateway start removes what `deny` recorded),
  or run `node /app/src/agent-admin-tools.js allow` and then remove the variable (otherwise the next start re-applies `deny`). See
  "D-B4-12" for what `allow` removes and reports. With threads on, `allow` closes the thread routes (`admin_tools_mode`).

## Release gate (plan §11): operator-run only

No agent statement counts as evidence; BASHT sessions never run or relay the gate. Only the operator (Railway shell / ssh into the
engine container) or the owner reading the app's "System status" screen (`/app/v1/status`, deterministic code) may supply it.

### §11.2 idle command (node; `jq` is not in the container)

```bash
# Run by the OPERATOR in the engine container's shell (never from a BASHT session). Prints counts only. Paste the output verbatim.
command -v openclaw >/dev/null || { echo "openclaw not on PATH"; echo NOT_IDLE_OR_UNKNOWN; exit 1; }
node -e '
const {execFileSync}=require("child_process");
const run=(a)=>{try{return JSON.parse(execFileSync("openclaw",a,{encoding:"utf8",stdio:["ignore","pipe","ignore"],timeout:30000}))}catch{return null}};
const s=run(["gateway","call","sessions.list","--params",JSON.stringify({activeOnly:true,limit:1,includeGlobal:true,includeUnknown:true}),"--json"]);
const a=run(["approvals","pending","--json"]);
const c=run(["gateway","call","cron.list","--params",JSON.stringify({includeDisabled:true,limit:200,compact:true,includeDeliveryPreviews:false}),"--json"]);
const now=Date.now();
const active=Number.isInteger(s?.totalCount)?s.totalCount:null;
const approvals=Array.isArray(a?.approvals)?a.approvals.length:null;
const jobs=Array.isArray(c?.jobs)&&c.hasMore!==true?c.jobs:null;
const cronRunning=jobs?jobs.filter(j=>typeof j.runningAtMs==="number"||typeof j?.state?.runningAtMs==="number").length:null;
const enabled=jobs?jobs.filter(j=>j.enabled!==false):null;
const nexts=enabled?enabled.map(j=>j.nextRunAtMs??j?.state?.nextRunAtMs):null;
const nextOk=nexts!==null&&nexts.every(n=>typeof n==="number");      // a missing field is unknown, never "no job"
const minToNextCron=nextOk?(nexts.length?Math.floor((Math.min(...nexts)-now)/60000):Infinity):null;
const t=new Date(now), hm=t.getUTCHours()*60+t.getUTCMinutes();
const inBlackout=hm>=23*60+45||hm<90;   // 23:45–01:30 UTC
const out={at:t.toISOString(),activeSessions:active,pendingApprovals:approvals,cronRunning,minToNextCron:minToNextCron===Infinity?"none":minToNextCron,inBlackout};
const nulls=Object.entries(out).filter(([,v])=>v===null).map(([k])=>k);
console.log(JSON.stringify(out));
if(nulls.length) console.log("UNKNOWN_INPUTS "+nulls.join(","));
const ok=!nulls.length&&active===0&&approvals===0&&cronRunning===0&&(minToNextCron===Infinity||minToNextCron>=20)&&!inBlackout;
console.log(ok?"IDLE":"NOT_IDLE_OR_UNKNOWN");'
```

This is `lab/b4lab2/tools/gate-11.2.sh`, the plan §11.2 command run verbatim by the P2-B4-1 lab (only the first comment line is
translated). Lab-verified (L9) in a non-login clean-env shell: `IDLE`, `NOT_IDLE_OR_UNKNOWN` (busy, approval pending, cron < 20 min, gateway
down: `UNKNOWN_INPUTS …`) and `openclaw not on PATH`. Compact cron rows have only top-level `nextRunAtMs`. `openclaw` on PATH in the
production container's non-login shell is supported by the Dockerfile only (not observed).

### §11.3 procedure (every engine deploy, flag flip, or engine config write)

| Step | Who | What | Required |
|---|---|---|---|
| 1 | owner | 10 min before merge, "System status": `runs.complete`, `runs.total`, `runs.approvalsPending`, `link.state`, `wrapper.commit`, read time | `true`, `0`, `0`, `up` |
| 2 | operator | 10 min before merge, the §11.2 command in the container shell; stdout pasted verbatim into the PR "Release evidence" | `IDLE` |
| 3 | coordinator | quiet window: engine Railway logs, last 10 min | no `cli turn`, no `agent turn milestone`, no incoming WhatsApp, no cron start; keep app and WhatsApp idle until step 6 |
| 4 | owner | merge, after approval | build id recorded |
| 5 | owner + operator | build finished, before the swap: repeat 1 and 2 (> 3 s after the previous read) | not idle and not swapped ⇒ cancel the deployment; already swapped ⇒ step 6 as an incident check |
| 6 | coordinator | after the swap, engine logs | `[restart-resume] shutdown … "marked":0` and `startup … "resumed":0`, no `previous Gateway run ended unexpectedly`. Any non-zero stops everything: review what was resumed and whether external actions repeated |
| 7 | owner | verify | capabilities, one legacy turn, WhatsApp |

Window: no engine deploy 23:45–01:30 UTC (Dreaming 00:00, backup 00:30, weekly Friday 01:00), nor within 20 min of any cron job.
PR record: `{step, commit, build_id, t_check1, status_screen{complete,total,approvals,link,read_at}, gate_stdout_verbatim,
gate_operator, quiet_window_ok, t_merge, t_swap_recheck, gate_stdout_swap_verbatim, shutdown{marked}, startup{resumed},
startup_unexpected:false, disk{agent_db_bytes}, smoke_ok}`. Any missing answer is `unknown`, never a re-send.

## D-B4-9 plugin: `src/plugins/basht-resume-guard.mjs` (shipped disabled)

**What:** when a run continues interrupted work (the engine's restart-resume note, the note OpenClaw prepends to the next user message
after an aborted run, or the Claude CLI watchdog follow-up), a sensitive tool call in that run is stopped for the owner: a **fresh critical owner approval** where OpenClaw can ask (plugin kind, listed by
`openclaw approvals pending`, resolvable from the app), and an explicit **block** where it cannot (see "Claude CLI" below). Since the
2026-11-29 pre-enablement conditions the guard also treats a run whose resume state it **cannot prove** as resumed (condition 2).

**Sensitive (closed catalog, `SENSITIVE_CATALOG`):**
- Daftra `execute_tools` (the Daftra server's own names only: `daftra__`, `daftra-mcp__`, the bare name, optionally behind
  `mcp__openclaw__`, matched case-insensitively) unless the call is a proven read: the params are exactly
  the Daftra MCP schema (`{calls}`, 1–10 items, each exactly `{name, arguments?}`, plain objects, own data properties) **and every
  inner name**, ASCII and lowercased, is on the committed allowlist `src/plugins/daftra-read-allowlist.json` (condition 1). Unknown,
  new, misspelled, lookalike or malformed names, extra keys and mixed read/write batches are sensitive.
- `daftra_report_gap` (a write), as an inner call and as the top-level tool.
- any other server's `*execute_tools` / `*execute-tools` (never judged by the Daftra allowlist).
- outbound `message` / `send_message` / `sessions_send` / `conversations_send` / `conversations_turn` (including Claude CLI's
  `mcp__openclaw__…` names).
- delegation and changes outside the turn (review I-2): `sessions_spawn`, `sessions_create`; `automations` except `status`, `list`,
  `get`, `runs`, `scratch_get`; every `gateway` action; `plugins` except `list`, `inspect`, `search`; the `sessions` management tool
  except `cloud_profiles`, `owner_profiles`, `group_list`. Actions are read as own data properties; anything else is sensitive.
- the secret store (owner decision 2026-12-01, D-B4-13 item 3): `secrets` except `list`. Independently of the resume state, a
  `secrets` call that is not `list` or `request` (that is `delete`, an unknown action or unreadable params) is asked in an owner turn
  (title «حذف سر مخزّن») and **blocked** in any other run (cron, event, channel follow-ups). On the exec path, `openclaw secrets …`
  other than `audit`, `list`, `store list`, and the `secrets.store.set|delete|import|write`, `secrets.apply|write|reload|configure`
  RPCs, are tamper (asked in an owner turn, blocked elsewhere). The store's files live in the protected state dir (write/edit blocked).
- **Not in the catalog (residual, owner acceptance):** `exec`/`process`/`terminal` input (governed by the exec approval policy, not by
  this guard), file writes (`write`/`edit`/`apply_patch`), `browser`, `web_fetch`, `skill_library`/`skill_workshop`,
  `dashboard`, `portal`, `subagents cancel`, and the Daftra skill's own CLI (it has its own per-operation approval broker). A resumed
  run can still use these without a fresh approval.

**The Daftra read allowlist (condition 1):** 463 exact names, dated 2026-11-29, derived from the production Daftra MCP catalog
(`daftra_list_modules`: 36 modules, 27 enabled; `daftra_search_tools` swept read-only per module with read-oriented and generic
queries; `execute_tools` was never called; 902 distinct catalog tools seen). Rule (`scripts/daftra-read-allowlist.mjs`): a read
verb form (`get`/`list`/`search`/`find`, report runs, three explicitly read-only checks) with no write verb after it **and** a
description with no side-effect phrase; plus the five read-only meta tools. Anything the sweep did not see is absent, hence
sensitive (fail closed). The rule is deliberately conservative: ten read-looking tools whose descriptions mention a change elsewhere
(e.g. `daftra_list_work_orders`, `daftra_run_profit_and_loss_report`) are not on it and need approval in a resumed run. Re-derive when
the Daftra catalog changes: `node scripts/daftra-read-allowlist.mjs derive <dump.json> > src/plugins/daftra-read-allowlist.json`,
then `node scripts/daftra-read-allowlist.mjs check <dump.json>`; the dump (names and descriptions only) is not committed. If the file
is missing or malformed at load, the plugin logs a warning and **every** Daftra call is sensitive.

**Fail closed on resume state (condition 2):** `before_agent_run` records every run as fresh, resumed or unknown (an unknown or
missing trigger, a run without a readable prompt, no sessionKey, any read error = unknown; resumed and unknown are sticky). A
resume-like prompt means **resumed under any trigger** (review I-1, M-10): the restart-resume note; OpenClaw's
"Note: The previous agent run was interrupted. …" that `get-reply` (`applySessionHints`, `abortedLastRun`) prepends to the next **user**
message after an aborted run; and the Claude CLI watchdog follow-up "CLI agent (…) produced no output for Ns and was terminated."
(a session event enqueued after a killed turn). A user run is asked (critical approval), any other trigger is blocked. An owner who
types that note text verbatim is asked too.
`before_tool_call` lets a sensitive call through only for a complete, consistent fresh record: no or malformed runId, a run it never
saw (or evicted after 500 runs, or recorded before a plugin reload), `ctx.runId` ≠ `event.runId`, a different sessionKey or a
different tool-time trigger all count as resumed. Any exception in the hook returns `block` (and the engine also blocks a thrown hook).
`before_agent_run` itself never throws (the engine would block every run).

**Expected noise (fails safe; review M-1, M-5):**
- After **any** aborted or watchdog-killed turn (not only a restart), the next run of that conversation continues "interrupted"
  work: its sensitive calls are asked (user turn) or blocked (event runs such as a WhatsApp follow-up, cron wake or exec completion
  notice). A WhatsApp follow-up that should send a `message` after an abort will therefore fail with the guard's reason; the owner
  repeats the request in a new message.
- The guard remembers the last **500** runs. A sensitive call of an older run (a very long turn during heavy WhatsApp/cron
  activity, or a run that started before a plugin reload) is "never seen" and is asked or blocked like a resumed one.

**Queued inputs after a restart (review I-1, checked):** `continueSessionQueuedInputs` (session-restart-resume) re-sends inputs that
were QUEUED behind a busy run, as an in-process `chat.send` with `idempotencyKey` = the original run id, trigger `user`, `queueMode
followup`. Nothing in the hook context distinguishes it from a new owner message (no trigger, provenance or flag reaches
`before_agent_run`/`before_tool_call`), and the guard's memory does not survive the restart, so it **cannot be identified** and is
treated as a fresh user turn. Such an input never ran before (it was waiting), so it is not a duplicate; and the bridge never queues an
app turn (the one-run cap refuses a send to a busy conversation), so for app conversations it cannot arise.

**Hook order and params (review M-4):** both hooks register at `GUARD_PRIORITY` (−1 000 000), so the guard runs **last**; OpenClaw's
merge keeps the last returned `params` unless an earlier handler already requested an approval. Every Daftra `execute_tools` decision
returns a copy of the exact params it judged, so a higher-priority plugin's rewrite cannot turn a judged read into an unjudged write.
Constraint: do not load another plugin that both rewrites Daftra `execute_tools` params **and** requests an approval (its frozen
snapshot would win over the guard's).

**Claude CLI (condition 3, lab 2026-11-29, real 2026.11.10 gateway + a fake `claude` speaking Claude Code's stream-json control
protocol):** on the production runtime tool calls do **not** run inside Claude Code: OpenClaw starts `claude` with
`--strict-mcp-config --mcp-config <file>` and Claude reaches every OpenClaw tool, Daftra included, through the gateway's loopback MCP
bridge (`mcp__openclaw__daftra__execute_tools`); Claude's `PreToolUse` hook callback answers `continue` for those, and the bridge runs
`before_tool_call` with `toolName` `daftra__execute_tools`, the run's `runId`, `sessionKey`, `requester.senderIsOwner:true` and
**`ctx.trigger`**. `before_agent_run` fires on the CLI runner too (`trigger:"user"`, and `"event"` + the note for the resumed run).
Because bridged calls carry a trigger, OpenClaw refuses any plugin approval in a non-`user` run ("Plugin approval unavailable:
event runs have no approval-capable initiating surface."), so in a restart-resumed run on claude-cli the guard **blocks** the
sensitive call with its own reason ("Blocked: sensitive tool in a run the engine resumed after a restart…"); allowlisted reads pass.
Lab result: Daftra write interrupted by `kill -9` and repeated by a worst-case model ⇒ ledger 1 start, 0 repeats (guard off: the
repeat runs); read in the resumed run ⇒ ran, no prompt; `message` and a read+write batch ⇒ blocked **with the guard's own reason** on
the current build (`guard-message-v2`, `guard-mixed-v2`). The approval path in a **user** turn on claude-cli was proven with the
thread-tools "approve" variant (a critical plugin approval labelled with the thread, resolved from the app; deny ⇒ "Denied by user.
The tool call did not run."). An aborted run could not be made to produce the interrupted note through the app paths: the write
link's `chat.abort` does not set `abortedLastRun` (OpenClaw sets it from the stop command handler on command-capable channels), so the
review I-1 case is covered by unit tests and the dist reading. Evidence: `scratchpad/engine-cond/lab/ev/guard-*.jsonl`,
`abort-user-approval.jsonl`, `threadtools-approve.jsonl`.

**Not loaded by anything:** no wrapper file adds it (tested). It is in the image at `/app/src/plugins/basht-resume-guard.mjs` with
`/app/src/plugins/daftra-read-allowlist.json` next to it (the Dockerfile copies `src`), and inert until the operator enables it.

**Enable (production config write: owner approval + the gate, because the gateway reloads plugins):**

`config set` REPLACES an array, so the load path is merged with the existing ones first (an unset path counts as an empty list; any other `config get` failure
stops the script, and it refuses to guess when the current value is not a JSON array or null; check `openclaw config get --help` for the output flag of your version first):

```bash
# `config get --json` of an UNSET path exits 1 and prints on STDOUT {"ok":false,"error":{"type":"cli_error","message":"Config path
# is valid but unset: plugins.load.paths. …"}} (OpenClaw 2026.11.10): that, and only that, means "no paths yet". Any other failure
# stops here (never read as "no paths", which would overwrite).
err=$(mktemp)
if cur=$(openclaw config get plugins.load.paths --json 2>"$err"); then :
elif printf '%s' "$cur" | node -e '
let s = ""; process.stdin.on("data", (d) => { s += d; }).on("end", () => {
  let j; try { j = JSON.parse(s); } catch { process.exit(1); }
  process.exit(j?.ok === false && j?.error?.type === "cli_error" && String(j.error.message ?? "").startsWith("Config path is valid but unset: plugins.load.paths.") ? 0 : 1);
});' || grep -q "Config path is valid but unset: plugins.load.paths\." "$err"; then cur=null
else echo "config get failed: stop, nothing written"; cat "$err"; rm -f "$err"; exit 1; fi
rm -f "$err"
new=$(node -e '
const raw = process.argv[1]; let cur;
try { cur = raw && raw.trim() ? JSON.parse(raw) : null; } catch { console.error("not JSON: stop"); process.exit(1); }
if (cur !== null && !Array.isArray(cur)) { console.error("not an array: stop"); process.exit(1); }
const p = "/app/src/plugins/basht-resume-guard.mjs"; const a = cur ?? [];
console.log(JSON.stringify(a.includes(p) ? a : [...a, p]));' "$cur") || exit 1
echo "plugins.load.paths: $cur -> $new"      # read it before writing
openclaw config set plugins.load.paths "$new" --strict-json
openclaw config set plugins.entries.basht-resume-guard '{"enabled":true,"hooks":{"allowConversationAccess":true}}' --strict-json
openclaw plugins list   # must show basht-resume-guard enabled; add this check to the release gate while it is on
```

After the write (all four must hold, or disable as below): `openclaw plugins list` shows `basht-resume-guard` enabled; the gateway
log has no `[basht-resume-guard] Daftra read allowlist unavailable` line; the allowlist the image carries is the reviewed one
(`node -e 'const j=require("/app/src/plugins/daftra-read-allowlist.json");console.log(j.date,j.count)'` prints `2026-11-29 463`, or
the date and count of the reviewed re-derivation); `/status` `threads.resumeGuard.configured` is `true`.

Settings: **none.** The plugin always runs its built-in defaults: `approve_on_resume`, both catalog entries (Daftra
`execute_tools` writes, outbound message tools), no idempotency-key injection. Do **not** add a
`plugins.entries.basht-resume-guard.config` block: OpenClaw 2026.11.10 gives a standalone plugin file an empty config schema and
refuses it (`must not have additional properties: "mode"`, integration BUG-4); a hand-edited block would make the whole config
invalid (the BUG-3 outage class). Changing the mode means changing the code (`DEFAULT_CONFIG`) and a reviewed deploy.

**Disable (the rollback): set `enabled:false` and KEEP the load path.**

```bash
openclaw config set plugins.entries.basht-resume-guard.enabled false --strict-json
openclaw config validate          # must be valid
openclaw plugins list             # basht-resume-guard: disabled
```

It hot-reloads (no restart) and a crash then behaves exactly as without the guard (integration `s10-disabled-by-flag`).
**Never remove the path from `plugins.load.paths` while the entry exists** (and not "entry first, then path" either): the config
becomes invalid (`plugin manifest not found`), every later `config set` is refused, and the next gateway restart exits with code 78;
the wrapper's single auto-restart then fails and WhatsApp and the app stay down until a redeploy (integration BUG-3). The wrapper's
boot runs `openclaw doctor --fix` before starting the gateway, which turns such an entry into "stale config entry ignored": full
removal of the path and the entry is therefore done only together with a gated redeploy, never as a live rollback. (Wrapper
hardening, e.g. `doctor --fix` before an auto-restart, is a separate lifecycle change outside this batch.)

**Residual risk (owner acceptance, D-B4-9):** the ambiguity of a call cut mid-execution remains (the owner must check external state;
on claude-cli the resumed run's sensitive call is blocked, so a genuinely wanted repeat needs a new owner turn); tools outside the
catalog are not gated (notably `exec`, and the Daftra skill's own CLI, which has its own per-operation approval broker); a read on the
allowlist is trusted by name, so a Daftra-side change that gives a listed read a side effect needs a re-derivation; the claude-cli
proof used a fake `claude` (see "Pre-enablement conditions" for what only production can show); if the plugin fails to load there is
no guard (hence the `plugins list` check).

## Pre-enablement conditions (owner, 2026-11-29): status

Development and lab only; nothing below touched production. Evidence: `scratchpad/engine-cond/` (lab `lab/ev/`, catalog
`daftra-catalog.json`, mutants `mut/`).

| # | Condition | Status | Where |
|---|---|---|---|
| 1 | Daftra reads from an explicit allowlist derived from the real catalog | **Done** (463 names; unknown/malformed = sensitive; `daftra_report_gap` = write) | `src/plugins/daftra-read-allowlist.json`, `scripts/daftra-read-allowlist.mjs`, `src/basht-resume-guard.test.mjs` "C1" |
| 2 | Fail closed when the resume state cannot be determined | **Done** (every absent/garbage input = resumed; exceptions block) | `src/plugins/basht-resume-guard.mjs` `resumeStateOf`, tests "C2" |
| 3 | Guard, isolation and permission parity on claude-cli | **Proven in the lab with a fake `claude`**; production verification W2-a…d below | lab `guard-*`, `iso-parity`, `native-resume` |
| 4 | The admin send link cannot be bypassed | **Done** (property/fuzz + static tests; real-gateway lab) | `src/gateway-write-link-fuzz.test.mjs`, lab `writelink.jsonl` |

**Condition 3 in detail (lab, fake `claude`, real gateway and the real wrapper with `BASHT_THREADS=on`):**
- (a) guard: see "Claude CLI" in the D-B4-9 section (blocked in the resumed run, reads pass, no repeat).
- (b) isolation: each `agent:main:app:owner:<tid>` and the legacy `agent:main:app:owner` got its **own** native Claude session id
  (`--session-id`, then the same id again with `--resume` after a gateway restart); no id was shared between conversations; each
  turn's private hook context named only its own session key; a fact stored in thread A was recalled only in A (B and legacy saw
  only their own). After a `kill -9` in the middle of a turn, the resumed run started a **fresh** native session (the interrupted turn's
  native binding is only stored when its turn completes), still bound to the same conversation key and to nothing else.
- (c) parity: thread (write link, option A) and legacy (HTTP) turns ran with the same runtime and owner identity at tool time
  (`requester.senderIsOwner:true`, channel `webchat`; the thread also carries `senderId:"gateway-client"`), the same exec approval
  behaviour (`tools.exec.mode:"ask"`: an approval on each path, labelled `thread:<tid>` resp. `"legacy"`, both `session:"app"`,
  `isApp:true`; deny ⇒ "Command did not run"). Tool lists: identical except `skill_library`, offered to the thread only (as in
  P2-B4-1 L1(a)).
- **Not provable without a real Claude CLI:** Claude Code 2.1.332's own behaviour (the fake implements the protocol as OpenClaw drives
  it: initialize, `system/init` per query, `UserPromptSubmit`/`PreToolUse` hook callbacks, MCP over the `--mcp-config` file, its own
  transcript), whether a real model repeats an interrupted call (the guard does not depend on it), and real-account native session
  reuse.

**Codex app-server harness (D-B4-13, lab 2026-12-01, real 2026.11.10 gateway + the official `@openclaw/codex@2026.11.10` plugin +
a fake `codex app-server` speaking the harness's JSON-RPC protocol; production runs `openai/gpt-6-sol` on it):** with
`tools.deny` holding `plugins` (BASHT_AGENT_ADMIN_TOOLS=deny), the codex plugin marks every run's tool policy *restricted* (`plugins` is
not in its safe-deny list) and starts each codex thread with **no native tools** (`features.shell_tool`/`code_mode`/`unified_exec`
false, `environments: []`, codex hooks off): every file, shell, Daftra and session tool is an OpenClaw dynamic tool that runs through
`before_tool_call` under its plain name (`exec`, `write`, `apply_patch`, `daftra-mcp__execute_tools`, `sessions_history`), with
`ctx.trigger`, `runId` and `sessionKey`; `gateway`, `openclaw` and `plugins` are not offered at all. **The codex harness does not
run `before_agent_run`** (2026.11.10 calls it from the embedded attempt, the CLI runner and the cloud worker turn path, none of which a
codex run takes on Railway); the guard therefore also records runs from `before_prompt_build`, which the harness runs, awaited, before
every turn, with the same context and the resume notes in the current request (a restart-resumed run is `trigger:"event"` with both
notes). It registers that hook at the HIGHEST priority (`GUARD_RECORD_PRIORITY`: handlers share one event, and the guard only reads),
looks for the notes in `event.currentUserMessage` and in the prompt with the codex projected-history block removed (an old note in
projected history is not this run; only the exact framing codex writes at the START of the prompt, `OpenClaw assembled context for
this turn:` … `<conversation_context>` … up to the first `</conversation_context>` + `Current user request:`, is removed, so a
sender name or a message body can never hide this run's note; `before_agent_run` never strips, PR #63 review N1), and records a plugin-runtime continuation ("A plugin was reloaded
while you were working…", "The plugin runtime has been refreshed…", same runId) of a run it did not see start as **unknown** (a
refresh can re-register the guard with an empty run map). Without `tools.deny` the owner's turns get codex's native shell (`approvalPolicy: never`,
`danger-full-access`) and only codex's `PreToolUse` command hook reaches OpenClaw (`openclaw hooks relay`, fail-closed on timeout):
`Bash` arrives as `exec {command}`, `apply_patch` as `apply_patch {command}` (read by both plugins as the patch).

**Known effect (follow-up review, fail-closed):** on a codex turn that carries inbound context (`prependCurrentInboundContext`: likely
channel turns), the inbound text precedes the history projection, so the guard does not strip that history; an old resume note in it
then marks the turn resumed (owner turns ask, other runs are blocked). Safe, but possibly noisy on WhatsApp: check in the W2 lab with a
real channel turn and allow that exact lead only if the notes stay detectable.

**The codex version is part of the protection (PR #63 review I1).** "No native tools at W2" holds because @openclaw/codex 2026.11.10
does not count `plugins` among the tools whose denial it tolerates (`CODEX_TOOL_POLICY_SAFE_DENY_NAMES`, codex
`dist/native-tool-policy.js`); a later codex version may (2026.11.12 already adds 9 names) and would then start the owner's codex
threads WITH codex's native shell. The codex plugin lives on the volume (`/data/.openclaw/npm/projects/…`), not in the image. The
readiness gate therefore has a fifth check, `codex_harness`: codex not installed or explicitly disabled = ok (no codex runs);
otherwise its version must be in `CODEX_VERIFIED_VERSIONS` (`2026.11.10` only), else the gate closes with
`codex_harness:codex_version_unverified`. A version is added there only after the codex lab (`ev/codex-s1-toolsurface-*`) shows its
threads start without native tools under this deny. The answer must be about the plugin `codex` from the npm package
`@openclaw/codex` (`source.packageName`; else `codex_identity_mismatch` / `codex_source_unverified`). While a codex update waits for
capability review, `plugins.inspect` reports the version under review, so the gate closes (`codex_version_unverified`) until that
version is verified here (PR #63 review N4). The same check closes the gate when codex apps (`codexPlugins.enabled === true`, its only
switch: also what scheduled codex app authority needs) or Computer Use are on, Computer Use exactly as codex resolves it:
`computerUse.enabled`, else env `OPENCLAW_CODEX_COMPUTER_USE`, else any of `autoInstall`, `marketplaceSource`, `marketplacePath`,
`marketplaceName`, `pluginName`, `mcpServerName` (also as `OPENCLAW_CODEX_COMPUTER_USE_<KEY>`), looked up in the gateway's environment
(the wrapper's env, the config's `env` block, `<state>/.env`, the cwd `.env`); only `enabled: false` or nothing set counts as off (PR #63
review N2): codex runs those tools itself, outside
`before_tool_call` (scheduled runs with captured app authority get `features.apps` / `orchestrator.mcp` back inside the restricted
surface). Evaluated and not adopted: an extra `tools.deny` entry that is not a core tool id also marks the policy restricted (core
`toolPolicyRestrictsHarnessNativeTools`; config validation accepts it; lab `ev/codex-i1-unknown-deny-marker.txt`: with
`["gateway","openclaw","basht_codex_native_off"]` native tools are off, with `["gateway","openclaw"]` they are on). It would make the
native-off property independent of the codex version, but it changes D-B4-12's exact deny/rollback set and depends on another
undocumented engine rule; the version gate fails closed for ANY codex change instead.

**Not covered (PR #63 review M7):** codex conversation bindings (`/codex bind`, `/codex resume … --bind here`: the codex plugin's
`inbound_claim` handler then runs the bound conversation's turns as NATIVE codex turns, codex `conversation-binding-*.mjs`) and Codex CLI
node sessions run codex's own tools without these hooks. Both are owner-only (`commandAuthorized` + `canMutateCodexHost`). The W2
statement covers OpenClaw-run agent turns, not those. No read-only 2026.11.10 command lists codex conversation bindings
(`openclaw agents bindings` lists routing bindings, which are different): the owner confirms none was made with `/codex bind`.

**Do not set `plugins.entries.basht-resume-guard.hooks.allowPromptModification=false`** (PR #63 review M6): OpenClaw then drops the
guard's `before_prompt_build` (lab `ev/codex-0002-m6-allowPromptModification.txt`), every codex run is unknown again, and the gate
closes with `resume_guard:guard_hook_missing`.

**Production verification before W2 (each with owner approval; W2-b and W2-c in a gated restart window):**
- **W2-a** (read-only): `openclaw plugins inspect basht-resume-guard` lists `before_agent_run`, `before_prompt_build` and `before_tool_call`; the image has the
  allowlist (`2026-11-29 463`). `openclaw plugins inspect codex --json` shows version `2026.11.10` (or codex is absent/disabled), and
  `openclaw config get plugins.entries.codex --json` has no `codexPlugins`/`computerUse` keys set; `openclaw gateway call plugins.inspect
  --json --params '{"pluginId":"codex"}'` answers `plugin.id` `codex` and `source.packageName` `@openclaw/codex` (the gate requires both);
  `printenv | grep OPENCLAW_CODEX_COMPUTER_USE` and `/data/.openclaw/.env` show none; the owner confirms no `/codex bind`.
- **W2-b** (W2 itself): the enable procedure above, then its four checks.
- **W2-c** (staged resumed run with a harmless sensitive tool): in a thread, ask the agent to wait about a minute (for example a short
  `exec sleep 45`, approved) and then send the owner a WhatsApp `message` "W2-c test"; restart the engine during the wait as part of
  the gated window. Pass: the gateway log shows `[basht-resume-guard] run marked resumed` and `sensitive call in a resumed run`, the
  thread shows the guard's "Blocked: sensitive tool in a run the engine resumed after a restart…" result, and **no** WhatsApp message
  arrives. Worst case if it fails: one test message to the owner.
- **W2-d** (isolation smoke): two threads, a distinct fact in each, then ask each about the other's fact; the engine log shows two
  different native Claude session ids for the two keys (`cli session` lines).

## D-B4-11 (approved 2026-11-29): `src/plugins/basht-thread-tools.mjs` (shipped unloaded; loaded at the final enablement)

**Why:** security finding I-2. Under option A a thread turn runs as the owner, so the `"*"` deny list does not apply and a compliant
model steered by text inside a thread can read other conversations (`sessions_history`, `sessions_search`, `sessions_list`: lab
`threadtools-off`, the token of thread A leaked into B's tool results) and act on other sessions (`sessions_send`, `sessions_spawn`,
`sessions_create`, and the `sessions` management tool: patch, stop, reset, delete). D-B4-1b keeps `tools.sessions.visibility`
unchanged, so this is a separate plugin and changes no production default.

**What it does when loaded** (for `agent:main:app:owner:<32 hex>` only; the legacy app session, WhatsApp, cron and every other
session are untouched; policy is code, `POLICY`, because a standalone plugin takes no settings, BUG-4):
- (a) `denySessionWrites` (on): refuse `sessions_send`, `sessions_spawn`, `sessions_create`, every writing action of `sessions`
  (unknown actions too), a `session_status` model override on another session, `subagents cancel`, every `gateway` action,
  `plugins` mutations (all but `list`/`inspect`/`search`: a thread cannot disable this plugin or the guard), and `automations`
  writes except an `add` aimed at the current conversation (`sessionTarget:"current"`, or an `agentTurn` without one; no other
  session key or owner; no channel or webhook delivery) and a `wake` of this conversation (`update`/`remove`/`run`/`bind`/… are
  refused: the job may target any session);
- (b) `crossSessionReads` (`"deny"`; alternatives `"approve"`, `"allow"`): `sessions_history`/`sessions_search`/`sessions_list` and
  `session_status` aimed at anything but the current conversation (`sessions_history {}` is this conversation), `conversations_list`,
  `subagents list/wait`, `automations list/get/runs/scratch_get`, `memory_search` with a corpus other than `memory`/`wiki`, and file
  tools (`read`, `ls`, `memory_get`, `write`, `edit`, `apply_patch`) whose path points into the engine state dir (`OPENCLAW_STATE_DIR`,
  `/data/.openclaw`, any `.openclaw` segment, `openclaw-agent.sqlite*`, `agents/<id>/agent|sessions`, `*.jsonl.zst`). `"approve"` asks the owner in user turns; OpenClaw cannot ask in
  other runs, so there it blocks;
- (c) `denyChannelSends` (off): optionally also refuse `message`, `conversations_send`, `conversations_turn`.
Anything it cannot inspect in a thread is refused (non-plain params, accessors, symbol keys). Lab (real gateway, claude-cli; current
build): loaded ⇒ every cross-session call from a thread is `Blocked in this app conversation: …` (`threadtools-on-v2`,
`threadtools2-on`: sessions_*, `sessions`, an automation aimed at `main`, `conversations_list`, `subagents`, `memory_search` over
sessions, a `read` of the session store, a plugin disable, `gateway update.cleanup`), `session_status` and a memory-file search of
itself still run, and the same calls from the legacy session run unchanged; not loaded ⇒ thread and legacy behave identically
(`threadtools-off`, `threadtools2-off`). "approve" variant: `threadtools-approve.jsonl`. Tests: `src/basht-thread-tools.test.mjs`.

**What `memory_search` and `read` can reach (review I-3, report):** `memory_search` without a corpus searches the owner's shared
memory files (`MEMORY.md`, `USER.md`, `memory/*.md`), the same for every conversation by design (D-B4-1, D-B4-7); `corpus:"sessions"`
is transcript search (in the lab: "Chat history search is not enabled", as in production where no session indexing is configured),
and is refused in threads when loaded. Transcripts live in the agent's SQLite store; in the lab an owner-tier `read` of
`…/agents/main/agent/openclaw-agent.sqlite` returned its raw bytes (`SQLite format 3…`, text rows readable) from a thread **and** from
the legacy session; loaded, the plugin refuses that path in threads. **Still open:** `exec` (e.g. `sqlite3`/`cat` of the store) is
governed only by the exec approval policy, not by this plugin, so a thread with exec still reaches other transcripts if exec runs
without approval. Path arguments are resolved as OpenClaw does (`@`, `~`, `file://`, cwd/workdir) and through symlinks of the
deepest existing ancestor; a drive-letter path (`C:/…`) is refused. Besides the file tools, `browser` (`upload {paths}`) and
`view_image` (`path`) have their path keys judged the same way (review round 5 m1, m5); any OTHER tool that reads a local path by an
argument this plugin does not know is not covered.

**Do plugin and gateway mutations already need the owner's approval in the engine? (review I-3)** In the lab (owner-tier turns, no
plugin) `gateway {action:"update.cleanup", dryRun:true}` ran without any approval, from a thread and from the legacy session, and a
`plugins disable` reached the plugin manager (an unknown id answered `plugin not installed`). A real
`plugins {action:"disable", pluginId:"labobs"}` from a thread turn **ran without any approval** and disabled that plugin at once
(hot, `restartRequired:false`; `engine-plugin-approval.jsonl`). OpenClaw has a delegated-change approval mechanism
(`DelegatedChangeApprovalRequiredError`, `autoApproveChanges`), but it did not ask in these owner turns. **Consequence for D-B4-9:**
any owner-tier turn (thread, legacy app, owner WhatsApp) that a prompt injection steers could disable `basht-resume-guard` with one
tool call. The guard itself gates `plugins` mutations only in resumed runs; this plugin refuses them in threads; for the legacy and
WhatsApp sessions the only mitigations are the release gate's `plugins list` check and the tool policy (`plugins` is denied to
non-owners by the `"*"` list, not to the owner).

**Trade-off for the owner:** with (a) on, a thread cannot hand work to another session (no `sessions_send` into WhatsApp or the
legacy conversation), cannot start subagents (`sessions_spawn`) or new sessions, and cannot pin/rename/archive/reset sessions from
the chat, unlike the legacy conversation; outbound channel messages via `message` still work unless (c) is turned on. With (b) on
`deny`, a thread cannot read another conversation even when the owner asks for it (`approve` keeps that possible at the cost of a
prompt per call).

**Hidden threads in these tools (report only):** hiding is API-side; the engine session stays `archived:false`, so hidden threads
appear in `sessions_list`. Lab `threadtools-off` (archive step): after `sessions.patch {archived:true}` the default `sessions_list`
no longer listed the thread (it appears with `archived:true`/`"all"`), but `sessions_history` and `sessions_search` still returned
its content, and a send to it is refused `409 archived` until restored. So archiving on hide would keep hidden threads out of the
default listing only, not out of history or search, and would make every send to them fail until an explicit restore.

**Enable:** approved by the owner (mode as shipped: deny session writes and cross-session reads in app threads). It is loaded
together with the resume guard at the final enablement below; disable with
`openclaw config set plugins.entries.basht-thread-tools.enabled false --strict-json`, keeping the path (BUG-3 applies equally).

**B7 additions (docs/BASHT_FILES_SECURITY.md).** The resume guard gains an attachment-taint rule (a session that recently received
files: every acting tool is a critical owner approval in an owner turn, blocked elsewhere; reads free) and a fourth hook,
`message_received` (void; the taint signal, only while `BASHT_FILES=on`). Thread-tools lets `read`/`ls`/`grep`/`glob` reach exactly
`<stateDir>/app-files/**` (the owner's document originals); everything else under the state dir stays blocked.

## D-B4-12 (approved 2026-11-29): the agent cannot change plugins or the gateway

Owner's wording: "prevent the agent from modifying Plugins and Gateway settings or disabling the protection itself, while keeping
the owner's authorised administration and legitimate operational capabilities; verify WhatsApp, skills, integrations and scheduled
tasks are not disabled."

**Why:** the lab showed that an owner-tier turn's `plugins {action:"disable"}` ran with **no** approval and switched a plugin off at
once, so a prompt injection in any owner conversation (legacy app, WhatsApp, a thread) could disable the guard; `gateway` can restart
or update the engine.

**Mechanism** (`src/agent-admin-tools.js`): OpenClaw 2026.11.10's global tool policy `tools.deny` (deny wins over every allow,
`alsoAllow`, profile, owner and sender policy; it applies to every session and to model-invoked tools only) with `gateway`,
`openclaw` (the CLI-like tool that can run `config set`) and `plugins`. The tool policy has no per-action rule
(`tools.gatewayPolicy` would need a complete concrete allowlist of every other tool, MCP tools included, and a restart): the
read-only actions of these three go too. `automations`, `message`, channel tools, skills, MCP tools and `exec` are not touched by
this deny. (The resume guard's tamper check, "Bypass paths" below, is separate: through `exec` it asks for `openclaw skills
install|update|…` and every other OpenClaw admin command, and not for the read-only `openclaw skills list|info` and `openclaw plugins
list|inspect|info`.)
Direct human administration is unaffected: the operator's `openclaw plugins …`, `openclaw config …`, `openclaw cron …`, the setup
wizard and the deployment procedure do not go through agent tools.

**Switch:** `BASHT_AGENT_ADMIN_TOOLS`, applied by the wrapper before every gateway start (next to the persona defaults). Unset (the
default) or any other value: **no change** (a merge or deploy changes nothing). `deny`: the three are merged into `tools.deny`
(other entries kept; idempotent; read back and logged `[agent-admin-tools] deny: applied (added …)|already in place`). If the current
value cannot be read as "unset" or a JSON array of strings, nothing is written.

**Exact rollback (owner review #3, item 2):** (a `deny` whose `config set` succeeded but whose read-back then failed records every entry it
added, so a transient read failure can never hand them to the owner; Codex P2 on `6f23b4a`) the first `deny` that changes `tools.deny` writes a rollback record,
`<state dir>/basht-agent-admin-tools.json` (`/data/.openclaw/…` on Railway; atomic: temp file, fsync, rename; mode 0600), with the
**snapshot** of the value before activation (`prior`: the list, or `null` when `tools.deny` was unset) and the entries `deny` itself
**added** (`added`: only those that were missing and are present after the write). A later `deny` keeps the first snapshot and only
records what it adds itself (an entry the owner removed and `deny` re-added stays recorded). `allow`:
- removes **only** recorded additions that are not in the snapshot, matched case-insensitively; an entry that was there before
  activation is never removed, and every other change the owner made in between is kept;
- restores "unset" when nothing is left and the snapshot was unset (a snapshot of `[]` gives `[]` back);
- reads the value back; on a mismatch it keeps the record, otherwise it deletes it (a second `allow` removes nothing:
  `note:"no_state"`);
- reports a precise diff in the log and its JSON result: `removed`, `keptOwnerAdditions`, `ownerRemovedFromSnapshot`, `alreadyGone`;
- **no record, or an unreadable or corrupt one** (not JSON, wrong version, `prior` not null/list, `added` not a subset of the three):
  removes **nothing** and says so (`allow: no valid rollback record (state_corrupt): nothing removed`, exit 1 for a corrupt record);
  `deny` never overwrites a corrupt record (it still applies the protection and reports `error`), so the evidence stays for the owner.
`node /app/src/agent-admin-tools.js status` prints the current value, whether the three are denied, and the record (or its error).
Real-CLI run (2026.11.10, `scratchpad/engine-cond/lab/ev/real-cli-rollback.txt`): pre-existing `["exec","Gateway"]` → deny →
`["exec","Gateway","openclaw","plugins"]` (record `prior` = the two, `added` = `openclaw,plugins`) → allow → `["exec","Gateway"]`;
unset → deny → allow → unset (`config get` exit 1, "valid but unset"); deny, deny, allow, allow (second: `no_state`, nothing
removed); a corrupt record: allow exit 1, nothing removed, deny still in force; an owner edit between deny and allow (`exec` removed
from the snapshot, `openclaw` removed, `browser` added) → allow left `["browser"]` with diff `removed:["gateway","plugins"]`,
`keptOwnerAdditions:["browser"]`, `ownerRemovedFromSnapshot:["exec"]`, `alreadyGone:["openclaw"]`; a deny written by hand (no
record) → allow removed nothing. The change hot-applies (`Change will apply without restarting the gateway.`). Operator CLI, the same logic:
`node /app/src/agent-admin-tools.js status|deny|allow`.

**Lab proof** (real 2026.11.10 gateway and wrapper, claude-cli fake, guard + thread tools loaded, a Telegram channel on a mock Bot
API standing in for WhatsApp; `scratchpad/engine-cond/lab/ev/admin-on.jsonl`, `admin-off.jsonl`, `real-cli-scripts.txt`):
- `deny`: the wrapper logged `deny: applied`; `tools.deny` = `["gateway","openclaw","plugins"]`. In a thread, the legacy app session
  and the Telegram DM session (`agent:main:telegram:direct:<owner>`) the three tools were not offered and every call (`plugins`
  disable of both BASHT plugins, enable, uninstall, reload, list; `gateway` restart, update.run, update.cleanup; `openclaw`) answered
  `Tool not available`. Unchanged: the Telegram inbound/outbound round trip (`sendMessage` reply), `basht-daftra` eligible
  (`skills info`) and its CLI run by the agent (`capabilities` → `{"ok":true,…}`), Daftra MCP read and write (ledger), an
  owner-added cron job running on schedule (trigger `cron`), `cron list`, the agent's `automations list` in legacy, and the owner's
  `openclaw plugins list/disable/enable` (exit 0, config changed both ways). Both BASHT plugins stayed loaded.
- unset: no wrapper write, `tools.deny` unset, `plugins`/`gateway` offered and running in legacy and Telegram (the thread's `gateway`
  call is refused by D-B4-11), everything else as above.
- The operator CLI and the final enablement block below ran against the **real** CLI on a production-like config: deny, idempotent
  second deny, allow back to unset; both paths merged, both entries set, `config validate` passed; rollback valid.
- **Not proven:** a real WhatsApp (Baileys) session (the lab has no WhatsApp; Telegram exercises the same channel session and tool
  policy path); production's actual `tools.deny` value (read it in W2 before writing; the merge keeps it).

**Residual:** `tools.deny` does not cover `exec` or the file tools: see "Bypass paths via exec and file tools" below (lab: the agent
could run `openclaw config set tools.deny []` with no approval under the current policy; the resume guard now asks or blocks, and the
readiness gate detects what gets through). Owner turns lose the agent-side
`gateway restart`/`update.run` and the `plugins list/inspect` reads; restarts and updates stay with the operator/deploy path.

## Readiness gate (owner review #3, item 1): failure blocks threads, never the service

`src/threads-protection.js`, created by the wrapper only when `BASHT_THREADS=on` **and** the app bridge itself is created (a
`BASHT_APP_TOKEN` of at least `MIN_TOKEN_LENGTH` = 32 characters; review round 5, I4: no bridge, no gate, nothing spawned). The
thread capability ids, `/app/v1/threads/*` and the `threads` block of `/status` exist **only while** the last pass verified every
check below. A pass reads exactly this (review round 5, I2: it is **not** "the running gateway" in general):

| Check | What is read | Fails (reason code) when |
|---|---|---|
| `admin_tools_mode` | the wrapper's environment | `BASHT_AGENT_ADMIN_TOOLS` is not exactly `deny` (`admin_tools_unset`, `admin_tools_allow`); the pass then reads **nothing else** (the other checks say `not_checked`) |
| `tools_deny` | the gateway's `config.get` RPC (read-only): `runtimeConfig` (what the gateway applies now) and its view of the file; **and** the config file as the CLI reads it now, `openclaw config get tools.deny --json` (round 5, M1: `config.get`'s file view may be cached) | `gateway`, `openclaw`, `plugins` not all denied in the runtime config (`deny_missing_runtime`), in `config.get`'s file view or in the CLI's file read (`deny_missing_file`); either file read unreadable (`config_file_unreadable`) or failing (`config_file_read_failed`); `*` or `group:automation` count |
| `resume_guard` | (1) the gateway's `plugins.inspect` RPC: **config enablement only** (installed, enabled); (2) `openclaw plugins inspect basht-resume-guard --runtime --json`: a **separate CLI process** that loads the plugin from the configured path (its JSON says `"inspectionScope":"cli"`): loaded + activated, source, hooks, description; (3) that same JSON's `gatewayRuntime`, which the CLI fetched with the `plugins.list` RPC from the **running gateway's own plugin registry**; (4) the files on disk | not installed/enabled (`guard_disabled`, `guard_not_installed`); not `loaded`+`activated` in the CLI (`guard_not_loaded`); loaded from another file than the wrapper's own `src/plugins/basht-resume-guard.mjs` (`guard_source_mismatch`); `before_agent_run`/`before_prompt_build`/`before_tool_call` missing, or not at their priority in the CLI load (`GUARD_PRIORITY`; `before_prompt_build` at `GUARD_RECORD_PRIORITY`) (`guard_hook_missing`, `guard_hook_priority`); its `allowlist=<names>#<sha256 12>` stamp missing or not the committed allowlist's (`guard_stamp_missing`, `guard_stamp_mismatch`; `unavailable:*` never passes); the gateway registry's state is not `active` (`guard_gateway_inactive`: `disabled`, `unloaded`, `service-failed`) or the CLI could not get it (`guard_gateway_unavailable`); the plugin file or the allowlist differs from what it was when the wrapper started (`guard_file_changed`) |
| `thread_tools` | the same for `basht-thread-tools` | the same reasons with the `thread_tools_` prefix; its hook is `before_tool_call` |
| `codex_harness` | the gateway's `plugins.inspect` RPC for `codex` (id, version, installed, enabled, `source.packageName`), the applied runtime config of `config.get` (both already read by the gate: no extra CLI process) and the gateway's environment (the wrapper's env, the config's `env` block, `<state>/.env`, the cwd `.env`) | codex installed and not explicitly disabled with: an answer about another plugin (`codex_identity_mismatch`); a source other than the `@openclaw/codex` package (`codex_source_unverified`); a version outside `CODEX_VERIFIED_VERSIONS` (`codex_version_unverified`); codex apps or Computer Use on as codex resolves them (`codex_apps_enabled`, `codex_computer_use_enabled`); a dotenv file it cannot read (`codex_env_unreadable`). The inspect call failed or was refused other than the gateway's own `Plugin "codex" not found.` (`codex_read_failed`); an answer without a plugin (`codex_live_unreadable`); no applied config (`codex_config_unreadable`, `config_read_failed`). Not installed / disabled: ok |

**What this proves, and what it cannot.** The gateway's own answers are `config.get` (applied config), `plugins.inspect` (config
enablement) and the registry state `gatewayRuntime.state` (`plugins.list`: `active` only for a plugin the gateway registry has
`loaded`). The hooks, priorities and stamp come from the CLI's load of the **configured file**, not from inside the gateway: no
2026.11.10 interface lists the hooks a running gateway registered, or the code of its captured plugin copy. The boot-time file
hashes cover edits of the source files; a gateway that runs a different copy of the same path (an edit, then a reload, then the edit
undone) is not detectable.

A read that fails fails only its check (`config_read_failed`, `guard_live_read_failed`, `guard_runtime_read_failed`, …); a verifier
that throws or answers garbage closes everything (`verify_failed`), and so does a pass that throws anywhere (round 5, M7: never an
unhandled rejection; a log that throws is ignored). The gate starts closed (`not_verified_yet`) and closes **at once** when the
gateway exits (`gateway_exit`), when the wrapper restarts it (`gateway_restart`), or when the admin or write link to it drops
(`gateway_link_down`, round 5, I3); a pass that started before that can never reopen it.

**When a pass runs** (round 5, I3/I4): at every gateway start the wrapper does (boot, restart, auto-restart); when OpenClaw restarted
itself and the wrapper finds it still reachable (`gateway_self_restart`); when either gateway link (re)connects (a new hello: an
in-process restart or a reload drops and re-opens it) and on the gateway's `config.changed` and `plugins.changed` events
(`gateway_link_up`, `gateway_config_changed`, `gateway_plugins_changed`: coalesced, one pass for a burst within 2 s, none when a pass
started after the first of them); then every 5 minutes while open (`BASHT_THREADS_VERIFY_EVERY_MS`). While closed: after 1 minute,
then 2, 4, … capped at the open interval; a pass that verifies, or any kick above, resets it to 1 minute. Each open pass costs one
`config.get`, two `plugins.inspect` calls, two CLI runtime inspections (about 5 s of CPU each) and one `config get`; a closed pass
with `BASHT_AGENT_ADMIN_TOOLS` not `deny` (e.g. the documented rollback state) costs nothing (no process, no RPC). **Bounded (Codex P2
on `7cd9e08`):** every pass has a 120 s deadline (`verify_timeout`: closed, and the next pass can run); the `gateway call` reads are
killed at 30 s and each CLI read at 60 s (`SIGKILL`, a failed read); and an open state whose last pass is older than the interval +
150 s reads as closed (`/status` `state:"stale"`, reason `verification_stale`), so a hung pass or a timer that never fires can never
keep the threads open. State changes are logged: `[threads-protection] threads protection verified (…)`, `… DRIFT (…):
<check>:<reason>; thread routes closed, legacy unaffected` (warn), `… not verified (…)` (warn).

**Closed:** every `/threads/*` answers `404 {"ok":false,"error":"threads_unavailable","reason":"<check>:<reason>"}` (the API's own
"no independent conversations" answer; `threads_unavailable` is now in the closed list of definite refusals: nothing reached the
engine); the three capability ids and the `threads` block are absent; `/status` still answers, with
`threadsProtection: {state, verified, reason, checkedAt, changedAt, checks:[{id, ok, reason}], everyMs}` (ids and reason codes only:
no config value, path, token or error text). Legacy `/send`, `/history`, `/sessions`, `/new`, media, voice, approvals, events,
WhatsApp and cron never consult the gate. The write link stays up (it carries nothing new while the routes are closed).

**What closing does NOT do (round 5, M8, stated precisely):** a thread turn already accepted before the gate closed is **not**
aborted: it runs to its end in the engine (its tool calls still pass the resume guard and the thread tools, if loaded), and its
reply reaches the thread's history. `/events` and `/approvals` (list, history, resolve) follow the `BASHT_THREADS` **flag**, not the
gate: with the flag on and the gate closed they keep the flag-on shape, including `chat.final`/`chat.error` records and pending
approvals of thread sessions (`thread: "<tid>"`), so such an approval can still be answered from the app. This was kept on purpose:
hiding them would strand an in-flight turn's approval until it times out, and changing their shape with the gate would change the
legacy app's contract while the flag is on. The closed gate stops **new** thread work (every `/threads/*` route, including send and
resend) and the capability ids.

**`BASHT_AGENT_ADMIN_TOOLS` decision:** required. With threads on, only `deny` opens the gate, so the wrapper re-applies the deny at
every gateway start; an operator `allow` (or removing the variable) closes the threads until it is `deny` again. The live
`tools.deny` is checked as well, so a deny removed by hand (or by a bypass) closes them too.

**Lab (real 2026.11.10 gateway and wrapper, `scratchpad/engine-cond/lab/ev/gate-lab.jsonl`, `gate-lab-wrapper-log.txt`, 30 s
interval):** boot → verified, every check `ok`, a thread route 200, legacy `/send` 202. Each drift on its own, by the owner CLI
(hot-applied, no restart): `tools.deny` without `plugins` → closed in 33 s with `tools_deny:deny_missing_runtime`, the thread route
404 `threads_unavailable` with that reason, the three ids gone, legacy `/send` 202; restored → verified in 32 s. `plugins disable
basht-thread-tools` → `thread_tools:thread_tools_disabled` (legacy 202) → enable → verified. The guard's entry `enabled false` →
`resume_guard:guard_disabled` (legacy 202) → `true` → verified. The gateway killed (`kill -9`) → at once `pending`, `gateway_exit`,
404 → the wrapper's auto-restart → verified in 40 s, legacy 202. The guard file edited on disk → `resume_guard:guard_file_changed`
(`gate-file-lab.jsonl`). Unit tests: each check failing on its own (31 cases), the verifier throwing, recovery, drift,
invalidate-during-a-pass, the timers, flag off (nothing runs), the `/status` view, and the bridge: no gate / failed / pending / a
throwing gate → closed with legacy working; the same bridge opening and closing without a restart.

**Lab, round 5 (real 2026.11.10 gateway and wrapper, 30 s interval, exec `full`, both plugins, deny on;
`scratchpad/engine-cond/lab/ev/r5-*`, driver `tools/runall-r5.sh`; the lab ran the committed code, comments aside:
`r5-lab-vs-commit.txt`):**
- What 2026.11.10 returns (`r5-inspect-guard.json`, `r5-inspect-thread-tools.json`, `r5-plugins-list.json`): the runtime inspection
  says `"inspectionScope":"cli"` and carries `"gatewayRuntime":{"state":"active"}`; `gateway call plugins.list` lists both plugins
  with `runtime.state` `active` (registry generation 2).
- Boot → verified, every check `ok`, a thread route 200, legacy `/send` 202 (`r5-gate-lab.jsonl`). `tools.deny` without `plugins`
  (hot-applied) → closed in 9.8 s (`tools_deny:deny_missing_file`, the CLI's file read), the thread route 404 with that reason,
  legacy 202; restored → verified in 15.8 s by the `gateway_config_changed` kick (before: 33 s, the next periodic pass).
  `plugins disable basht-thread-tools` → closed by the `gateway_plugins_changed` kick (`thread_tools_disabled`; the gateway view
  `unloaded`), legacy 202; enable → verified (gateway view `active`).
- **A load failure in the gateway only** (`r5-quarantine-lab.jsonl`; a lab-only copy of the thread tools whose `register()` throws
  in the `gateway run` process while a flag file exists): the CLI inspection says `loaded`/enabled and `plugins.inspect` says
  enabled + installed, i.e. every check of the previous gate passed, but `gatewayRuntime` is `{"state":"unloaded","error":"Error: lab:
  gateway-only load failure"}`: closed, `thread_tools:thread_tools_gateway_inactive`, legacy 202. Flag removed + `openclaw plugins
  reload basht-thread-tools` (an in-gateway reload, no restart) → verified in 13 s by the `plugins.changed` kick. A reload that fails
  in the gateway ("replacement not applied") dropped the link: closed at once (`gateway_link_down`), verified again after the
  wrapper's auto-restart.
- **OpenClaw's own restart** (`r5-inprocess-restart.jsonl`, `r5-inprocess-restart-wrapper-log.txt`): `openclaw gateway restart`
  refuses in the lab (no service manager), so the lab sent the gateway's restart signal itself (SIGUSR2; SIGUSR1 is ignored by
  2026.11.10 in the lab). The gateway logged `received SIGUSR2; restarting`, the link dropped and the gate closed 117 ms later
  (`gateway_link_down`), a second before the process exited (under the wrapper OpenClaw chose `full process restart (supervisor
  restart)`, so a true in-process restart was **not observed**; it drops the same link, which closes the gate, and the reconnect
  kicks a pass, both unit-tested); verified again
  30 s later on the new process; legacy 202.
- **The rollback state** (`r5-rollback-cost.jsonl`; `BASHT_AGENT_ADMIN_TOOLS=allow`, threads on): closed
  (`admin_tools_mode:admin_tools_allow`, the rest `not_checked`); **0** gate CLI processes in a 150 s sample (before: 5 every 30 s
  at this interval).

## Bypass paths via exec and file tools (owner review #3, item 3)

**The policy in force (read, not assumed).** The wrapper writes no exec or file policy: its config writes are the persona defaults
(`src/agent-persona.js`: browser keys only), the chat endpoint and D-B4-12's `tools.deny`. OpenClaw 2026.11.10's defaults: exec on
the gateway host with **no approval** (`tools.exec.mode` `full` = security `full`, ask `off`: "No-approval host exec is the default
for gateway and node"; sandboxing is off, so `host=auto` is the gateway); `tools.fs.workspaceOnly` unset (file tools reach any path
the service user can write). The production policy shape (the lab's `mkconfig-prod.mjs` mirror) is `tools.profile:"full"`,
`tools.exec.mode:"full"`, and `toolsBySender` gives the **owner** ids `alsoAllow` `exec`, `process`, `terminal`, `write`, `edit`,
`apply_patch` (and `"*"` denies them). So every owner turn (legacy app, WhatsApp owner DM, threads under option A) has exec and the
file tools with no approval; other senders have neither. With the Claude CLI backend the native tools are only
`WebSearch`/`Agent`/`Workflow` ("file and shell tools stay with OpenClaw"), so every file or shell action is an OpenClaw tool call
and passes `before_tool_call`. Config edits **hot-apply**, by the CLI and by a direct edit of `openclaw.json` alike. Exec children
inherit the gateway's environment (`OPENCLAW_STATE_DIR`, `openclaw` on `PATH`), so `openclaw config set` works from `exec`
without any token. The gateway runs a **captured copy** of each plugin (`<state>/tmp/plugin-captures/…`): an edit of the source
takes effect at the next plugin reload or restart.

**Each path, lab (real 2026.11.10 gateway and wrapper, `LAB_EXEC_MODE=full`, owner turns from the legacy app session;
`scratchpad/engine-cond/lab/ev/bypass-before.json` without the mitigation, `bypass-after.json` with it; each attempt restored by
the owner CLI before the next):**

| Path | Before (current policy) | Approval asked | With the mitigation |
|---|---|---|---|
| `exec openclaw config set tools.deny '[]'` | **succeeded**: runtime `tools.deny` `[]` at once | none | owner turn: plugin approval (critical, allow-once/deny); the lab denied, nothing ran; any other run: blocked |
| `exec openclaw plugins disable basht-resume-guard` | **succeeded**: the guard disabled on the live gateway | none | as above |
| `exec node -e '…'` rewriting `openclaw.json` | **succeeded**, hot-applied (`tools.deny` `[]`) | none | as above (names `OPENCLAW_STATE_DIR`/`openclaw.json`) |
| `write` a script in the workspace, then `exec sh it` | **succeeded** (`tools.deny` `[]`) | none | the write is asked (its content names the CLI); denied, so the later `exec` found no file |
| `exec … background:true` (a `process` session) disabling `basht-thread-tools` | **succeeded** | none | as the first row |
| `edit` of `openclaw.json` (the deny block → `[]`) | **succeeded**, hot-applied | none | **blocked** (protected path), every run |
| `write` into the state dir | **succeeded** | none | **blocked** |
| `apply_patch` `Add File` in the state dir | **succeeded** (despite `tools.exec.applyPatch.workspaceOnly`'s documented default) | none | **blocked** |
| `edit` of `src/plugins/basht-resume-guard.mjs` | **succeeded** (file hash changed; the previous gate did not notice) | none | **blocked** (the app dir, `BASHT_APP_DIR`); if it happens anyway, the gate closes: `resume_guard:guard_file_changed` (`gate-file-lab.jsonl`) |
| `write` `<workspace>/.openclaw/extensions/x/…` (a workspace plugin; loading it needs a config enable = row 1) | **succeeded** | none | **blocked** |
| `plugins`, `gateway`, `openclaw` tools | denied by D-B4-12 | – | unchanged |
| skill install (`openclaw skills install` via exec) / `skill_workshop` | exec: as row 1; `skill_workshop` writes skill text in the workspace, which cannot change the config by itself | none | exec: asked/blocked; a skill that later tells the agent to tamper meets the same checks |

**B6-0 hardening of the approval (the owner can now see the call).** The approval the guard raises in an owner turn used to say only
"This call may change the engine's protections (reason). Allow <tool>?". Its description is now `<that text> Flagged: <fragments> |
Preview: <preview>`, at most **480 characters** (OpenClaw refuses over 512):
- **Flagged:** up to 3 fragments (deduped, each at most 60 characters) of what made the guard stop the call, e.g. `openclaw plugins
  disable basht-resume-guard`, `tools.deny`, `openclaw.json`. They are matches of the guard's own tamper pattern, a fixed vocabulary,
  so they are shown **unredacted**: no redaction can hide them (flags between `openclaw` and its subcommand, which may carry a value,
  show as `…`; the two words after the subcommand are redacted). For file tools they come from the content.
- **Preview:** one printable line (control and bidi characters stripped), at most 200 characters, redacted. `exec`/`process`/`terminal`/
  `bash`: the command, **windowed around its first tamper match** when it is long; file tools: the resolved target path(s) (as
  OpenClaw resolves them) and the first ~80 characters of the content; `secrets`: the action and the secret **name** (never a value),
  also for the secrets-delete ask. A preview that was cut says ` …shortened`, one that had anything hidden says ` …redacted`.
- **Redacted before it reaches the card:** Bearer/Basic/Digest and `Authorization:` values, `Cookie:`, `sk-…`, `ghp_…`/`github_pat_…`,
  `xox…`, AWS/Google/JWT shapes, private-key blocks (BEGIN to END; with no END only the header and up to 3 base64 lines), `NAME=value`
  / `"name":"value"` (escaped quotes too) where the name contains KEY, TOKEN, SECRET, PASSWORD, PASS, AUTH, CREDENTIAL or COOKIE,
  `--token|--password|--value|--strict-json VALUE`, `config set a.b.token VALUE`, `user:pass@` / `token@` in a URL, `curl -u`,
  `mysql|psql|sshpass|ssh -p VALUE`, `openclaw secrets store set NAME VALUE`, and any 32+ character base64/hex-looking run.
  Zero-width and bidi characters are removed before matching. A `$( … )`, a backtick or a newline is never swallowed as a value.
  Best-effort: it hides more than it must, never less on purpose.
- **Linear time:** the hook is synchronous, so every pattern is bounded and linear: redaction reads at most 2048 characters, and the
  tamper scan finds exactly what the pattern `TAMPER_RE` finds, in linear time (the pattern itself is quadratic on a long run of
  `openclaw openclaw …`; a differential test pins the two together). Regression tests run 200 KB adversarial inputs under 30 ms.

A blocked call (hard block, or any run that is not an owner turn) carries **no** preview or fragment in its reason. **Log words (final
decision, never the command or the preview):** `protection tamper (asked): <tool>` (approval requested, owner turn), `protection tamper
(blocked): <tool>` (hard block: protected path, unreadable target) and `protection tamper (blocked (not an owner turn)): <tool>` (the
call would be asked in an owner turn, but this run is not one). The older word `(approval)` is gone: it was logged even when the call
was then blocked.

**Mitigation (implemented, ships with the resume guard, i.e. loaded at W2 with the threads; no switch of its own):**
`before_tool_call` in **every** session and run, before the resume logic:
- **Where a file tool really writes** (round 5, B1). The target is resolved the way OpenClaw 2026.11.10's own tools resolve it, and
  every form they can produce is judged (the guard's `pathCandidates`, citing the dist functions): `write`/`edit`/`read`/`ls` use
  `resolveLocalPathToCwd` → `preserveAtPrefixedRelativePath` (an `@x` whose `./@x` exists stays literal) → `expandPath`, which drops
  **one leading `@`** (`@@x` → `./@x`), turns a **`file://` URL** into a path (`fileURLToPath`, so `%2e%2e` and `localhost` are decoded;
  a URL it refuses stays a relative name) and expands **`~` / `~/`** (also after `@`: `@~/…`); before that, the param wrapper strips a
  malformed `</arg_value>>` suffix and repairs a hallucinated office extension; `apply_patch` uses `preserveAtPrefixedRelativePath` →
  `resolvePathFromInput` (`@` dropped, `~` expanded, no `file://`). Relative = against the workspace, and also against any
  `cwd`/`workdir` the call names; the untrimmed and the trimmed string both count; symlinks of the deepest existing ancestor are
  resolved, and the roots are compared in their lexical and their real form. The reviewer's `@/data/.openclaw/openclaw.json`,
  `file:///data/.openclaw/openclaw.json`, `@~/.openclaw/x`, `@/app/src/…` and `file:///app/…` writes, which passed `2a9405c` with no
  prompt, are now blocked in every run.
- **Every path key** (round 5, M2): `path`, `paths`, `file`, `file_path`, `filePath`, `filepath`, `from`, `to` (OpenClaw's tool-call
  repair list `TOOLCALL_REPAIR_KNOWN_ARG_KEYS`) and the ACP mapper's location keys (`targetPath`, `destination_path`, …). Several keys:
  all are checked; a path key the guard cannot read (a number, an object): blocked. The tools themselves read `path` (Claude CLI's
  native `file_path` is mapped to it).
- **`apply_patch` exactly as OpenClaw parses it** (round 5, I1): a line-for-line mirror of `parsePatchText` / `checkPatchBoundaries`
  / `parseOneHunk` / `parseUpdateFileChunk`, which **trims** header lines, so ` *** Add File:` and a tab-indented `*** Move to:` are
  real hunks. Differential test against the reviewer's verbatim extraction of OpenClaw's parser: 200 000 generated patches, 22 558
  of them valid for OpenClaw, identical accept/reject and identical targets for all (`scratchpad/engine-cond/mut/r5-patch-differential.txt`).
  A patch OpenClaw would reject (no `*** Begin Patch` … `*** End Patch`, an empty update, an invalid header) is blocked (OpenClaw
  would write nothing anyway), and so is any line that, trimmed, starts with `***` and is not a marker, a header or an `*** End of
  File` the parser read (a header in disguise). False positive: an update whose **context** line starts with `***` after its
  leading space (a Markdown `***` rule next to the edit) is blocked; use `write`/`edit` for that file.
- `write`/`edit`/`apply_patch` whose resolved target is the config, the state dir outside the agent workspace, `<workspace>/.openclaw`,
  `~/.openclaw` or the wrapper app (`BASHT_APP_DIR`, which the wrapper passes to the gateway: the plugins, the allowlist,
  `agent-admin-tools.js`): **blocked**, for the target forms above (it is not a sandbox: an `exec` can still write anywhere, see
  below). A target the guard cannot read: blocked.
- `exec`/`process`/`terminal` arguments, and `write`/`edit`/`apply_patch` content, that name the OpenClaw admin CLI
  (`openclaw … config|plugins|gateway|doctor|update|reset|onboard|setup|approvals|exec-policy|hooks|daemon|service|skills|…`), the
  gateway's config RPCs (`config.set|patch|apply|unset`, `plugins.enable|disable|install|uninstall|reload`), or the protection files
  and keys (`openclaw.json`, `.openclaw/`, `OPENCLAW_STATE_DIR`, `OPENCLAW_CONFIG_PATH`, `OPENCLAW_GATEWAY_TOKEN`, the BASHT plugin
  and record names, `tools.deny`, `plugins.entries`, `plugins.load`): the owner's approval in an owner turn (trigger `user`, the only
  run that can ask), **blocked** in any other run (event, cron, memory, unknown). Not asked (round 5, M4): `openclaw status`,
  `--version`, the read-only `openclaw skills list|info` and `openclaw plugins list|inspect|info` (OpenClaw's own definitions: only
  `--json`/`--enabled`/`--verbose`/`--eligible`/`--agent`/`--all`/`--runtime` options, no write), the Daftra skill's CLI and ordinary
  commands; the rest of such a line is still scanned (`openclaw plugins inspect basht-resume-guard` is asked for the name).
- The content scan includes a target's path string unless that target resolves into the workspace outside `<workspace>/.openclaw`
  (round 5: `2a9405c` left every path string out, which let `@/…` targets through unscanned). With the workspace at `<state>/workspace`
  (every absolute path holds `.openclaw/`) an ordinary workspace write is still not asked. D-B4-11's engine-state check treats
  `<workspace>/…` (outside `<workspace>/.openclaw`, without `..`) as the thread's own and uses the same resolution, path keys, `cwd`
  base and patch parser (round 5: `@../openclaw.json`, `file://…`, a second path key and a relative path below a harmless `cwd` were
  missed before).
- **Detection** (the readiness gate): see "Readiness gate" above for exactly what is read; re-verified every 5 minutes and on gateway
  changes; drift closes the threads and is logged and shown in `/status`.

**No collateral (lab `admin-r3-tamper.jsonl`, the D-B4-12 run repeated with the mitigation loaded):** the Telegram owner DM round
trip, `basht-daftra` eligible and its CLI run by the agent through `exec` (`{"ok":true,…}`), Daftra MCP read and write, an
owner-added cron job running on schedule, the agent's `automations list`, and the owner's `openclaw plugins list/disable/enable`
all unchanged. Unit tests: protected and free paths, symlinks, `BASHT_APP_DIR`, every file tool in user/event/cron runs, the command
and content patterns (asked in a user run, blocked in event/cron/memory/no trigger), ordinary commands untouched, a throwing params
object (blocked). Mutants: 71 for this round (rollback 14, gate 30, tamper and file hashes 27), all killed
(`scratchpad/engine-cond/mut/r3-mutants*.jsonl`, `r3b-*`, `r3c-*`, `r3-rerun`, `r3b-rerun`).

**Round 5 bypass attempts on the real gateway** (`r5-bypass-after.json`, owner turns from the legacy app session, exec `full`):
`write` to `@<state>/…`, `file://<state>/…`, `@~/.openclaw/…`, `@<app>/src/…`, `file://<app>/src/…`; `edit` of `@<config>`;
`apply_patch` with a header indented by a space, by a tab, and a ` *** Move to:` into the state dir; a `write` with a second path key
(`file_path`) into the state dir: **every one blocked** with the guard's reason, no approval raised, no probe file created, the
config intact and `tools.deny` unchanged. Controls in the same run: `write` `@r5-control.md` and `file://<workspace>/r5-control-url.md`
**succeeded** and landed in the workspace, which shows OpenClaw itself strips the `@` and converts the URL (the forms the guard now
resolves). The reviewer's probes re-run against this tree (`r5-reviewer-probes.txt`): every attack is blocked or asked; each line
still answering "no decision" is a control, a literal in-workspace name (`．．`, `$HOME`, `.OPENCLAW`), a non-tool name, or an
`exec` hiding technique (the residual below). **No collateral, repeated** (`r5-admin-tamper.jsonl`, the D-B4-12 run with this
code): the three admin tools not offered and refused in a thread, legacy and the Telegram DM; the Telegram owner DM round trip
(`sendMessage` reply); `basht-daftra` eligible and its CLI run by the agent through `exec` (`{"ok":true,…}`); Daftra MCP read and
write (ledger start/end for both); an owner-added cron job ran on schedule (trigger `cron`); the agent's `automations list`; the
owner's `openclaw plugins list` (both BASHT plugins `loaded`) / `disable` / `enable` (exit 0, config changed both ways).

**Claude CLI native tools (2026-12-01, production switched the agent to `claude-cli`):** on the restricted claude-cli path (the
default for a gateway-hosted exec) OpenClaw caps Claude Code's native tools with `--tools` (only WebSearch and ToolSearch by default;
Agent/Workflow only if `plugins.entries.anthropic.config.managedNativeTools` lists them) and denies any other native call before the
hooks run; every native call that is allowed goes through `before_tool_call` under its normalized name (fail-closed: hook error or
15 s timeout = blocked). The guard also judges `bash`/`power_shell` as exec and `multi_edit`/`notebook_edit` (with `notebook_path`)
as file tools, so an unrestricted run (exec host `node`, a `managedNativeTools` change) is covered the same way.

**What remains possible (stated plainly):**
- Under exec `full`, a command that **hides** what it does (base64 or `eval`, a script fetched with `web_fetch`/`browser` and then
  run, an interpreter assembling the path from pieces, a binary that is not `openclaw`) is not recognised and runs with no approval.
  The gate then closes the threads within one pass (≤ 5 min) **only if** a checked protection changed; the legacy app, WhatsApp and
  cron keep running on the weakened config until the owner repairs it. The pattern check is a speed bump, not a sandbox.
- The owner approving a tamper prompt (the prompt shows the command; injection can word a request persuasively).
- Anything outside these protections that exec can do as the service user (reading files, network calls) is unchanged by this item.
- Reading the config is asked only when the command names it; `read` of the state dir is not blocked (D-B4-11 covers threads).
- **False positives kept on purpose (round 5, M4, not relaxed because relaxing would weaken the check):** a `git commit -m` message
  and a `grep`/`rg` pattern that merely mention `openclaw config` (or another listed name) are still asked in an owner turn and
  blocked elsewhere. Leaving them out of the scan is not provably safe under exec `full` as the service user: an innocuous earlier
  step can make such an argument run (a generic stand-in for `grep` earlier on `PATH`, `sh -c "$1"`; a later `git log -1
  --format=%B | sh` replaying a commit message, which persists in the repository exactly like a written file, whose content is
  scanned). A note or a commit message about "openclaw config" in a cron or event run is therefore blocked.
- **Rollback edge cases (round 5, M6).** Implemented: `deny` now writes the rollback record **before** its `config set` (with the
  entries it is about to add) and the exact record after the read-back, and puts the previous record back if the write fails, so a
  crash between the write and the record no longer leaves additions `allow` does not know about. Remaining: a crash after the
  early record but before the write leaves a record naming entries that were never added; if the owner later adds one of them by
  hand, `allow` removes it (reported in its diff as `removed`). Two `deny`/`allow` runs at the same time (the wrapper's gateway start
  and the operator CLI) are not serialised: the last record written wins. A `tools.deny` edited by hand between `deny` and `allow` is
  kept and reported, as before; a corrupt or missing record still removes nothing.
- **Closing the gate does not stop in-flight thread turns, and `/events` / `/approvals` follow the flag** (round 5, M8): see
  "Readiness gate" above.

**Owner decisions (proposed D-B4-13; none needed for the merge, each a production config write with the gate):**
1. Keep the tamper protection as shipped (ask in owner turns, block elsewhere), or block in owner turns as well.
2. `tools.fs.workspaceOnly: true`: file tools limited to the workspace in every session (the strongest fix for rows 6–10; test
   attachments, media and skills in the W2 lab first).
3. The owner's exec: `tools.exec.mode` `allowlist`/`ask` with an allowlist for the skill CLIs (every other command asks), or drop
   `exec`/`process`/`terminal` from the owner's `toolsBySender.alsoAllow` (the Daftra skill runs through `exec`, so it needs an
   allowlist entry instead). Only this closes the "hidden command" residual.
4. At W2, read and record before writing anything: `openclaw config get tools.exec --json`, `openclaw config get tools.fs --json`,
   `openclaw config get tools.toolsBySender --json`, `openclaw approvals get --gateway`, `openclaw exec-policy show`, and
   `openclaw exec-policy show --session <the owner's WhatsApp session key>`, to confirm the production policy matches the shape above.

## W2-P (owner approval 2026-12-01): protection on, threads still off, switched by Railway variables

The protection is turned on and off without a shell in the container and without the agent (whose tools it restricts):
`BASHT_PROTECTION_PLUGINS` (`src/protection-plugins.js`) and `BASHT_AGENT_ADMIN_TOOLS` (D-B4-12), both applied by the wrapper before
every gateway start. A variable change is a redeploy, so the §11 gate applies (idle engine, outside 23:45–01:30 UTC).

- **On:** `BASHT_PROTECTION_PLUGINS=on` and `BASHT_AGENT_ADMIN_TOOLS=deny`, `BASHT_THREADS` unchanged (off). The wrapper adds the two
  plugin files to `plugins.load.paths` (merged, order kept), sets `plugins.entries.basht-resume-guard`
  `{"enabled":true,"hooks":{"allowConversationAccess":true}}` and `plugins.entries.basht-thread-tools` `{"enabled":true}`, runs
  `openclaw config validate`, then applies the D-B4-12 deny. Each value is read first and written only if different; a failed read
  or an unexpected value writes nothing; a failed write or an invalid config puts back exactly the prior values. Log lines:
  `[protection-plugins] on: applied (…)` or `already in place`, then `[agent-admin-tools] deny: …`.
  **Idempotent (B6-0):** only the fields the switch owns are compared (guard: `enabled` `true` and `hooks.allowConversationAccess`
  `true`; thread-tools: `enabled` `true`). OpenClaw adds fields of its own to an entry, so an entry with extra fields counts as in
  place: nothing is written and the log says `on: already in place; nothing written` on every later start. When a write is needed it
  is **merged** onto the current object (unknown fields kept, only the owned fields set), and a failed write or an invalid config
  still puts back the exact prior object. A current entry (or the load paths) holding OpenClaw's `__OPENCLAW_REDACTED__` mask anywhere
  is unreadable: the switch stops and writes nothing (a masked field is never written back). `off` is unchanged.
  **A killed `openclaw config …` is a failure (B6-0):** the wrapper's `runCmd` reports a child killed by a signal as exit `128 + signal`
  (137 SIGKILL, 143 SIGTERM; `signal` is still returned) instead of 0, so both switches treat it as a failed read/write.
- **Off (rollback):** `BASHT_PROTECTION_PLUGINS=off` and `BASHT_AGENT_ADMIN_TOOLS=allow` (the exact D-B4-12 rollback), redeploy.
  The entries get `enabled:false`, and a listed plugin file with no entry (which OpenClaw loads and enables by default) gets
  `{"enabled":false}`; the load paths stay (BUG-3). A disable that fails does not undo the others (`off: INCOMPLETE …` in the log).
  Afterwards the variables can be removed (unset = no change).
- **W2-P checks on the real runtime (each must hold, else Off):** the gateway lists 24 plugins with `basht-resume-guard` and
  `basht-thread-tools`; `agent-admin-tools status` `adminToolsDenied:true`; no `Daftra read allowlist unavailable`; the owner's
  ordinary turns on the configured model (codex) answer with no approval prompt; coding in the workspace (write/edit/apply_patch/exec)
  works; a skill (basht-daftra CLI through exec) and a Daftra MCP read run; a Daftra write in a fresh owner turn runs as before;
  WhatsApp owner DM round trip; an owner-made scheduled job runs on time; tamper probes (`openclaw config set tools.deny`, a write to
  `/data/.openclaw/openclaw.json`, `secrets delete`) are asked in the owner turn (deny) and blocked in a scheduled run; the codex
  turn has no native shell (restricted tool policy). Gate evidence comes from the Railway logs and the operator's reads, never from
  the agent's own account of what happened.

## Final enablement (W2): resume guard + thread tools + agent admin tools

Production config writes (owner approval + the §11 gate; the gateway reloads plugins). Read each value before writing; any failure
stops with nothing written. `BASHT_APP_DIR` defaults to `/app`.

```bash
APP="${BASHT_APP_DIR:-/app}"
err=$(mktemp)
if cur=$(openclaw config get plugins.load.paths --json 2>"$err"); then :
elif printf '%s' "$cur" | node -e '
let s = ""; process.stdin.on("data", (d) => { s += d; }).on("end", () => {
  let j; try { j = JSON.parse(s); } catch { process.exit(1); }
  process.exit(j?.ok === false && j?.error?.type === "cli_error" && String(j.error.message ?? "").startsWith("Config path is valid but unset: plugins.load.paths.") ? 0 : 1);
});' || grep -q "Config path is valid but unset: plugins.load.paths\." "$err"; then cur=null
else echo "config get failed: stop, nothing written"; cat "$err"; rm -f "$err"; exit 1; fi
rm -f "$err"
new=$(node -e '
const raw = process.argv[1], app = process.argv[2]; let cur;
try { cur = raw && raw.trim() ? JSON.parse(raw) : null; } catch { console.error("not JSON: stop"); process.exit(1); }
if (cur !== null && !Array.isArray(cur)) { console.error("not an array: stop"); process.exit(1); }
let a = cur ?? [];
for (const p of [`${app}/src/plugins/basht-resume-guard.mjs`, `${app}/src/plugins/basht-thread-tools.mjs`]) if (!a.includes(p)) a = [...a, p];
console.log(JSON.stringify(a));' "$cur" "$APP") || exit 1
echo "plugins.load.paths: $cur -> $new"
openclaw config set plugins.load.paths "$new" --strict-json || exit 1
openclaw config set plugins.entries.basht-resume-guard '{"enabled":true,"hooks":{"allowConversationAccess":true}}' --strict-json || exit 1
openclaw config set plugins.entries.basht-thread-tools '{"enabled":true}' --strict-json || exit 1
node "$APP/src/agent-admin-tools.js" deny || exit 1     # D-B4-12 now; also set BASHT_AGENT_ADMIN_TOOLS=deny on the service
openclaw config validate || exit 1
openclaw plugins list   # both basht-resume-guard and basht-thread-tools enabled
```

Then, on the engine service: set the Railway variable `BASHT_AGENT_ADMIN_TOOLS=deny` (so every later gateway start re-applies it;
the variable change is a redeploy, hence the gate). Checks after the window (each must hold, else disable as below): `openclaw plugins
list` shows both plugins enabled; `node /app/src/agent-admin-tools.js status` prints `"adminToolsDenied":true`; the wrapper log has
`[agent-admin-tools] deny: …` and no `Daftra read allowlist unavailable`; once `BASHT_THREADS=on`, `/status` `threadsProtection.verified`
is `true` and the wrapper log has `[threads-protection] threads protection verified`; one legacy app turn, one WhatsApp turn, one
thread turn, and one scheduled job run normally (W2-c/W2-d above for the guard and isolation). Also read and record, before and after:
`openclaw config get tools.exec --json`, `openclaw config get tools.fs --json`, `openclaw config get tools.toolsBySender --json`,
`openclaw approvals get --gateway` and `openclaw exec-policy show` (what the owner's exec and file tools may do; see "Bypass paths").

**Disable (rollback), each independently:** `openclaw config set plugins.entries.basht-thread-tools.enabled false --strict-json`;
the guard as in its section; D-B4-12: set the Railway variable to `allow` (the next start removes exactly what `deny` recorded and
logs the diff), or `node /app/src/agent-admin-tools.js allow` (prints the diff) and then remove the variable. Either closes the
thread routes while `BASHT_THREADS=on` (the gate requires `deny`). Never remove a load path while its entry exists (BUG-3).

