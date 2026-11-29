# BASHT independent conversations: engine flags, release gate, rollback (P2-B4-1)

This is the operator document for batch 4 on the engine (this repo). The contract itself (routes, codes, keys) is in
`docs/BASHT_APP_BRIDGE.md` ("B4: independent conversations"). Nothing here was run against production; the owner approved
development only. **Merge, deploy, enabling the flag and any production config write each need the owner's own approval.**

## Flags and what they switch

| Switch | Where | Default | Effect |
|---|---|---|---|
| `BASHT_THREADS=on` | engine (Railway variable of this service) | **unset = off** | Exactly `on` turns on: the write link (a second loopback WebSocket), `/app/v1/threads/*`, the capability ids `sessions.multi.v1`, `send.ws.v1`, `events.thread.v1` and `threads` in `/status`, `thread` on approvals/events, the global one-run cap on legacy `/send` (plus `busyThread`), the typed `archived` errorCode on legacy runs, `writeLinkProfile` and `threads` in `/status`. Any other value is off |
| `BASHT_THREADS` | API (`app/config.py`, P2-B4-2) | off | The API's own switch; the app also needs `sessions.multi.v1` and `send.ws.v1` in the engine's `/status` |
| D-B4-9 plugin | gateway config `plugins.load.paths` + `plugins.entries` | **not loaded** | See "D-B4-9 plugin" below |
| D-B4-11 plugin | gateway config `plugins.load.paths` + `plugins.entries` | **not loaded** | Approved 2026-11-29; loaded at the final enablement (below) |
| `BASHT_AGENT_ADMIN_TOOLS` | engine (Railway variable) | **unset = no change** | D-B4-12, approved 2026-11-29: `deny` makes the wrapper add `gateway`, `openclaw`, `plugins` to `tools.deny` before every gateway start (`allow` removes exactly those); see "D-B4-12" below |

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
2. Check: `/status` `features` has the three ids, `writeLinkProfile` is the decided profile and `threads.writeLink` is `"up"`;
   one legacy app turn; one WhatsApp turn. While the D-B4-9 guard is required: `threads.resumeGuard.configured` is `true` **and**
   `openclaw plugins list` shows it enabled (its absence after any deploy is an incident: turn `BASHT_THREADS` off).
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
- **Not in the catalog (residual, owner acceptance):** `exec`/`process`/`terminal` input (governed by the exec approval policy, not by
  this guard), file writes (`write`/`edit`/`apply_patch`), `browser`, `web_fetch`, `secrets`, `skill_library`/`skill_workshop`,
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

**Production verification before W2 (each with owner approval; W2-b and W2-c in a gated restart window):**
- **W2-a** (read-only): `openclaw plugins inspect basht-resume-guard` lists `before_agent_run` and `before_tool_call`; the image has the
  allowlist (`2026-11-29 463`).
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
without approval; a path that reaches the store through a symlink the plugin cannot see is not caught (the check is lexical).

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
read-only actions of these three go too. `automations`, `message`, channel tools, skills, MCP tools and `exec` are not touched.
Direct human administration is unaffected: the operator's `openclaw plugins …`, `openclaw config …`, `openclaw cron …`, the setup
wizard and the deployment procedure do not go through agent tools.

**Switch:** `BASHT_AGENT_ADMIN_TOOLS`, applied by the wrapper before every gateway start (next to the persona defaults). Unset (the
default) or any other value: **no change** (a merge or deploy changes nothing). `deny`: the three are merged into `tools.deny`
(other entries kept; idempotent; read back and logged `[agent-admin-tools] deny: applied|already in place`). `allow`: exactly
those three are removed (an emptied list is unset). If the current value cannot be read as "unset" or a JSON array of strings,
nothing is written. The change hot-applies (`Change will apply without restarting the gateway.`). Operator CLI, the same logic:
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

**Residual:** an agent with `exec` (or a file-write tool) could still run `openclaw config …` or edit `openclaw.json`; that is governed
by the exec approval policy and, in threads, by D-B4-11's state-dir rule, not by `tools.deny`. Owner turns lose the agent-side
`gateway restart`/`update.run` and the `plugins list/inspect` reads; restarts and updates stay with the operator/deploy path.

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
`[agent-admin-tools] deny: …` and no `Daftra read allowlist unavailable`; one legacy app turn, one WhatsApp turn, one thread turn, and
one scheduled job run normally (W2-c/W2-d above for the guard and isolation).

**Disable (rollback), each independently:** `openclaw config set plugins.entries.basht-thread-tools.enabled false --strict-json`;
the guard as in its section; D-B4-12: `node /app/src/agent-admin-tools.js allow` and remove the Railway variable (or set it to
`allow`). Never remove a load path while its entry exists (BUG-3).

