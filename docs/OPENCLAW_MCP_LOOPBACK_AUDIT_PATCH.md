# BASHT — audit-ledger rows for tool calls served by the Gateway's loopback MCP bridge

Status: ready for review. **Not deployed.** Validated only in a local lab (real OpenClaw 2026.11.10 gateway, a *fake*
`claude` process speaking Claude Code's stream-json control protocol, no Anthropic traffic, no production system touched).
Read §6 (what the lab could not reproduce) before relying on it.

## 1. Problem

Production `claude-cli` agents reach OpenClaw tools (including the BASHT broker tools `broker__*`) through the Gateway's
loopback MCP bridge (`dist/mcp-http.handlers-CeDtOf69.mjs`, method `tools/call`):

1. the bridge mints its own call id `mcp-<uuid>`;
2. it runs the `before_tool_call` plugin hooks with that id — the `basht-hq` plugin signs its broker attestation with exactly
   that raw id (plus agentId / runId / sessionKey from the host hook context);
3. it calls `tool.execute(id, …)` directly.

Unlike the embedded runtime's tool wrapper (`agent-tools.before-tool-call.wrapper`), the bridge emits **no**
`tool.execution.*` diagnostic event, so the audit recorder writes no `tool_action` row for the bridge id. The broker's audit
correlator (`createAuditCorrelator`, `broker/hq/lib/hq-attestation.mjs`) requires a live `started` row for the attested
agent + run + call id + tool, finds none, and refuses every bridged broker call with `AUDIT_NO_TOOL_CALL`.

The ledger *does* contain rows for these runs, but they are written by the cli-runner from Claude's own stream, under
Claude's `toolu_…` id and the tool name `mcp__openclaw__<tool>`. They can never match what the plugin attests.

## 2. Fix — `patches/openclaw-mcp-loopback-audit.mjs`

Additive, behaviour-preserving, build-time, version-pinned (same pattern as `openclaw-memory-flush-owner.mjs`). Four exact
edits to `dist/mcp-http.handlers-*.mjs`:

| # | Edit | Anchor (exact upstream substring, must occur once) |
|---|---|---|
| 1 | `import{<alias> as bashtMcpAuditEmitDiagnostic}from"./diagnostic-events-….mjs"` | `import crypto from"node:crypto";import{ContentBlockSchema}from"@modelcontextprotocol/core";` |
| 2 | create the per-call audit state; call `bashtMcpAuditTerminal(bashtAudit,t)` first thing in `reportToolCallResult` | `const u=Date.now();let d=o;const reportToolCallResult=(t,n,r)=>{` |
| 3 | `bashtMcpAuditStart(bashtAudit)` immediately before `tool.execute` | `c(a);let u;try{const{authorizeToolCall:t}=e;` |
| 4 | the helper region `//#region basht-patch:mcp-loopback-tool-audit` | `export{handleMcpJsonRpc};` |

Behaviour:

* **started** — emitted after the `before_tool_call` hooks allowed the call, the client grant is still valid and the Gateway
  tool-policy assertion passed, immediately before `tool.execute`:
  `{type:"tool.execution.started", toolName:<bare name>, toolSource:"plugin", toolCallId:<bridge id>, runId, agentId, sessionKey, sessionId}`
  (identity from the **host** hook context, never from model arguments). Tool parameters and results are never put in the event.
* **one terminal event per call**, from the handler's single result funnel (`reportToolCallResult`):
  `completed` (+`durationMs`) · `error` (+`durationMs`, `errorCategory`, `terminalReason` = `failed` | `timed_out` | `cancelled`)
  · `blocked` (+`deniedReason`). Mapping reuses OpenClaw's own classification (`resolveToolExecutionErrorKind`,
  `resolveToolResultFailureKind`) because the handler already computed `outcome` with them.
* **a call blocked or failed before execution emits only its terminal event, never `started`** (before-hook block, grant
  revoked, policy assertion failure). The correlator can therefore never accept a call that did not run.
* **balanced by construction**: a terminal event for an executed call is emitted only if its `started` event was actually
  emitted, and at most once. The Gateway's active-tool tracker keys on `runId:toolCallId` and is cleared by
  completed/error/blocked, so no tool stays "active".
* **never changes tool behaviour**: every helper is wrapped in `try/catch`; an emit failure is swallowed.

The `emitTrustedDiagnosticEvent` import is resolved from the bundle at patch time: the handler already imports the
`agent-tools.before-tool-call.wrapper-*` chunk; that chunk imports `<alias> as emitTrustedDiagnosticEvent` from the
`diagnostic-events-*` chunk; the patch reads both, verifies the chunk defines and exports the function under that alias, and
refuses (never guesses) if the chain is missing or ambiguous.

Guards (build fails on any): OpenClaw version ≠ `2026.11.10`; `dist/mcp-http.handlers-*.mjs` does not match exactly one file or
is not the pinned `mcp-http.handlers-CeDtOf69.mjs`; original SHA-256 ≠ `f4a82edf…760a5b`; any anchor missing or duplicated;
a file carrying the marker that is not byte-identical to `patch(original)`. Re-running is a no-op (idempotent). OpenClaw's
`postinstall-content-inventory.json` entry is updated so update/integrity tooling stays consistent.

The `Dockerfile` applies it right after the memory-flush patch and greps the marker.

## 3. What the audit evidence looks like afterwards

For one bridged `broker__daftra_read` call of a `claude-cli` run the ledger holds (lab, real gateway):

| seq | action / status | tool | id (hashed) | written by |
|---|---|---|---|---|
| n | `tool.action.started` / started | `mcp__openclaw__broker__daftra_read` | `sha256(toolu_…)` | cli-runner (unchanged) |
| n+1 | `tool.action.started` / started | `broker__daftra_read` | `sha256(mcp-<uuid>)` | **this patch** |
| n+2 | `tool.action.finished` / succeeded | `broker__daftra_read` | `sha256(mcp-<uuid>)` | **this patch** |
| n+3 | `tool.action.finished` / succeeded | `mcp__openclaw__broker__daftra_read` | `sha256(toolu_…)` | cli-runner (unchanged) |

The patch adds the `mcp-` pair; nothing existing changes. Consumers that count tool actions per run will see two rows per
bridged call (the cli-runner's and the bridge's) — they are distinguishable by tool name and id.

## 4. Upgrade / retire procedure

* **Upgrading OpenClaw**: the build will fail on the version check. Re-validate against the new package (the `openclaw-upgrade-inspect`
  workflow can be extended to run this patch against the candidate), re-pin `OPENCLAW_VERSION`, `TARGET_FILE`, `ORIGINAL_SHA256`
  and the anchors, and re-run §5. If the new OpenClaw emits `tool.execution.*` events from the bridge itself, **retire** the patch
  instead — applying both would create duplicate rows.
* **Retiring**: delete the `COPY`/`RUN` lines in the `Dockerfile`, this document's patch file and its test. The patch only adds
  events; nothing persists in state that needs migrating. Broker correlation then needs another solution (see §1).
* **Doctor/verify an installed image**: `node patches/openclaw-mcp-loopback-audit.mjs <packageRoot>` is idempotent and reports
  `already applied` when the installed file is exactly the verified patched content.

## 5. Tests

Unit + real-dist integration (`node --test patches/*.test.mjs`; the integration block needs
`OPENCLAW_PACKAGE_ROOT=<…/node_modules/openclaw>`): anchors/reversibility/drift/double-application/invalid import spec, helper
semantics (started once, one terminal, blocked-before-start has no started, mapping of every outcome, orphan-terminal guard,
emit failures and hostile inputs never throw), glob exactly-one and pinned-name guards, import resolution (plain emitter vs
`…WithPrivateData`, missing/ambiguous chain), the **real patched handler** on the **real diagnostic event bus**
(completed / throws / ETIMEDOUT / failure result / blocked result / grant revoked / unavailable tool / 12 concurrent calls),
the **real active-tool tracker** (active while running, clean after every outcome), and idempotent re-apply + half-patched /
upstream-drift refusal on a scratch copy.

Lab (real patched gateway, fake claude, real `createAuditCorrelator` over the real `audit.activity.list`): see the report that
accompanies this branch — matrix items (1)–(10) with commands and raw evidence.

## 6. What the lab could not reproduce (read before trusting)

* The real `claude` binary and Anthropic traffic: a **fake claude** speaks the stream-json control protocol and reaches the
  gateway's loopback MCP endpoint exactly as the `--mcp-config` file prescribes. Real Claude Code behaviours (tool batching,
  MCP request timeouts, reconnects, `tool_use` ids) are modelled, not observed.
* Production's real broker, control plane, Daftra and Railway: a mock broker runs the **real** attestation verifier and the
  **real** `createAuditCorrelator`; the mock control plane binds hook sessions to tasks.
* Production load and audit-writer latency. In the lab the started row is **not** visible on the first read for ≈30% of calls
  (async audit writer; typically 50–100 ms later). The correlator's retry budget (6 × 150 ms) absorbed every case (76/76), but
  under production load the visibility lag may be larger; a refusal in that case is fail-closed (availability, not security).
  This lag is inherent to the ledger and independent of the patch (the native path has it too).
* A bridged tool that runs longer than the Gateway's stall thresholds: bridged calls now register as active tools with no
  liveness deadline (the native wrapper supplies one), so a bridged call running past the stuck-session threshold is classified
  `blocked_tool_call` like any tool without a deadline, and the recovery floor is 15 minutes. By reading the source, the
  cli-runner's own `toolu_` events already feed the same tracker for these runs, so this should not be a new exposure — but
  that is inferred from the code and was not exercised for long calls in the lab.
* Multi-process / multi-gateway setups, the production `gateway.tools.deny` list (exact plugin tool names in that list remove
  the tools from the MCP catalog entirely; the lab removed `broker__daftra_read`/`_status` from it to bridge them), and the real
  production `basht-hq` risk table (a non-main agent calling a tool the table does not classify is blocked as UNCLASSIFIED).
