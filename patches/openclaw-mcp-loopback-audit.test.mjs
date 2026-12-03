// Tests for the BASHT loopback-MCP audit patch (patches/openclaw-mcp-loopback-audit.mjs).
//   node --test patches/*.test.mjs
// Integration block (real OpenClaw 2026.11.10 dist) runs only when OPENCLAW_PACKAGE_ROOT points at an installed
// openclaw package, e.g. OPENCLAW_PACKAGE_ROOT=$RUNNER_TEMP/oc/node_modules/openclaw. It writes a throwaway copy of
// the patched module next to the original (removed afterwards) and never touches /data, Railway or any network.
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  ORIGINAL_SHA256,
  OPENCLAW_VERSION,
  PATCH_MARKER,
  TARGET_FILE,
  applyToPackage,
  findTarget,
  patchSource,
  readOriginalFromPatched,
  resolveDiagnosticImport,
  sha256,
} from "./openclaw-mcp-loopback-audit.mjs";

// Minimal stand-in that contains every anchor exactly once, in upstream order (the real bundle is minified).
const IMPORT_ANCHOR = `import crypto from"node:crypto";import{ContentBlockSchema}from"@modelcontextprotocol/core";`;
const STATE_ANCHOR = `const u=Date.now();let d=o;const reportToolCallResult=(t,n,r)=>{`;
const START_ANCHOR = `c(a);let u;try{const{authorizeToolCall:t}=e;`;
const EXPORT_ANCHOR = `export{handleMcpJsonRpc};`;
const SPEC = { chunk: "diagnostic-events-BjejgOn7.mjs", exportName: "s" };
const FIXTURE = [
  `import{l as isRecord}from"./record-coerce-BTbqdJ3-.mjs";`,
  `import{f as runBeforeToolCallHook}from"./agent-tools.before-tool-call.wrapper-_ru0L9-B.mjs";`,
  IMPORT_ANCHOR,
  `//!src/gateway/mcp-http.handlers.ts`,
  `async function handleMcpJsonRpc(e){case\`tools/call\`:{const l=\`mcp-\${crypto.randomUUID()}\`;${STATE_ANCHOR}runAgentHarnessAfterToolCallHook({}).catch(()=>{})};try{${START_ANCHOR}u=await s.execute(l,a,e.signal)}catch(t){}}}`,
  EXPORT_ANCHOR,
  ``,
].join("\n");

/** Load the injected helper in isolation with a stubbed emitter. */
function loadHelper(emit) {
  const patched = patchSource(FIXTURE, SPEC);
  const start = patched.indexOf(`//#region ${PATCH_MARKER}`);
  const body = patched.slice(start, patched.indexOf("//#endregion", start));
  // eslint-disable-next-line no-new-func
  return new Function("bashtMcpAuditEmitDiagnostic", `${body}\nreturn {create: bashtMcpAuditCreate, start: bashtMcpAuditStart, terminal: bashtMcpAuditTerminal};`)(emit);
}
const CTX = { agentId: "mizan", runId: "run-1", sessionKey: "agent:mizan:hook:hq:s1", sessionId: "sess-1", channelId: "ignored" };
const ID = "mcp-11111111-2222-3333-4444-555555555555";

test("patchSource: four exact additive edits, order and reversibility", () => {
  const patched = patchSource(FIXTURE, SPEC);
  assert.ok(patched.includes(PATCH_MARKER));
  assert.ok(patched.includes(`${IMPORT_ANCHOR}import{s as bashtMcpAuditEmitDiagnostic}from"./diagnostic-events-BjejgOn7.mjs";`));
  assert.ok(patched.includes("const bashtAudit=bashtMcpAuditCreate(i,l,e.hookContext);const reportToolCallResult=(t,n,r)=>{bashtMcpAuditTerminal(bashtAudit,t);"));
  assert.ok(patched.includes("c(a);bashtMcpAuditStart(bashtAudit);let u;try{"));
  assert.ok(patched.indexOf("bashtMcpAuditStart(bashtAudit)") < patched.indexOf("s.execute(l,a,e.signal)"), "started is emitted before tool.execute");
  assert.ok(patched.indexOf("c(a);") < patched.indexOf("bashtMcpAuditStart(bashtAudit)"), "started is emitted after the policy assertion");
  assert.ok(patched.endsWith(`${EXPORT_ANCHOR}\n`) && patched.includes("//#endregion\nexport{handleMcpJsonRpc};"), "export statement is intact");
  assert.equal(readOriginalFromPatched(patched, SPEC), FIXTURE);
});

test("patchSource: refuses drift (missing anchor, duplicated anchor, double application, bad import spec)", () => {
  assert.throws(() => patchSource(FIXTURE.replace("let d=o;", "let d=n;"), SPEC), /anchor not found \(call state \+ terminal funnel\)/);
  assert.throws(() => patchSource(FIXTURE.replace(START_ANCHOR, "c(a);let u;try{"), SPEC), /anchor not found \(start before execute\)/);
  assert.throws(() => patchSource(FIXTURE.replace(EXPORT_ANCHOR, ""), SPEC), /anchor not found \(export\)/);
  assert.throws(() => patchSource(FIXTURE.replace(IMPORT_ANCHOR, ""), SPEC), /anchor not found \(import\)/);
  assert.throws(() => patchSource(FIXTURE.replace(START_ANCHOR, START_ANCHOR + START_ANCHOR), SPEC), /anchor not unique \(start before execute\)/);
  assert.throws(() => patchSource(FIXTURE.replace(STATE_ANCHOR, STATE_ANCHOR + STATE_ANCHOR), SPEC), /anchor not unique \(call state/);
  assert.throws(() => patchSource(patchSource(FIXTURE, SPEC), SPEC), /already applied/);
  assert.throws(() => patchSource(FIXTURE, { chunk: "../evil.mjs", exportName: "s" }), /invalid diagnostic import spec/);
  assert.throws(() => patchSource(FIXTURE, { chunk: SPEC.chunk, exportName: "s;process.exit()" }), /invalid diagnostic import spec/);
  assert.throws(() => patchSource(FIXTURE), /invalid diagnostic import spec/);
});

test("helper: started carries the host identity and the bridge call id; completed follows exactly once", () => {
  const events = [];
  const h = loadHelper((e) => events.push(e));
  const a = h.create("broker__daftra_read", ID, CTX);
  h.start(a);
  h.start(a);
  h.terminal(a, { outcome: "completed", result: {} });
  h.terminal(a, { outcome: "completed", result: {} });
  assert.deepEqual(events.map((e) => e.type), ["tool.execution.started", "tool.execution.completed"], "one started, one terminal, repeats are ignored");
  assert.deepEqual(events[0], { type: "tool.execution.started", runId: "run-1", sessionKey: "agent:mizan:hook:hq:s1", sessionId: "sess-1", agentId: "mizan", toolName: "broker__daftra_read", toolSource: "plugin", toolCallId: ID });
  assert.equal(events[1].toolCallId, ID);
  assert.ok(Number.isFinite(events[1].durationMs) && events[1].durationMs >= 0);
  assert.ok(!("channelId" in events[0]), "no extra context is copied");
});

test("helper: blocked before start emits ONLY a blocked event (never a started row)", () => {
  const events = [];
  const h = loadHelper((e) => events.push(e));
  const a = h.create("t", ID, CTX);
  h.terminal(a, { outcome: "blocked", deniedReason: "plugin-before-tool-call" });
  h.terminal(a, { outcome: "completed" });
  assert.deepEqual(events.map((e) => e.type), ["tool.execution.blocked"]);
  assert.equal(events[0].deniedReason, "plugin-before-tool-call");
  assert.equal(events[0].reason, "plugin-before-tool-call");
  const b = h.create("t", ID, CTX);
  h.terminal(b, { outcome: "blocked" });
  assert.equal(events.at(-1).deniedReason, "plugin-before-tool-call", "default denied reason");
  const c = h.create("t", ID, CTX);
  h.terminal(c, { outcome: "blocked", deniedReason: "client-grant-revoked" });
  assert.equal(events.at(-1).deniedReason, "client-grant-revoked");
});

test("helper: terminal mapping after start (completed / blocked by result / failed / timed_out / cancelled / unknown)", () => {
  const run = (report) => {
    const events = [];
    const h = loadHelper((e) => events.push(e));
    const a = h.create("t", ID, CTX);
    h.start(a);
    h.terminal(a, report);
    assert.equal(events.length, 2);
    return events[1];
  };
  assert.equal(run({ outcome: "completed" }).type, "tool.execution.completed");
  const blocked = run({ outcome: "blocked", deniedReason: "tool_result_blocked" });
  assert.deepEqual([blocked.type, blocked.deniedReason], ["tool.execution.blocked", "tool_result_blocked"]);
  const failedResult = run({ outcome: "failed", result: { details: { status: "error" } } });
  assert.deepEqual([failedResult.type, failedResult.terminalReason, failedResult.errorCategory], ["tool.execution.error", "failed", "tool_result_error"]);
  const thrown = run({ outcome: "failed", result: new Error("x") });
  assert.deepEqual([thrown.terminalReason, thrown.errorCategory], ["failed", "Error"]);
  assert.equal(run({ outcome: "failed", result: new TypeError("x") }).errorCategory, "TypeError");
  const timedOut = run({ outcome: "timed_out", result: new Error("x") });
  assert.deepEqual([timedOut.terminalReason, timedOut.errorCategory], ["timed_out", "Error"]);
  for (const outcome of ["cancelled", "unknown"]) {
    const e = run({ outcome, result: new Error("aborted") });
    assert.deepEqual([e.terminalReason, e.errorCategory], ["cancelled", "aborted"], outcome);
  }
  assert.equal(run({ outcome: "something-new" }).terminalReason, "failed", "unrecognised outcomes are errors, never successes");
  assert.equal(run(undefined).type, "tool.execution.error", "missing report is an error, never a success");
});

test("helper: a failure BEFORE execution emits one error event without a started row", () => {
  const events = [];
  const h = loadHelper((e) => events.push(e));
  const a = h.create("t", ID, CTX);
  h.terminal(a, { outcome: "failed" });
  assert.deepEqual(events.map((e) => [e.type, e.terminalReason, e.errorCategory]), [["tool.execution.error", "failed", "before_tool_call"]]);
});

test("helper: if 'started' could not be emitted, no orphan terminal is emitted either (balanced by construction)", () => {
  const events = [];
  let failNext = true;
  const h = loadHelper((e) => { if (failNext && e.type === "tool.execution.started") { failNext = false; throw new Error("diagnostics down"); } events.push(e); });
  const a = h.create("t", ID, CTX);
  h.start(a);
  h.terminal(a, { outcome: "completed" });
  assert.deepEqual(events, []);
});

test("helper SAFETY: emit failures and hostile inputs never throw into the tool path", () => {
  const throwing = loadHelper(() => { throw new Error("boom"); });
  const a = throwing.create("t", ID, CTX);
  assert.doesNotThrow(() => { throwing.start(a); throwing.terminal(a, { outcome: "completed" }); });
  const events = [];
  const h = loadHelper((e) => events.push(e));
  for (const ctx of [undefined, null, 7, "x", {}, { runId: 5, agentId: {}, sessionKey: [] }]) {
    const x = h.create("t", ID, ctx);
    assert.doesNotThrow(() => { h.start(x); h.terminal(x, { outcome: "completed" }); });
  }
  for (const [name, id] of [[undefined, ID], ["", ID], ["  ", ID], ["t", undefined], ["t", ""], [{}, ID]]) {
    const before = events.length;
    const x = h.create(name, id, CTX);
    assert.doesNotThrow(() => { h.start(x); h.terminal(x, { outcome: "completed" }); });
    assert.equal(events.length, before, `no event without a tool name and call id (${String(name)}, ${String(id)})`);
  }
  assert.doesNotThrow(() => { h.start(undefined); h.terminal(undefined, undefined); });
  const ctxHostile = { get runId() { throw new Error("getter"); } };
  assert.doesNotThrow(() => { const x = h.create("t", ID, ctxHostile); h.start(x); h.terminal(x, { outcome: "completed" }); });
});

test("applyToPackage: refuses another OpenClaw version, an unexpected hash, zero or several handler chunks", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "basht-mcp-audit-"));
  try {
    fs.mkdirSync(path.join(dir, "dist"));
    fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ version: "2026.11.1" }));
    fs.writeFileSync(path.join(dir, TARGET_FILE), FIXTURE);
    assert.throws(() => applyToPackage(dir, { log: {} }), /expected openclaw 2026\.11\.10, found 2026\.11\.1/);
    fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ version: OPENCLAW_VERSION }));
    assert.throws(() => applyToPackage(dir, { log: {} }), /hash .* != expected/);
    assert.equal(fs.readFileSync(path.join(dir, TARGET_FILE), "utf8"), FIXTURE, "nothing written on refusal");
    fs.writeFileSync(path.join(dir, "dist", "mcp-http.handlers-Other123.mjs"), "x");
    assert.throws(() => findTarget(dir), /exactly one dist\/mcp-http\.handlers-\*\.mjs, found 2/);
    fs.rmSync(path.join(dir, "dist", "mcp-http.handlers-Other123.mjs"));
    fs.renameSync(path.join(dir, TARGET_FILE), path.join(dir, "dist", "mcp-http.handlers-Renamed99.mjs"));
    assert.throws(() => findTarget(dir), /is not the pinned/);
    fs.rmSync(path.join(dir, "dist", "mcp-http.handlers-Renamed99.mjs"));
    assert.throws(() => findTarget(dir), /exactly one dist\/mcp-http\.handlers-\*\.mjs, found 0/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("resolveDiagnosticImport: resolves chunk + alias from the wrapper imports; refuses a missing or ambiguous chain", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "basht-mcp-audit-resolve-"));
  const dist = path.join(dir, "dist");
  fs.mkdirSync(dist);
  const handler = `import{f as runBeforeToolCallHook}from"./agent-tools.before-tool-call.wrapper-AAAA.mjs";`;
  const wrapper = (names, chunk = "diagnostic-events-ZZZ.mjs") => `import{x as other,${names}}from"./${chunk}";`;
  const chunk = (exportClause) => `function emitTrustedDiagnosticEvent(e){}function emitTrustedDiagnosticEventWithPrivateData(e){}export{${exportClause}};`;
  try {
    fs.writeFileSync(path.join(dist, "agent-tools.before-tool-call.wrapper-AAAA.mjs"), wrapper("q as emitTrustedDiagnosticEventWithPrivateData,k as emitTrustedDiagnosticEvent"));
    fs.writeFileSync(path.join(dist, "diagnostic-events-ZZZ.mjs"), chunk("emitTrustedDiagnosticEventWithPrivateData as q,emitTrustedDiagnosticEvent as k"));
    assert.deepEqual(resolveDiagnosticImport(dir, handler), { chunk: "diagnostic-events-ZZZ.mjs", exportName: "k" }, "the plain emitter is picked, not the WithPrivateData variant");
    fs.writeFileSync(path.join(dist, "diagnostic-events-ZZZ.mjs"), chunk("emitTrustedDiagnosticEvent as other"));
    assert.throws(() => resolveDiagnosticImport(dir, handler), /does not export emitTrustedDiagnosticEvent as k/);
    fs.writeFileSync(path.join(dist, "diagnostic-events-ZZZ.mjs"), "export{k};");
    assert.throws(() => resolveDiagnosticImport(dir, handler), /does not define emitTrustedDiagnosticEvent/);
    fs.writeFileSync(path.join(dist, "agent-tools.before-tool-call.wrapper-AAAA.mjs"), wrapper("q as somethingElse"));
    assert.throws(() => resolveDiagnosticImport(dir, handler), /found 0/);
    fs.writeFileSync(path.join(dist, "agent-tools.before-tool-call.wrapper-AAAA.mjs"), wrapper("k as emitTrustedDiagnosticEvent") + wrapper("j as emitTrustedDiagnosticEvent"));
    assert.throws(() => resolveDiagnosticImport(dir, handler), /found 2/);
    assert.throws(() => resolveDiagnosticImport(dir, "no wrapper import here"), /exactly one before-tool-call wrapper import/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------- integration with the real OpenClaw dist
const PKG = process.env.OPENCLAW_PACKAGE_ROOT;
const integration = { skip: !PKG ? "set OPENCLAW_PACKAGE_ROOT to an installed openclaw@2026.11.10 to run" : false };

test("integration: installed target matches the pinned upstream hash (or the verified patched content)", integration, () => {
  const relative = findTarget(PKG);
  const text = fs.readFileSync(path.join(PKG, relative), "utf8");
  if (text.includes(PATCH_MARKER)) assert.equal(sha256(readOriginalFromPatched(text, resolveDiagnosticImport(PKG, text))), ORIGINAL_SHA256);
  else assert.equal(sha256(text), ORIGINAL_SHA256);
});

test("integration: resolves emitTrustedDiagnosticEvent from the real bundle", integration, async () => {
  const text = fs.readFileSync(path.join(PKG, findTarget(PKG)), "utf8");
  const spec = resolveDiagnosticImport(PKG, text);
  assert.deepEqual(spec, { chunk: "diagnostic-events-BjejgOn7.mjs", exportName: "s" });
  const mod = await import(pathToFileURL(path.join(PKG, "dist", spec.chunk)).href);
  assert.equal(typeof mod[spec.exportName], "function");
  assert.equal(mod[spec.exportName].name, "emitTrustedDiagnosticEvent");
});

/** The real patched handler (a throwaway copy next to the original) + the real diagnostic event bus. */
async function loadPatchedHandler() {
  const original = fs.readFileSync(path.join(PKG, findTarget(PKG)), "utf8");
  const source = original.includes(PATCH_MARKER) ? original : patchSource(original, resolveDiagnosticImport(PKG, original));
  const tmp = path.join(PKG, "dist", `.basht-mcp-audit-${crypto.randomUUID()}.mjs`);
  fs.writeFileSync(tmp, source);
  try {
    const handlers = await import(pathToFileURL(tmp).href);
    const bus = await import(pathToFileURL(path.join(PKG, "dist", "diagnostic-events-BjejgOn7.mjs")).href);
    return { handleMcpJsonRpc: handlers.handleMcpJsonRpc, onToolEvent: bus._ };
  } finally {
    fs.rmSync(tmp, { force: true });
  }
}
const mkTool = (name, execute) => ({ name, label: name, description: name, parameters: { type: "object", properties: {} }, execute });
const ok = async () => ({ content: [{ type: "text", text: "ok" }], details: { ok: true } });
const tools = [
  mkTool("t_ok", ok),
  mkTool("t_throw", async () => { throw new Error("boom"); }),
  mkTool("t_timeout", async () => { throw Object.assign(new Error("slow"), { code: "ETIMEDOUT" }); }),
  mkTool("t_failresult", async () => ({ content: [{ type: "text", text: "bad" }], details: { status: "error", error: "bad" } })),
  mkTool("t_blockresult", async () => ({ content: [{ type: "text", text: "no" }], details: { status: "blocked" } })),
];
const toolSchema = tools.map((t) => ({ name: t.name, description: t.name, inputSchema: { type: "object", properties: {} } }));
const hookContext = { agentId: "mizan", runId: "run-it", sessionKey: "agent:mizan:hook:hq:it", sessionId: "sess-it" };

async function bridged(name, extra = {}) {
  const { handleMcpJsonRpc, onToolEvent } = await loadPatchedHandler();
  const events = [];
  const off = onToolEvent((e) => events.push(e));
  const seen = [];
  try {
    const response = await handleMcpJsonRpc({ message: { jsonrpc: "2.0", id: 7, method: "tools/call", params: { name, arguments: {} } }, toolSchema, tools, hookContext, signal: new AbortController().signal, onToolCallResult: (r) => seen.push(r), ...extra });
    return { response, events: events.filter((e) => e.toolName === name), seen };
  } finally {
    off?.();
  }
}

test("integration: patched real handler links and emits started+completed for a normal bridged call", integration, async () => {
  const { response, events } = await bridged("t_ok");
  assert.equal(response.result.isError, false);
  assert.deepEqual(events.map((e) => e.type), ["tool.execution.started", "tool.execution.completed"]);
  const [started, done] = events;
  assert.match(started.toolCallId, /^mcp-[0-9a-f-]{36}$/);
  assert.equal(done.toolCallId, started.toolCallId);
  assert.deepEqual([started.agentId, started.runId, started.sessionKey, started.sessionId, started.toolSource], ["mizan", "run-it", "agent:mizan:hook:hq:it", "sess-it", "plugin"]);
  assert.ok(done.durationMs >= 0);
});

test("integration: tool throws / times out / returns a failure result / returns a blocked result => exactly one matching terminal", integration, async () => {
  const thrown = await bridged("t_throw");
  assert.equal(thrown.response.result.isError, true, "tool failure is still reported to the client unchanged");
  assert.deepEqual(thrown.events.map((e) => e.type), ["tool.execution.started", "tool.execution.error"]);
  assert.deepEqual([thrown.events[1].terminalReason, thrown.events[1].errorCategory], ["failed", "Error"]);
  const timeout = await bridged("t_timeout");
  assert.deepEqual(timeout.events.map((e) => e.type), ["tool.execution.started", "tool.execution.error"]);
  assert.deepEqual([timeout.events[1].terminalReason, timeout.events[1].errorCategory], ["timed_out", "Error"], "OpenClaw's own timeout classification (ETIMEDOUT) is carried into the ledger");
  const failed = await bridged("t_failresult");
  assert.equal(failed.response.result.isError, true);
  assert.deepEqual(failed.events.map((e) => e.type), ["tool.execution.started", "tool.execution.error"]);
  assert.deepEqual([failed.events[1].terminalReason, failed.events[1].errorCategory], ["failed", "tool_result_error"]);
  const blocked = await bridged("t_blockresult");
  assert.deepEqual(blocked.events.map((e) => e.type), ["tool.execution.started", "tool.execution.blocked"]);
  assert.equal(blocked.events[1].deniedReason, "tool_result_blocked");
});

test("integration: a revoked client grant blocks the call before execution => one blocked event, no started, tool never ran", integration, async () => {
  let ran = false;
  const guarded = [mkTool("t_guard", async () => { ran = true; return ok(); })];
  const { handleMcpJsonRpc, onToolEvent } = await loadPatchedHandler();
  const events = [];
  const off = onToolEvent((e) => events.push(e));
  try {
    const response = await handleMcpJsonRpc({ message: { jsonrpc: "2.0", id: 8, method: "tools/call", params: { name: "t_guard", arguments: {} } },
      toolSchema: [{ name: "t_guard", description: "g", inputSchema: { type: "object", properties: {} } }], tools: guarded, hookContext, signal: new AbortController().signal, authorizeToolCall: () => false });
    assert.equal(response.result.isError, true);
  } finally {
    off?.();
  }
  assert.equal(ran, false);
  assert.deepEqual(events.map((e) => e.type), ["tool.execution.blocked"]);
  assert.equal(events[0].deniedReason, "client-grant-revoked");
});

/** Drive ONE tools/call through the real patched handler and capture EVERY tool.execution.* diagnostic event (not filtered by tool name). */
async function callCapturing(tool, extra = {}) {
  const { handleMcpJsonRpc, onToolEvent } = await loadPatchedHandler();
  const events = [];
  const off = onToolEvent((e) => { if (String(e.type).startsWith("tool.execution.")) events.push(e); });
  try {
    const pending = handleMcpJsonRpc({ message: { jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: tool.name, arguments: {} } },
      toolSchema: [{ name: tool.name, description: tool.name, inputSchema: { type: "object", properties: {} } }], tools: [tool], hookContext, signal: new AbortController().signal, ...extra });
    return { pending, events, off };
  } catch (error) {
    off?.();
    throw error;
  }
}
const shape = (events) => events.map((e) => (e.terminalReason ? `${e.type}:${e.terminalReason}` : e.deniedReason ? `${e.type}:${e.deniedReason}` : e.type));

test("integration R1: grant revoked BEFORE execution => the event sequence is exactly [blocked(client-grant-revoked)], never started, tool body never ran", integration, async () => {
  let ran = false;
  const tool = mkTool("t_r1", async () => { ran = true; return ok(); });
  const { pending, events, off } = await callCapturing(tool, { authorizeToolCall: () => false });
  let response;
  try { response = await pending; } finally { off?.(); }
  assert.equal(ran, false, "the tool body must not run once the grant is gone");
  assert.equal(response.result.isError, true);
  assert.match(JSON.stringify(response.result.content), /Tool call authorization expired/);
  assert.deepEqual(shape(events), ["tool.execution.blocked:client-grant-revoked"], "one blocked event and NOTHING else: no started, no second terminal");
  assert.equal(events.filter((e) => e.type === "tool.execution.started").length, 0);
  assert.match(events[0].toolCallId, /^mcp-[0-9a-f-]{36}$/);
  assert.equal(events[0].toolName, "t_r1");
});

test("integration R1: the grant check is evaluated BEFORE the start anchor (a call denied there can never have produced a started event)", integration, async () => {
  // Order probe: record the instant authorizeToolCall is first consulted relative to the first emitted event.
  const order = [];
  const tool = mkTool("t_r1_order", async () => { order.push("body"); return ok(); });
  const { handleMcpJsonRpc, onToolEvent } = await loadPatchedHandler();
  const off = onToolEvent((e) => { if (String(e.type).startsWith("tool.execution.")) order.push(e.type); });
  try {
    await handleMcpJsonRpc({ message: { jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "t_r1_order", arguments: {} } },
      toolSchema: [{ name: "t_r1_order", description: "o", inputSchema: { type: "object", properties: {} } }], tools: [tool], hookContext, signal: new AbortController().signal,
      authorizeToolCall: () => { order.push("grant-check"); return true; } });
  } finally { off?.(); }
  // 1st consult = pre-execute check (before started); the stored thunk is only consulted by nested wrappers (none here), so exactly one consult.
  assert.deepEqual(order, ["grant-check", "tool.execution.started", "body", "tool.execution.completed"]);
});

test("integration R2a: grant revoked WHILE the tool runs (no nested authority-checked op) => started then exactly ONE terminal, no orphan, tracker clean", integration, async () => {
  const dist = path.join(PKG, "dist");
  const find = (re) => { const m = fs.readdirSync(dist).filter((n) => re.test(n)); assert.equal(m.length, 1, String(re)); return m[0]; };
  const activity = await import(pathToFileURL(path.join(dist, find(/^diagnostic-run-activity-[\w-]+\.mjs$/))).href);
  const bus = await import(pathToFileURL(path.join(dist, "diagnostic-events-BjejgOn7.mjs")).href);
  activity.u();
  const snapshot = async () => { await bus.b(); return activity.i({ sessionId: hookContext.sessionId, sessionKey: hookContext.sessionKey, runId: hookContext.runId }); };
  try {
    let grantCurrent = true; let release; const gate = new Promise((resolve) => { release = resolve; });
    let consulted = 0;
    const tool = mkTool("t_r2a", async () => { await gate; return ok(); });
    const { pending, events, off } = await callCapturing(tool, { authorizeToolCall: () => { consulted += 1; return grantCurrent; } });
    try {
      await new Promise((resolve) => setTimeout(resolve, 30));
      assert.deepEqual(shape(events), ["tool.execution.started"], "while the tool holds: started and nothing else");
      assert.equal((await snapshot()).activeToolName, "t_r2a", "tracked as active while it runs");
      grantCurrent = false;                       // <-- the client grant is revoked mid-execution
      release();
      const response = await pending;
      assert.equal(response.result.isError, false, "nothing nested consulted the grant, so the handler completes normally (the Gateway's own tool pipeline is a separate, outer check: see the lab evidence)");
      assert.equal(consulted, 1, "only the pre-execute check consulted the grant; the stored thunk was never called");
      await bus.b();
      assert.deepEqual(shape(events), ["tool.execution.started", "tool.execution.completed"], "started + exactly one terminal");
      assert.equal(events[1].toolCallId, events[0].toolCallId);
      assert.equal((await snapshot()).activeWorkKind, undefined, "no stuck active tool");
    } finally { off?.(); }
  } finally { activity.d(); }
});

test("integration R2b: grant revoked WHILE the tool runs and the tool then makes a nested authority-checked operation (real withSessionMcpCallerAuthority) => started, then exactly ONE error terminal, tracker clean", integration, async () => {
  const dist = path.join(PKG, "dist");
  const find = (re) => { const m = fs.readdirSync(dist).filter((n) => re.test(n)); assert.equal(m.length, 1, String(re)); return m[0]; };
  const ctxMod = await import(pathToFileURL(path.join(dist, find(/^agent-bundle-mcp-request-context-[\w-]+\.mjs$/))).href);
  const withCallerAuthority = ctxMod.i;                 // withSessionMcpCallerAuthority: captures the thunk the handler stored (AsyncLocalStorage) and checks it on every call
  assert.equal(typeof withCallerAuthority, "function");
  const activity = await import(pathToFileURL(path.join(dist, find(/^diagnostic-run-activity-[\w-]+\.mjs$/))).href);
  const bus = await import(pathToFileURL(path.join(dist, "diagnostic-events-BjejgOn7.mjs")).href);
  activity.u();
  const snapshot = async () => { await bus.b(); return activity.i({ sessionId: hookContext.sessionId, sessionKey: hookContext.sessionKey, runId: hookContext.runId }); };
  try {
    let grantCurrent = true; let release; const gate = new Promise((resolve) => { release = resolve; });
    const nestedRan = [];
    const tool = mkTool("t_r2b", async () => {
      const nested = withCallerAuthority(async (label) => { nestedRan.push(label); return label; });   // wrapper created INSIDE the running tool (store is set)
      assert.equal(await nested("before-revoke"), "before-revoke", "while the grant is current the nested operation runs");
      await gate;                                                                                       // the grant is revoked while we hold here
      await nested("after-revoke");                                                                     // <-- nested op after revocation must be refused by the real thunk
      return ok();
    });
    const { pending, events, off } = await callCapturing(tool, { authorizeToolCall: () => grantCurrent });
    try {
      await new Promise((resolve) => setTimeout(resolve, 30));
      assert.deepEqual(shape(events), ["tool.execution.started"]);
      grantCurrent = false;
      release();
      const response = await pending;
      await bus.b();
      assert.equal(response.result.isError, true);
      assert.match(JSON.stringify(response.result.content), /Tool call authorization expired/);
      assert.deepEqual(nestedRan, ["before-revoke"], "the nested operation after revocation never ran");
      assert.deepEqual(shape(events), ["tool.execution.started", "tool.execution.error:failed"], "started + exactly one terminal (error/failed): no orphan started, no duplicate terminal, no blocked event");
      assert.equal(events[1].toolCallId, events[0].toolCallId);
      assert.equal((await snapshot()).activeWorkKind, undefined, "no stuck active tool after a mid-flight revocation");
    } finally { off?.(); }
  } finally { activity.d(); }
});

test("integration: an unavailable tool or a malformed request emits nothing", integration, async () => {
  const { handleMcpJsonRpc, onToolEvent } = await loadPatchedHandler();
  const events = [];
  const off = onToolEvent((e) => events.push(e));
  try {
    await handleMcpJsonRpc({ message: { jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "nope", arguments: {} } }, toolSchema, tools, hookContext, signal: new AbortController().signal });
    await handleMcpJsonRpc({ message: { jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "t_ok", arguments: "x" } }, toolSchema, tools, hookContext, signal: new AbortController().signal });
    await handleMcpJsonRpc({ message: { jsonrpc: "2.0", id: 11, method: "tools/list", params: {} }, toolSchema, tools, hookContext, signal: new AbortController().signal });
  } finally {
    off?.();
  }
  assert.deepEqual(events, []);
});

test("integration: concurrent calls each get their own started/terminal pair with distinct bridge ids", integration, async () => {
  const { handleMcpJsonRpc, onToolEvent } = await loadPatchedHandler();
  const events = [];
  const off = onToolEvent((e) => events.push(e));
  try {
    await Promise.all(Array.from({ length: 12 }, (_, i) => handleMcpJsonRpc({ message: { jsonrpc: "2.0", id: 100 + i, method: "tools/call", params: { name: i % 3 === 0 ? "t_throw" : "t_ok", arguments: {} } },
      toolSchema, tools, hookContext: { ...hookContext, runId: `run-${i % 2}` }, signal: new AbortController().signal })));
  } finally {
    off?.();
  }
  const byId = new Map();
  for (const e of events) byId.set(e.toolCallId, [...(byId.get(e.toolCallId) ?? []), e.type]);
  assert.equal(byId.size, 12);
  for (const [id, types] of byId) {
    assert.equal(types.length, 2, id);
    assert.equal(types[0], "tool.execution.started", id);
    assert.match(types[1], /^tool\.execution\.(completed|error)$/, id);
  }
});

test("integration: applyToPackage on a scratch copy is idempotent and drift-checked", integration, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "basht-mcp-audit-pkg-"));
  try {
    fs.mkdirSync(path.join(dir, "dist"));
    const relative = findTarget(PKG);
    const text = fs.readFileSync(path.join(PKG, relative), "utf8");
    const originalText = text.includes(PATCH_MARKER) ? readOriginalFromPatched(text, resolveDiagnosticImport(PKG, text)) : text;
    fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ version: OPENCLAW_VERSION }));
    for (const name of fs.readdirSync(path.join(PKG, "dist"))) {
      if (/^(agent-tools\.before-tool-call\.wrapper|diagnostic-events)-/.test(name)) fs.copyFileSync(path.join(PKG, "dist", name), path.join(dir, "dist", name));
    }
    fs.writeFileSync(path.join(dir, relative), originalText);
    const first = applyToPackage(dir, { log: {} });
    assert.equal(first.applied, true);
    const patchedText = fs.readFileSync(path.join(dir, relative), "utf8");
    assert.equal(sha256(patchedText), first.sha256);
    const second = applyToPackage(dir, { log: {} });
    assert.deepEqual([second.applied, second.alreadyPatched, second.sha256], [false, true, first.sha256]);
    assert.equal(fs.readFileSync(path.join(dir, relative), "utf8"), patchedText, "second run does not rewrite the file");
    fs.writeFileSync(path.join(dir, relative), patchedText.replace("bashtMcpAuditStart(bashtAudit);", ""));
    assert.throws(() => applyToPackage(dir, { log: {} }), /unpatch start|does not match the expected patched content/, "a half-patched file is refused");
    fs.writeFileSync(path.join(dir, relative), originalText.replace("let d=o;", "let d=o; "));
    assert.throws(() => applyToPackage(dir, { log: {} }), /hash .* != expected/, "an upstream drift is refused");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("integration: the Gateway's active-tool tracker sees the bridged call while it runs and is clean after EVERY outcome", integration, async () => {
  const dist = path.join(PKG, "dist");
  const find = (re) => { const m = fs.readdirSync(dist).filter((n) => re.test(n)); assert.equal(m.length, 1, String(re)); return m[0]; };
  const activity = await import(pathToFileURL(path.join(dist, find(/^diagnostic-run-activity-[\w-]+\.mjs$/))).href);
  const bus = await import(pathToFileURL(path.join(dist, "diagnostic-events-BjejgOn7.mjs")).href);
  const { handleMcpJsonRpc } = await loadPatchedHandler();
  activity.u(); // startDiagnosticRunActivityTracking
  const snapshot = async () => { await bus.b(); return activity.i({ sessionId: hookContext.sessionId, sessionKey: hookContext.sessionKey, runId: hookContext.runId }); };
  const call = (name, extra = {}) => handleMcpJsonRpc({ message: { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: {} } }, toolSchema, tools, hookContext, signal: new AbortController().signal, ...extra });
  try {
    let release;
    const gate = new Promise((resolve) => { release = resolve; });
    const held = [mkTool("t_hold", async () => { await gate; return ok(); })];
    const pending = handleMcpJsonRpc({ message: { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "t_hold", arguments: {} } },
      toolSchema: [{ name: "t_hold", description: "h", inputSchema: { type: "object", properties: {} } }], tools: held, hookContext, signal: new AbortController().signal });
    await new Promise((resolve) => setTimeout(resolve, 30));
    const during = await snapshot();
    assert.equal(during.activeWorkKind, "tool_call", "the bridged call is tracked as active while it executes");
    assert.equal(during.activeToolName, "t_hold");
    assert.match(during.activeToolCallId, /^mcp-/);
    release();
    await pending;
    assert.equal((await snapshot()).activeWorkKind, undefined, "completed call leaves nothing active");
    for (const name of ["t_ok", "t_throw", "t_timeout", "t_failresult", "t_blockresult"]) {
      await call(name);
      assert.equal((await snapshot()).activeWorkKind, undefined, `${name} leaves nothing active`);
    }
    await call("t_ok", { authorizeToolCall: () => false });
    assert.equal((await snapshot()).activeWorkKind, undefined, "grant-revoked call leaves nothing active");
    await call("t_ok", { authorizeToolCall: (() => { let n = 0; return () => ++n < 2; })() });
    assert.equal((await snapshot()).activeWorkKind, undefined, "grant revoked between the pre-check and execute leaves nothing active");
  } finally {
    activity.d(); // stopDiagnosticRunActivityTracking
  }
});
