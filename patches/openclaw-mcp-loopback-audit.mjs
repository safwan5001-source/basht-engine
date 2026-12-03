#!/usr/bin/env node
// BASHT build-time patch for OpenClaw 2026.11.10: make tool calls that reach OpenClaw through the Gateway's
// loopback MCP bridge visible in the Gateway audit ledger (`tool_action` rows).
//
// Upstream behaviour: claude-cli (and any other MCP client of the loopback bridge) reaches OpenClaw tools through
// `dist/mcp-http.handlers-*.mjs` (handleMcpJsonRpc, method `tools/call`). That handler mints its own call id
// `mcp-<uuid>`, runs the before_tool_call plugin hooks with it (the BASHT HQ plugin signs its broker attestation with
// exactly that id), and calls `tool.execute(id, ...)` directly. Unlike the embedded runtime's tool wrapper
// (agent-tools.before-tool-call.wrapper) it emits NO `tool.execution.*` diagnostic events, so the audit recorder never
// writes a row for the bridge's call id. The broker's audit correlator (createAuditCorrelator) therefore finds no
// `started` row for the attested call and fails closed with AUDIT_NO_TOOL_CALL.
//
// Patch (additive, behaviour-preserving):
//   * immediately before `tool.execute` (after the before_tool_call hook allowed the call, the client grant is still
//     valid and the gateway tool-policy assertion passed) emit `tool.execution.started` with the bridge call id, the bare
//     tool name, toolSource "plugin" and agentId/runId/sessionKey/sessionId taken from the host hook context;
//   * in the handler's single result funnel (reportToolCallResult) emit exactly ONE terminal event per call:
//       completed            tool returned normally
//       error                tool threw / returned a failure result (terminalReason failed | timed_out | cancelled)
//       blocked              blocked by a hook, by grant revocation or by the tool result (deniedReason)
//     A call blocked (or failed) BEFORE execution emits only its terminal event and never a `started` row, so the
//     correlator can never accept a call that did not run, and the Gateway's active-tool tracker is always balanced
//     (it keys on runId:toolCallId and is cleared by completed/error/blocked).
//   * every emit is wrapped in try/catch: a diagnostics failure can never change what the tool does or returns.
// The import of emitTrustedDiagnosticEvent is resolved from the bundle itself at patch time (the diagnostic-events
// chunk and its export alias are read from the imports of the wrapper chunk the handler already depends on).
//
// Exact-match and version-pinned like the memory-flush patch: any drift (different OpenClaw version, different file
// hash, a glob that does not match exactly one file, an anchor that matches zero or several times) fails the image build.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const OPENCLAW_VERSION = "2026.11.10";
export const TARGET_DIR = "dist";
export const TARGET_GLOB = /^mcp-http\.handlers-[A-Za-z0-9_-]+\.mjs$/;
export const TARGET_FILE = "dist/mcp-http.handlers-CeDtOf69.mjs"; // the pinned chunk name (the glob must resolve to exactly this)
export const ORIGINAL_SHA256 = "f4a82edf3020f16c06b799a0a9c9b22d72924ec17f18da0560eec37024760a5b";
export const PATCH_MARKER = "basht-patch:mcp-loopback-tool-audit";
const CONTENT_INVENTORY = "dist/postinstall-content-inventory.json";
const LABEL = "mcp-loopback-audit patch";

// Anchors: exact substrings of the minified upstream handler, each present exactly once.
const IMPORT_ANCHOR = `import crypto from"node:crypto";import{ContentBlockSchema}from"@modelcontextprotocol/core";`;
const STATE_ANCHOR = `const u=Date.now();let d=o;const reportToolCallResult=(t,n,r)=>{`;
const STATE_REPLACEMENT = `const u=Date.now();let d=o;const bashtAudit=bashtMcpAuditCreate(i,l,e.hookContext);const reportToolCallResult=(t,n,r)=>{bashtMcpAuditTerminal(bashtAudit,t);`;
const START_ANCHOR = `c(a);let u;try{const{authorizeToolCall:t}=e;`;
const START_REPLACEMENT = `c(a);bashtMcpAuditStart(bashtAudit);let u;try{const{authorizeToolCall:t}=e;`;
const EXPORT_ANCHOR = `export{handleMcpJsonRpc};`;

const importLine = (spec) => `import{${spec.exportName} as bashtMcpAuditEmitDiagnostic}from"./${spec.chunk}";`;

const HELPER = `//#region ${PATCH_MARKER}
/**
* Audit-ledger visibility for tool calls served by the loopback MCP bridge (see patches/openclaw-mcp-loopback-audit.mjs).
* One state object per tools/call. Invariant: at most one 'started' and at most one terminal event per call, and a
* terminal event for an executed call only when its 'started' event was actually emitted. Never throws.
*/
function bashtMcpAuditCreate(toolName, toolCallId, hookContext) {
	try {
		const ctx = hookContext && typeof hookContext === "object" ? hookContext : {};
		const text = (value) => (typeof value === "string" && value.trim() ? value : undefined);
		const name = text(toolName);
		const id = text(toolCallId);
		if (!name || !id) return { executing: false, started: false, ended: true, base: {} };
		const runId = text(ctx.runId);
		const agentId = text(ctx.agentId);
		const sessionKey = text(ctx.sessionKey);
		const sessionId = text(ctx.sessionId);
		return {
			executing: false,
			started: false,
			ended: false,
			createdAt: Date.now(),
			startedAt: 0,
			base: {
				...(runId ? { runId } : {}),
				...(sessionKey ? { sessionKey } : {}),
				...(sessionId ? { sessionId } : {}),
				...(agentId ? { agentId } : {}),
				toolName: name,
				toolSource: "plugin",
				toolCallId: id
			}
		};
	} catch {
		return { executing: false, started: false, ended: true, base: {} };
	}
}
function bashtMcpAuditEmit(event) {
	try {
		bashtMcpAuditEmitDiagnostic(event);
		return true;
	} catch {
		return false;
	}
}
/** Immediately before tool.execute: the call is allowed and about to run. */
function bashtMcpAuditStart(audit) {
	try {
		if (!audit || audit.ended || audit.executing) return;
		audit.executing = true;
		audit.startedAt = Date.now();
		audit.started = bashtMcpAuditEmit({ type: "tool.execution.started", ...audit.base });
	} catch {}
}
/** The handler's single result funnel: exactly one terminal event per call. */
function bashtMcpAuditTerminal(audit, report) {
	try {
		if (!audit || audit.ended) return;
		audit.ended = true;
		if (audit.executing && !audit.started) return;
		const outcome = report && report.outcome;
		if (outcome === "blocked") {
			const reason = typeof report.deniedReason === "string" && report.deniedReason ? report.deniedReason : "plugin-before-tool-call";
			bashtMcpAuditEmit({ type: "tool.execution.blocked", ...audit.base, deniedReason: reason, reason });
			return;
		}
		const durationMs = Math.max(0, Date.now() - (audit.executing ? audit.startedAt : audit.createdAt));
		if (outcome === "completed") {
			bashtMcpAuditEmit({ type: "tool.execution.completed", ...audit.base, durationMs });
			return;
		}
		const terminalReason = outcome === "timed_out" ? "timed_out" : outcome === "cancelled" || outcome === "unknown" ? "cancelled" : "failed";
		const thrown = report && report.result instanceof Error ? report.result : undefined;
		const errorCategory = terminalReason === "cancelled" ? "aborted" : !audit.executing ? "before_tool_call" : thrown ? (thrown.constructor && thrown.constructor.name === "TypeError" ? "TypeError" : "Error") : "tool_result_error";
		bashtMcpAuditEmit({ type: "tool.execution.error", ...audit.base, durationMs, errorCategory, terminalReason });
	} catch {}
}
//#endregion
`;

function replaceOnce(source, anchor, replacement, label) {
  const first = source.indexOf(anchor);
  if (first === -1) throw new Error(`${LABEL}: anchor not found (${label})`);
  if (source.indexOf(anchor, first + anchor.length) !== -1) throw new Error(`${LABEL}: anchor not unique (${label})`);
  return source.slice(0, first) + replacement + source.slice(first + anchor.length);
}

export function sha256(text) {
  return crypto.createHash("sha256").update(text).digest("hex");
}

/**
 * Resolve where emitTrustedDiagnosticEvent lives in this bundle: the handler already imports the before-tool-call
 * wrapper chunk, and that chunk imports `<alias> as emitTrustedDiagnosticEvent` from the diagnostic-events chunk.
 * Fails (never guesses) if any link of that chain is missing or ambiguous.
 */
export function resolveDiagnosticImport(packageRoot, handlerSource) {
  const dist = path.join(packageRoot, TARGET_DIR);
  const wrappers = [...handlerSource.matchAll(/from"\.\/(agent-tools\.before-tool-call\.wrapper-[A-Za-z0-9_-]+\.mjs)"/g)].map((m) => m[1]);
  const wrapper = [...new Set(wrappers)];
  if (wrapper.length !== 1) throw new Error(`${LABEL}: expected exactly one before-tool-call wrapper import in the handler, found ${wrapper.length}`);
  const wrapperText = fs.readFileSync(path.join(dist, wrapper[0]), "utf8");
  const imports = [...wrapperText.matchAll(/import\{([^}]*)\}from"\.\/(diagnostic-events-[A-Za-z0-9_-]+\.mjs)"/g)]
    .map((m) => ({ chunk: m[2], names: m[1].split(",").map((n) => n.trim()) }))
    .flatMap(({ chunk, names }) => names.map((n) => /^([A-Za-z_$][\w$]*) as emitTrustedDiagnosticEvent$/.exec(n)).filter(Boolean).map((m) => ({ chunk, exportName: m[1] })));
  if (imports.length !== 1) throw new Error(`${LABEL}: expected exactly one "emitTrustedDiagnosticEvent" import in ${wrapper[0]}, found ${imports.length}`);
  const spec = imports[0];
  const chunkText = fs.readFileSync(path.join(dist, spec.chunk), "utf8");
  if (!chunkText.includes("function emitTrustedDiagnosticEvent(")) throw new Error(`${LABEL}: ${spec.chunk} does not define emitTrustedDiagnosticEvent`);
  const exportClause = /export\{([^}]*)\}/.exec(chunkText.slice(chunkText.lastIndexOf("export{")));
  const exported = exportClause?.[1].split(",").map((n) => n.trim()) ?? [];
  if (!exported.includes(`emitTrustedDiagnosticEvent as ${spec.exportName}`)) {
    throw new Error(`${LABEL}: ${spec.chunk} does not export emitTrustedDiagnosticEvent as ${spec.exportName}`);
  }
  return spec;
}

/** Pure transform of the original module text given the resolved import. Throws on any drift. */
export function patchSource(original, spec) {
  if (original.includes(PATCH_MARKER)) throw new Error(`${LABEL}: already applied`);
  if (!spec || !/^diagnostic-events-[A-Za-z0-9_-]+\.mjs$/.test(spec.chunk) || !/^[A-Za-z_$][\w$]*$/.test(spec.exportName)) {
    throw new Error(`${LABEL}: invalid diagnostic import spec`);
  }
  let out = original;
  out = replaceOnce(out, IMPORT_ANCHOR, IMPORT_ANCHOR + importLine(spec), "import");
  out = replaceOnce(out, STATE_ANCHOR, STATE_REPLACEMENT, "call state + terminal funnel");
  out = replaceOnce(out, START_ANCHOR, START_REPLACEMENT, "start before execute");
  out = replaceOnce(out, EXPORT_ANCHOR, "\n" + HELPER + EXPORT_ANCHOR, "export");
  return out;
}

/** Reverse the four additive edits (used to verify an already-patched file byte-for-byte). */
export function readOriginalFromPatched(patched, spec) {
  let out = patched;
  out = replaceOnce(out, IMPORT_ANCHOR + importLine(spec), IMPORT_ANCHOR, "unpatch import");
  out = replaceOnce(out, STATE_REPLACEMENT, STATE_ANCHOR, "unpatch call state");
  out = replaceOnce(out, START_REPLACEMENT, START_ANCHOR, "unpatch start");
  out = replaceOnce(out, "\n" + HELPER + EXPORT_ANCHOR, EXPORT_ANCHOR, "unpatch export");
  return out;
}

function readPackageVersion(packageRoot) {
  return JSON.parse(fs.readFileSync(path.join(packageRoot, "package.json"), "utf8")).version;
}

/** The one handler chunk. Exactly one match is required: zero or several means the bundle layout changed. */
export function findTarget(packageRoot) {
  const dist = path.join(packageRoot, TARGET_DIR);
  const matches = fs.readdirSync(dist).filter((name) => TARGET_GLOB.test(name));
  if (matches.length !== 1) throw new Error(`${LABEL}: expected exactly one dist/mcp-http.handlers-*.mjs, found ${matches.length}`);
  const relative = `${TARGET_DIR}/${matches[0]}`;
  if (relative !== TARGET_FILE) throw new Error(`${LABEL}: ${relative} is not the pinned ${TARGET_FILE}. Re-validate the patch before upgrading.`);
  return relative;
}

/** Keep OpenClaw's own dist content inventory consistent with the patched file (used by update/doctor checks). */
function updateContentInventory(packageRoot, relativePath, text, mode) {
  const inventoryPath = path.join(packageRoot, CONTENT_INVENTORY);
  if (!fs.existsSync(inventoryPath)) return false;
  const inventory = JSON.parse(fs.readFileSync(inventoryPath, "utf8"));
  const entry = Array.isArray(inventory) ? inventory.find((item) => item?.path === relativePath) : undefined;
  if (!entry) throw new Error(`${LABEL}: ${relativePath} missing from ${CONTENT_INVENTORY}`);
  entry.sha256 = sha256(text);
  entry.size = Buffer.byteLength(text);
  entry.mode = mode & 0o777;
  fs.writeFileSync(inventoryPath, `${JSON.stringify(inventory, null, 2)}\n`);
  return true;
}

/** Patch an installed OpenClaw package in place. Idempotent when the patched file is already present. */
export function applyToPackage(packageRoot, { log = console } = {}) {
  const version = readPackageVersion(packageRoot);
  if (version !== OPENCLAW_VERSION) {
    throw new Error(`${LABEL}: expected openclaw ${OPENCLAW_VERSION}, found ${version}. Re-validate the patch before upgrading.`);
  }
  const relative = findTarget(packageRoot);
  const target = path.join(packageRoot, relative);
  const stat = fs.statSync(target);
  const current = fs.readFileSync(target, "utf8");
  if (current.includes(PATCH_MARKER)) {
    const spec = resolveDiagnosticImport(packageRoot, current);
    const original = readOriginalFromPatched(current, spec);
    if (sha256(original) !== ORIGINAL_SHA256 || patchSource(original, spec) !== current) {
      throw new Error(`${LABEL}: target carries the marker but does not match the expected patched content`);
    }
    log.info?.(`[mcp-loopback-audit-patch] already applied to ${relative}`);
    return { applied: false, alreadyPatched: true, sha256: sha256(current) };
  }
  if (sha256(current) !== ORIGINAL_SHA256) {
    throw new Error(`${LABEL}: ${relative} hash ${sha256(current)} != expected ${ORIGINAL_SHA256}`);
  }
  const spec = resolveDiagnosticImport(packageRoot, current);
  const patched = patchSource(current, spec);
  fs.writeFileSync(target, patched, { mode: stat.mode });
  const inventoryUpdated = updateContentInventory(packageRoot, relative, patched, stat.mode);
  log.info?.(`[mcp-loopback-audit-patch] patched ${relative} (sha256 ${sha256(patched)}; ${spec.chunk} as ${spec.exportName}; inventory ${inventoryUpdated ? "updated" : "absent"})`);
  return { applied: true, alreadyPatched: false, sha256: sha256(patched) };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const root = process.argv[2] || "/usr/local/lib/node_modules/openclaw";
  try {
    applyToPackage(root);
  } catch (err) {
    console.error(`[mcp-loopback-audit-patch] ${err.message}`);
    process.exit(1);
  }
}
