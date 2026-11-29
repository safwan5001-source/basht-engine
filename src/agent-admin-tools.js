// D-B4-12 (owner-approved 2026-11-29): the agent (model-invoked tools) may not change plugins or the gateway, nor disable the
// protection plugins, in ANY session. The owner's own administration (operator CLI `openclaw plugins …`, `openclaw config …`, the
// setup wizard, the deployment procedure) is untouched: it does not go through agent tools.
//
// Mechanism: OpenClaw 2026.11.10's global tool policy `tools.deny` (deny wins over every allow/alsoAllow, owner and sender policies
// included; case-insensitive), with the three admin tools:
//   plugins   install/enable/disable/uninstall/reload (lab: a thread's `plugins disable` ran with no approval)
//   gateway   update.run, restart, update.cleanup (and config reads in the full profile)
//   openclaw  the CLI-like tool that can run `config set`, plugin and channel administration
// The tool policy has no per-action rule (tools.gatewayPolicy needs a full concrete allowlist of every other tool, MCP tools
// included: rejected as too brittle), so the read-only actions of these tools go too.
//
// Switch: BASHT_AGENT_ADMIN_TOOLS, applied by the wrapper before every gateway start (like applyAgentDefaults):
//   unset (default) / anything else  no change at all (a merge or deploy changes nothing)
//   "deny"                           ensure the three are in tools.deny (merged; other entries kept)
//   "allow"                          remove exactly those three (the rollback); an emptied list is unset
// Fail safe: if the current value cannot be read as "unset" or a JSON array of strings, nothing is written.
// Also a CLI for the operator: `node /app/src/agent-admin-tools.js status|deny|allow` (same logic, runs `openclaw config …`).
import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";

export const AGENT_ADMIN_TOOLS_ENV = "BASHT_AGENT_ADMIN_TOOLS";
export const ADMIN_TOOLS = Object.freeze(["gateway", "openclaw", "plugins"]);
export const DENY_PATH = "tools.deny";
const UNSET_PREFIX = `Config path is valid but unset: ${DENY_PATH}.`;
const ANSI = /\u001b\[[0-9;?]*[ -/]*[@-~]/g;

/** "deny" | "allow" | null (exact values only). */
export function adminToolsMode(env = process.env) {
  const v = env?.[AGENT_ADMIN_TOOLS_ENV];
  return v === "deny" || v === "allow" ? v : null;
}

/** The answer of `openclaw config get tools.deny --json`: {state:"unset"} | {state:"value", value} | {state:"error", why}. */
export function parseConfigGet(code, output) {
  const text = String(output ?? "").replace(ANSI, "");
  if (code === 0) {
    // the value is the JSON document the command prints; warnings may precede it on other lines
    const lines = text.split("\n");
    for (let i = 0; i < lines.length; i++) {
      const t = lines[i].trimStart();
      if (!/^[[{"\-0-9tfn]/.test(t)) continue;
      try { return { state: "value", value: JSON.parse(lines.slice(i).join("\n")) }; } catch { /* try a later line */ }
    }
    return { state: "error", why: "unparseable output" };
  }
  // exit 1 + {"ok":false,"error":{"type":"cli_error","message":"Config path is valid but unset: tools.deny. …"}} (stdout), or the
  // same message as plain text: that, and only that, is "unset"
  if (text.includes(UNSET_PREFIX)) return { state: "unset" };
  return { state: "error", why: `config get exit ${code}` };
}

const readDeny = async (run) => { const g = await run(["config", "get", DENY_PATH, "--json"]); return parseConfigGet(g?.code, g?.output); };

/** What to write for `mode` given the current value: {write:false} | {write:true, op:"set"|"unset", value?} | {stop:why}. */
export function planDeny(current, mode) {
  if (mode !== "deny" && mode !== "allow") return { write: false };
  if (current.state === "error") return { stop: current.why };
  const list = current.state === "unset" ? [] : current.value;
  if (!Array.isArray(list) || !list.every((x) => typeof x === "string")) return { stop: "tools.deny is not a JSON array of strings" };
  const lower = list.map((x) => x.toLowerCase());
  if (mode === "deny") {
    const missing = ADMIN_TOOLS.filter((t) => !lower.includes(t));
    return missing.length ? { write: true, op: "set", value: [...list, ...missing] } : { write: false };
  }
  const kept = list.filter((x) => !ADMIN_TOOLS.includes(x.toLowerCase()));
  if (kept.length === list.length) return { write: false };
  return kept.length ? { write: true, op: "set", value: kept } : { write: true, op: "unset" };
}

/** Is the policy in force (every admin tool denied)? */
export function adminToolsDenied(current) {
  if (current.state !== "value" || !Array.isArray(current.value)) return false;
  const lower = current.value.filter((x) => typeof x === "string").map((x) => x.toLowerCase());
  return ADMIN_TOOLS.every((t) => lower.includes(t) || lower.includes("*") || lower.includes("group:automation"));
}

/**
 * Apply the switch. `run(args)` runs `openclaw <args>` and resolves {code, output}. Never throws. Returns
 * {mode, changed, denied, error?} for the log.
 */
export async function applyAgentAdminTools(run, env = process.env, log = console) {
  const mode = adminToolsMode(env);
  const raw = env?.[AGENT_ADMIN_TOOLS_ENV];
  if (!mode) {
    if (raw !== undefined && raw !== "") log.warn?.("agent-admin-tools", `${AGENT_ADMIN_TOOLS_ENV}=${JSON.stringify(String(raw).slice(0, 20))} is not "deny" or "allow": no change`);
    return { mode: null, changed: false };
  }
  try {
    const before = await readDeny(run);
    const plan = planDeny(before, mode);
    if (plan.stop) { log.warn?.("agent-admin-tools", `${mode}: not applied (${plan.stop}); nothing written`); return { mode, changed: false, denied: adminToolsDenied(before), error: plan.stop }; }
    if (plan.write) {
      const r = plan.op === "set"
        ? await run(["config", "set", DENY_PATH, JSON.stringify(plan.value), "--strict-json"])
        : await run(["config", "unset", DENY_PATH]);
      if (r.code !== 0) { log.warn?.("agent-admin-tools", `${mode}: config ${plan.op} failed (exit=${r.code})`); return { mode, changed: false, error: `config ${plan.op} exit ${r.code}` }; }
    }
    const after = await readDeny(run);
    const denied = adminToolsDenied(after);
    const ok = mode === "deny" ? denied : !denied;
    (ok ? log.info : log.warn)?.call(log, "agent-admin-tools", `${mode}: ${plan.write ? "applied" : "already in place"}; admin tools ${denied ? "denied" : "allowed"} for the agent`);
    return { mode, changed: Boolean(plan.write), denied, ...(ok ? {} : { error: "read-back mismatch" }) };
  } catch (err) {
    log.warn?.("agent-admin-tools", `${mode}: failed (${err?.message ?? err}); nothing assumed`);
    return { mode, changed: false, error: "exception" };
  }
}

// operator CLI: node src/agent-admin-tools.js status|deny|allow   (OPENCLAW_BIN overrides the `openclaw` executable)
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const cmd = process.argv[2];
  const bin = process.env.OPENCLAW_BIN || "openclaw";
  const run = (args) => new Promise((resolve) => execFile(bin, args, { encoding: "utf8", timeout: 60_000 }, (err, stdout, stderr) =>
    resolve({ code: err ? (typeof err.code === "number" ? err.code : 1) : 0, output: `${stdout ?? ""}${stderr ?? ""}` })));
  const lines = { info: (_t, m) => console.log(m), warn: (_t, m) => console.error(m) };
  if (cmd === "status") {
    const cur = await readDeny(run);
    console.log(JSON.stringify({ state: cur.state, value: cur.value ?? null, adminToolsDenied: adminToolsDenied(cur) }));
    process.exit(cur.state === "error" ? 1 : 0);
  } else if (cmd === "deny" || cmd === "allow") {
    const r = await applyAgentAdminTools(run, { [AGENT_ADMIN_TOOLS_ENV]: cmd }, lines);
    console.log(JSON.stringify(r));
    process.exit(r.error ? 1 : 0);
  } else { console.error("usage: node agent-admin-tools.js status|deny|allow"); process.exit(2); }
}
