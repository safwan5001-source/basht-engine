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
//   "allow"                          the EXACT rollback: remove only the entries the deny step itself added (owner review #2)
// Exact rollback: `deny` records, in <state dir>/basht-agent-admin-tools.json (written atomically: tmp + rename), the snapshot of
// tools.deny before the FIRST activation (`prior`, null = unset) and which of the three it actually ADDED (`added`; an entry that
// was already there is never recorded, so it survives deny -> allow). `allow` removes only recorded entries that are not in the
// snapshot, keeps every other change made since (reported as a diff), restores "unset" when the snapshot was unset and nothing else
// is left, and then deletes the state file. A missing or corrupt state file: nothing is removed, and that is reported.
// Fail safe: if the current value cannot be read as "unset" or a JSON array of strings, nothing is written.
// Also a CLI for the operator: `node /app/src/agent-admin-tools.js status|deny|allow` (same logic, runs `openclaw config …`;
// OPENCLAW_STATE_DIR picks the state dir, default /data/.openclaw).
import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const AGENT_ADMIN_TOOLS_ENV = "BASHT_AGENT_ADMIN_TOOLS";
export const ADMIN_TOOLS = Object.freeze(["gateway", "openclaw", "plugins"]);
export const DENY_PATH = "tools.deny";
export const STATE_FILE = "basht-agent-admin-tools.json";
const UNSET_PREFIX = `Config path is valid but unset: ${DENY_PATH}.`;
const ANSI = /\u001b\[[0-9;?]*[ -/]*[@-~]/g;
const lc = (x) => String(x).toLowerCase();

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

/** tools.deny as the CLI reads the config FILE now (also the threads readiness gate's file check, review M1). */
export const readDeny = async (run) => { const g = await run(["config", "get", DENY_PATH, "--json"]); return parseConfigGet(g?.code, g?.output); };
const listOf = (cur) => (cur.state === "unset" ? [] : cur.value);
const isStringList = (v) => Array.isArray(v) && v.every((x) => typeof x === "string");

/** The rollback record, or {error} when it is missing or not exactly the expected shape (never guessed). */
export function readState(stateDir) {
  const file = path.join(stateDir, STATE_FILE);
  let raw;
  try { raw = fs.readFileSync(file, "utf8"); } catch (e) { return { error: e?.code === "ENOENT" ? "no_state" : "state_unreadable" }; }
  let j; try { j = JSON.parse(raw); } catch { return { error: "state_corrupt" }; }
  const ok = j && typeof j === "object" && j.version === 1 && (j.prior === null || isStringList(j.prior)) && isStringList(j.added)
    && j.added.every((t) => ADMIN_TOOLS.includes(t));
  return ok ? { prior: j.prior, added: j.added, at: j.at } : { error: "state_corrupt" };
}

/** Atomic write: a temp file in the same dir, fsync, rename. */
export function writeState(stateDir, rec) {
  fs.mkdirSync(stateDir, { recursive: true });
  const file = path.join(stateDir, STATE_FILE);
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
  const fd = fs.openSync(tmp, "w", 0o600);
  try { fs.writeSync(fd, `${JSON.stringify({ version: 1, ...rec }, null, 1)}\n`); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  fs.renameSync(tmp, file);
}

/** What `deny` writes for the current value: {write:false} | {write:true, value, missing} | {stop:why}. */
export function planDeny(current) {
  if (current.state === "error") return { stop: current.why };
  const list = listOf(current);
  if (!isStringList(list)) return { stop: "tools.deny is not a JSON array of strings" };
  const lower = list.map(lc);
  const missing = ADMIN_TOOLS.filter((t) => !lower.includes(t));
  return missing.length ? { write: true, value: [...list, ...missing], missing } : { write: false, missing: [] };
}

/**
 * What `allow` writes: remove only the recorded additions (never an entry of the snapshot); keep everything else.
 * Returns {stop} | {write:false, diff} | {write:true, op:"set"|"unset", value?, diff}. `diff` = {removed, keptOwnerAdditions,
 * ownerRemovedFromSnapshot, alreadyGone}.
 */
export function planAllow(current, state) {
  if (current.state === "error") return { stop: current.why };
  const list = listOf(current);
  if (!isStringList(list)) return { stop: "tools.deny is not a JSON array of strings" };
  const prior = state.prior ?? [];
  const priorLower = prior.map(lc);
  const toRemove = state.added.filter((t) => !priorLower.includes(t));
  const removed = [], kept = [];
  for (const x of list) (toRemove.includes(lc(x)) ? removed : kept).push(x);
  const knownLower = [...priorLower, ...toRemove];
  const diff = {
    removed,
    keptOwnerAdditions: kept.filter((x) => !knownLower.includes(lc(x))),
    ownerRemovedFromSnapshot: prior.filter((x) => !list.map(lc).includes(lc(x))),
    alreadyGone: toRemove.filter((t) => !list.map(lc).includes(t)),
  };
  if (!removed.length) return { write: false, diff };
  if (!kept.length && state.prior === null) return { write: true, op: "unset", diff };
  return { write: true, op: "set", value: kept, diff };
}

/** Is the policy in force (every admin tool denied)? */
export function adminToolsDenied(current) {
  if (current.state !== "value" || !Array.isArray(current.value)) return false;
  const lower = current.value.filter((x) => typeof x === "string").map(lc);
  return ADMIN_TOOLS.every((t) => lower.includes(t) || lower.includes("*") || lower.includes("group:automation"));
}

export const defaultStateDir = (env = process.env) => env?.OPENCLAW_STATE_DIR || "/data/.openclaw";

/**
 * Apply the switch. `run(args)` runs `openclaw <args>` and resolves {code, output}. Never throws. Returns
 * {mode, changed, denied, error?, diff?} for the log and the caller.
 */
export async function applyAgentAdminTools(run, env = process.env, log = console, { stateDir = defaultStateDir(env) } = {}) {
  const mode = adminToolsMode(env);
  const raw = env?.[AGENT_ADMIN_TOOLS_ENV];
  if (!mode) {
    if (raw !== undefined && raw !== "") log.warn?.("agent-admin-tools", `${AGENT_ADMIN_TOOLS_ENV}=${JSON.stringify(String(raw).slice(0, 20))} is not "deny" or "allow": no change`);
    return { mode: null, changed: false };
  }
  try {
    const before = await readDeny(run);
    if (mode === "deny") {
      const plan = planDeny(before);
      if (plan.stop) { log.warn?.("agent-admin-tools", `deny: not applied (${plan.stop}); nothing written`); return { mode, changed: false, denied: adminToolsDenied(before), error: plan.stop }; }
      // the snapshot of the FIRST activation is kept; a later deny only adds what it adds itself
      // a corrupt record is left untouched (allow will then remove nothing): the protection is still applied
      const st = readState(stateDir);
      // review M6: the record of what this write WILL add goes first (then the write, then the exact record below), so a crash between
      // the config write and the record can no longer leave additions that `allow` does not know about. A failed write restores it.
      const recordFor = (added) => (st.error === "no_state" ? { prior: before.state === "unset" ? null : [...before.value], added }
        : { prior: st.prior, added: [...new Set([...st.added, ...added.filter((t) => !(st.prior ?? []).map(lc).includes(t))])] });
      let preRecorded = false;
      if (plan.write && (!st.error || st.error === "no_state")) {
        try { writeState(stateDir, { ...recordFor([...plan.missing]), at: new Date().toISOString() }); preRecorded = true; } catch { /* reported below */ }
      }
      if (plan.write) {
        const r = await run(["config", "set", DENY_PATH, JSON.stringify(plan.value), "--strict-json"]);
        if (r?.code !== 0) {
          if (preRecorded) {
            try { if (st.error === "no_state") fs.rmSync(path.join(stateDir, STATE_FILE), { force: true }); else writeState(stateDir, { prior: st.prior, added: st.added, at: st.at }); } catch { /* the planned record stays: allow finds those entries alreadyGone */ }
          }
          log.warn?.("agent-admin-tools", `deny: config set failed (exit=${r?.code})`); return { mode, changed: false, error: `config set exit ${r?.code}` };
        }
      }
      const after = await readDeny(run);
      const denied = adminToolsDenied(after);
      if (plan.write && st.error && st.error !== "no_state") {
        log.warn?.("agent-admin-tools", `deny: applied; the rollback record is ${st.error} and was left untouched: allow will remove nothing`);
        return { mode, changed: true, denied, error: st.error };
      }
      if (plan.write) {
        // record only what is there now and was missing before this write
        // Codex P2: a read-back that FAILS after a successful set proves nothing either way: record every entry this write added
        // (allow then removes them, or finds them alreadyGone), never an empty set that would hand them to the owner for good.
        const readable = after.state === "value" && isStringList(after.value);
        const nowLower = readable ? after.value.map(lc) : null;
        const addedNow = nowLower ? plan.missing.filter((t) => nowLower.includes(t)) : [...plan.missing];
        const rec = recordFor(addedNow);
        try { writeState(stateDir, { ...rec, at: new Date().toISOString() }); } catch (e) {
          log.warn?.("agent-admin-tools", `deny: applied but the rollback record could not be written (${e?.code ?? e}); allow will remove nothing`);
          return { mode, changed: true, denied, error: "state_write_failed" };
        }
      }
      (denied ? log.info : log.warn)?.call(log, "agent-admin-tools", `deny: ${plan.write ? `applied (added ${plan.missing.join(",")})` : "already in place"}; admin tools ${denied ? "denied" : "NOT denied"} for the agent`);
      return { mode, changed: Boolean(plan.write), denied, ...(denied ? {} : { error: "read-back mismatch" }) };
    }
    // allow: the exact rollback
    const st = readState(stateDir);
    if (st.error) {
      (st.error === "no_state" ? log.info : log.warn)?.call(log, "agent-admin-tools", `allow: no valid rollback record (${st.error}): nothing removed`);
      return { mode, changed: false, denied: adminToolsDenied(before), ...(st.error === "no_state" ? { note: "no_state" } : { error: st.error }) };
    }
    const plan = planAllow(before, st);
    if (plan.stop) { log.warn?.("agent-admin-tools", `allow: not applied (${plan.stop}); nothing written`); return { mode, changed: false, error: plan.stop }; }
    if (plan.write) {
      const r = plan.op === "set" ? await run(["config", "set", DENY_PATH, JSON.stringify(plan.value), "--strict-json"]) : await run(["config", "unset", DENY_PATH]);
      if (r?.code !== 0) { log.warn?.("agent-admin-tools", `allow: config ${plan.op} failed (exit=${r?.code})`); return { mode, changed: false, error: `config ${plan.op} exit ${r?.code}`, diff: plan.diff }; }
    }
    const after = await readDeny(run);
    const leftover = after.state === "value" && isStringList(after.value) ? plan.diff.removed.filter((x) => after.value.map(lc).includes(lc(x))) : [];
    if (leftover.length || after.state === "error") { log.warn?.("agent-admin-tools", "allow: read-back mismatch; the rollback record is kept"); return { mode, changed: Boolean(plan.write), error: "read-back mismatch", diff: plan.diff }; }
    try { fs.rmSync(path.join(stateDir, STATE_FILE), { force: true }); } catch { /* the record stays; a later allow removes nothing more */ }
    log.info?.("agent-admin-tools", `allow: removed ${JSON.stringify(plan.diff.removed)}; kept owner changes ${JSON.stringify(plan.diff.keptOwnerAdditions)}`);
    return { mode, changed: Boolean(plan.write), denied: adminToolsDenied(after), diff: plan.diff };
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
  const stateDir = defaultStateDir(process.env);
  if (cmd === "status") {
    const cur = await readDeny(run);
    const st = readState(stateDir);
    console.log(JSON.stringify({ state: cur.state, value: cur.value ?? null, adminToolsDenied: adminToolsDenied(cur), rollback: st.error ? { error: st.error } : st }));
    process.exit(cur.state === "error" ? 1 : 0);
  } else if (cmd === "deny" || cmd === "allow") {
    const r = await applyAgentAdminTools(run, { [AGENT_ADMIN_TOOLS_ENV]: cmd }, lines, { stateDir });
    console.log(JSON.stringify(r));
    process.exit(r.error ? 1 : 0);
  } else { console.error("usage: node agent-admin-tools.js status|deny|allow"); process.exit(2); }
}
