// BASHT HQ: provision the first-team agents (mizan, rawaj, ibdaa, mimar on TD-A; miyar, haseen on TD-B) from Railway variables, so that adding an agent
// (and taking it away) never depends on an agent or on a shell. Same discipline as src/protection-plugins.js and src/hq-plugin.js. Hardened after two independent
// adversarial reviews (Opus, 2026-12-01 and pass 2).
//
//   BASHT_HQ_AGENTS          comma list of agent ids to ENSURE present (each needs a shipped spec in <appDir>/hq-agents/<id>/ for THIS gateway). Unset = no change.
//   BASHT_HQ_AGENTS_REMOVE   comma list of agent ids to ENSURE absent. Only ids that have a shipped spec can be removed (a typo can never remove another agent).
//   BASHT_HQ_GATEWAY         TD-A | TD-B (default TD-A).
//   BASHT_HQ_AGENT_MODEL / BASHT_HQ_AGENT_FALLBACKS   initial model for a NEW entry (provider/model; fallbacks explicit). An existing model is NEVER overwritten.
//   BASHT_HQ_HOOKS_TOKEN     a real secret (24..512 chars of [A-Za-z0-9._~+/=:@%^*!#,-], no whitespace); `hooks.token` references it as ${BASHT_HQ_HOOKS_TOKEN}.
//   BASHT_HQ_AGENTS_DISCARD_JOURNAL   owner escape hatch: the 16-hex digest a refusal logged; moves that one journal aside (renamed, never deleted).
//
// What is true, and tested (src/hq-agents.test.mjs, src/wrapper-lock.test.mjs):
//  1. Inert: without the switches and without a journal nothing is read, written or locked. `main` is never created, changed or removed: every config path this
//     module writes (planner output AND every journal entry on replay) must pass one allow-list (agents.entries.<shipped spec id, never main>[.<known key>...] and the
//     exact hooks paths), with a strict value/prior shape, no redaction marker and nothing that looks like a secret.
//  2. Fail closed before any write: bad switches, unknown spec, other gateway, an unreadable or masked value, hooks that are not ours, a spec or a prior of an unexpected
//     shape all stop the run with nothing written. Only the literal `${BASHT_HQ_HOOKS_TOKEN}` is ever written for the token; no value read back is persisted unless
//     it passed the secret check, and nothing secret is logged. A `run` that goes through a shell would expand the reference (server.js uses spawn without a shell: tested).
//  3. Leaf by leaf: an existing entry gets only missing seed keys, plus per-field tool-policy corrections; a whole object read back from `config get` is never written
//     (rollback and REMOVE restore leaf by leaf, and refuse an entry that contains anything secret-like or resolved).
//  4. Crash recovery: before the first write a journal (allow-listed paths, strict priors, 24 h expiry, HMAC keyed from the hooks token when it is set) is saved atomically in
//     <dataDir>/.basht-wrapper/ (0700, not in any agent's workspace tree). It is replayed on EVERY start under the wrapper lock, before the switches are looked at: restore only
//     where the value is still ours (compared with the planned value or the re-read taken right after each set), then `config validate`. The journal is deleted only when
//     nothing was skipped or failed and validate exited 0; otherwise nothing further is written, the paths are logged and returned. An expired journal is moved aside, never
//     replayed. An invalid journal stops the module: it deletes nothing and writes nothing.
//  5. One lock (src/wrapper-lock.js) around every config-writing step of a start (server.js passes its handle in; stand-alone calls take their own). Two overlapping starts
//     never both hold it; a lock left by a killed run (also after PID reuse) is taken over.
//  6. REMOVE never leaves hooks enabled with an empty allowedAgentIds: if the list would become empty hooks.enabled is set to false instead (re-enable by hand), and only ids named
//     in the REMOVE list leave the list: an id the owner added stays.
//  7. Tool policy: a field is kept when it is tighter than or equal to the spec (profile order, alsoAllow subset, deny superset, allow subset, objects: scalars equal, lists
//     subset, subagents.allowAgents subset); a strictly looser or unprovable field is corrected, with a warning. Unknown extra keys of the owner are left alone.
//  8. Workspaces are seeded only when the workspace directory does not exist, after validate, into a private tmp dir that is renamed into place through a verified directory
//     handle (/proc/self/fd): a directory swapped for a symlink mid-seed is never followed, a file the owner deleted never comes back, and a workspace configured elsewhere is
//     not seeded (warning). No data dir or tmp path that is a symlink is followed; tmp files are opened exclusively with random names.
//  9. Never throws: the whole body is wrapped; any error is returned as {error} and the gateway starts.
// NOT guaranteed (residual): the wrapper and every agent run as one OS user, so an agent that can run code as that user (main with exec) can still read the journal key from the
// environment or replace the whole container; the allow-list bounds what a forged journal can do, the HMAC stops forgery by agents limited to their workspace. The window between
// the lock check and the next write; a CLI that normalises values makes a rollback report "skipped" (journal kept) instead of guessing; the real OpenClaw CLI was not run here.
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, constants } from "node:fs";
import { copyFile, lstat, mkdir, mkdtemp, open, readdir, readFile, rename, rm, unlink } from "node:fs/promises";
import { basename, dirname, isAbsolute, join, relative, sep } from "node:path";
import { readConfig, sameJson } from "./protection-plugins.js";
import { WRAPPER_DIR, withWrapperLock } from "./wrapper-lock.js";

export const AGENTS_ENV = "BASHT_HQ_AGENTS", REMOVE_ENV = "BASHT_HQ_AGENTS_REMOVE", GATEWAY_ENV = "BASHT_HQ_GATEWAY", MODEL_ENV = "BASHT_HQ_AGENT_MODEL", FALLBACKS_ENV = "BASHT_HQ_AGENT_FALLBACKS", HOOKS_TOKEN_ENV = "BASHT_HQ_HOOKS_TOKEN", DISCARD_ENV = "BASHT_HQ_AGENTS_DISCARD_JOURNAL";
export const ID_RE = /^[a-z][a-z0-9_-]{1,31}$/; export const MODEL_RE = /^[a-z0-9][a-z0-9._-]{0,40}\/[A-Za-z0-9][A-Za-z0-9._:-]{0,80}$/;
export const TOKEN_RE = /^[A-Za-z0-9._~+/=:@%^*!#,-]{24,512}$/;
export const PROTECTED = Object.freeze(["main"]); export const MASK = "__OPENCLAW_REDACTED__"; export const MIN_TOKEN = 24;
export const JOURNAL_FILE = "hq-agents.journal.json", JOURNAL_TTL_MS = 24 * 3600_000; const JOURNAL_MAX_BYTES = 1 << 20, FUTURE_SKEW_MS = 60_000;
const SEED_ONCE = ["name", "identity", "workspace", "model", "skills", "memory", "params"]; const ENFORCED = ["tools", "subagents"]; const ENTRY_KEYS = [...SEED_ONCE, ...ENFORCED];
const TOOL_KEYS = ["profile", "allow", "alsoAllow", "deny", "fs", "elevated", "agentToAgent"]; const PROFILES = ["minimal", "messaging", "coding", "full"];   // tightest first
const SEG_RE = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/, SAFE_ITEM = /^[A-Za-z0-9_.:*/-]{1,128}$/, HID_ITEM = /^[A-Za-z0-9_-]{1,64}$/, PFX_ITEM = /^hook:[A-Za-z0-9:_-]{0,58}$/, REF_RE = /^\$\{[A-Z][A-Z0-9_]{1,63}\}$/;
const SECRET_SHAPES = /\b(?:sk|pk|rk)-[A-Za-z0-9_-]{8,}|\bgh[pousr]_[A-Za-z0-9]{16,}|\bgithub_pat_|\bxox[abeposr]-|\bAKIA[0-9A-Z]{12,}|\beyJ[A-Za-z0-9_-]{8,}\.|\bBearer\s+\S{8,}/;
const SECRETISH_KEY = /token|secret|passw|credential|api[_-]?key|authori[sz]ation|bearer|private[_-]?key|cookie/i, ENVISH_KEY = /^(env|environment|headers)$/i;
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const list = (v) => (typeof v === "string" ? v.split(",").map((x) => x.trim()).filter(Boolean) : []);
const hasMask = (v) => JSON.stringify(v ?? null).includes(MASK);
const entryKey = (id) => `agents.entries.${id}`; const HOOKS_REF = `\${${HOOKS_TOKEN_ENV}}`;
const rnd = () => randomBytes(8).toString("hex"); const shown = (s) => JSON.stringify(String(s).slice(0, 60));
export const dirOf = (dataDir, id) => join(dataDir, "hq-agents", id, "workspace");
class PlanError extends Error {}

/** Parse the switches. {ids, remove, gateway, model, fallbacks, hooks, tokenSet} or {none:true} or {error}. Pure. */
export function parseAgentsEnv(env = process.env) {
  const ids = [...new Set(list(env?.[AGENTS_ENV]))], remove = [...new Set(list(env?.[REMOVE_ENV]))];
  if (!ids.length && !remove.length) return { none: true };
  for (const id of [...ids, ...remove]) { if (!ID_RE.test(id)) return { error: `bad agent id ${shown(id)}` }; if (PROTECTED.includes(id)) return { error: `${id} is protected: never provisioned or removed here` }; }
  if (ids.some((i) => remove.includes(i))) return { error: "an id is in both BASHT_HQ_AGENTS and BASHT_HQ_AGENTS_REMOVE" };
  const gateway = (env?.[GATEWAY_ENV] || "TD-A").trim(); if (!["TD-A", "TD-B"].includes(gateway)) return { error: "BASHT_HQ_GATEWAY must be TD-A or TD-B" };
  const model = (env?.[MODEL_ENV] || "").trim(), fallbacks = list(env?.[FALLBACKS_ENV]);
  if (ids.length) { if (!MODEL_RE.test(model)) return { error: `${MODEL_ENV} must be provider/model` }; if (!fallbacks.length || fallbacks.some((f) => !MODEL_RE.test(f))) return { error: `${FALLBACKS_ENV} must list provider/model fallbacks (explicit, never empty)` }; }
  const raw = env?.[HOOKS_TOKEN_ENV], tok = typeof raw === "string" ? raw : "";
  if (tok !== "") {
    if (tok !== tok.trim()) return { error: `${HOOKS_TOKEN_ENV} has leading or trailing whitespace` };
    if (!TOKEN_RE.test(tok)) return { error: `${HOOKS_TOKEN_ENV} must be ${MIN_TOKEN}-512 characters of [A-Za-z0-9._~+/=:@%^*!#,-] (no whitespace)` };
  }
  return { ids, remove, gateway, model, fallbacks, hooks: tok !== "", tokenSet: tok !== "" };
}
const validToken = (env) => { const t = env?.[HOOKS_TOKEN_ENV]; return typeof t === "string" && TOKEN_RE.test(t) ? t : null; };

// ---- values that may be persisted or written: shape, secrets, allow-list ----
/** Does anything in v look like a redaction marker, a secret shape, a literal under a secret-ish key, or a literal env/headers value? (a ${VAR} reference is fine) */
export function looksSecret(v, key = "", envish = false, secrets = []) {
  if (typeof v === "string") return v.includes(MASK) || SECRET_SHAPES.test(v) || (v !== "" && !REF_RE.test(v) && (SECRETISH_KEY.test(key) || envish)) || secrets.some((x) => v.includes(x));   // secrets: the values of this process's secret-named env vars (a RESOLVED ${VAR})
  if (Array.isArray(v)) return v.some((x) => looksSecret(x, key, envish, secrets));
  if (isObj(v)) return Object.entries(v).some(([k, x]) => looksSecret(x, k, envish || ENVISH_KEY.test(k), secrets));
  return false;
}
const SECRET_ENV_NAME = /TOKEN|SECRET|PASSW|API_?KEY|CREDENTIAL|PRIVATE_?KEY|AUTH/i;
/** Values of the secret-named env vars (12+ chars): if one shows up inside a value read back from the CLI, the CLI printed a resolved ${VAR}. Never logged or stored. */
export const secretValues = (env) => Object.entries(env ?? {}).filter(([k, v]) => SECRET_ENV_NAME.test(k) && typeof v === "string" && v.length >= 12).map(([, v]) => v);
const depthOf = (v, d = 0) => (d > 12 ? d : Array.isArray(v) ? Math.max(d, ...v.map((x) => depthOf(x, d + 1))) : isObj(v) ? Math.max(d, ...Object.values(v).map((x) => depthOf(x, d + 1))) : d);
const plain = (v, secrets = []) => { try { return JSON.stringify(v).length <= 65536 && depthOf(v) <= 8 && !looksSecret(v, "", false, secrets); } catch { return false; } };
const strList = (v, { max = 400, item = SAFE_ITEM } = {}) => Array.isArray(v) && v.length <= max && v.every((x) => typeof x === "string" && item.test(x));
const modelOk = (m) => isObj(m) && Object.keys(m).every((k) => k === "primary" || k === "fallbacks") && typeof m.primary === "string" && MODEL_RE.test(m.primary) && Array.isArray(m.fallbacks) && m.fallbacks.length <= 8 && m.fallbacks.every((f) => typeof f === "string" && MODEL_RE.test(f));
export function toolValueOk(k, v) {
  if (k === "profile") return PROFILES.includes(v);
  if (k === "allow" || k === "alsoAllow" || k === "deny") return strList(v);
  if (k === "fs" || k === "elevated" || k === "agentToAgent") return isObj(v) && Object.keys(v).length <= 8 && Object.entries(v).every(([x, y]) => SEG_RE.test(x) && (typeof y === "boolean" || strList(y, { max: 100 })));
  return false;
}
const toolsOk = (t) => isObj(t) && Object.keys(t).every((k) => TOOL_KEYS.includes(k) && toolValueOk(k, t[k]));
const subagentsOk = (s) => isObj(s) && Object.keys(s).length === 1 && strList(s.allowAgents, { max: 100 });
/** Every leaf of an object, as [path, value]; throws on a key that is not a plain path segment, on depth > 8 or more than 500 leaves. Never invents dots. */
export function flatten(base, v, out = [], depth = 0) {
  if (depth > 8) throw new Error("nested too deep");
  if (isObj(v) && Object.keys(v).length) { for (const [k, x] of Object.entries(v)) { if (!SEG_RE.test(k)) throw new Error(`key ${shown(k)} is not a plain path segment`); flatten(`${base}.${k}`, x, out, depth + 1); } }
  else { out.push([base, v]); if (out.length > 500) throw new Error("more than 500 leaves"); }
  return out;
}
const removableReason = (e, secrets) => { if (!isObj(e)) return "the entry is not an object"; try { flatten("x", e); } catch (x) { return x.message; } if (!plain(e, secrets)) return "it contains something that looks like a secret or a resolved/masked value, or is too large"; return null; };

const idPat = "([a-z][a-z0-9_-]{1,31})";
const P_ENTRY = new RegExp(`^agents\\.entries\\.${idPat}$`), P_LEAF = new RegExp(`^agents\\.entries\\.${idPat}\\.(${ENTRY_KEYS.join("|")})$`);
const P_TOOL = new RegExp(`^agents\\.entries\\.${idPat}\\.tools\\.(${TOOL_KEYS.join("|")})$`), P_SUBA = new RegExp(`^agents\\.entries\\.${idPat}\\.subagents\\.allowAgents$`);
const HOOK_KINDS = { hooks: "hooks", "hooks.allowedAgentIds": "hids", "hooks.allowedSessionKeyPrefixes": "hpfx", "hooks.enabled": "hen" };
/** The allow-list of config paths this module may write. null = not allowed. `known` = ids with a shipped spec; main and unknown ids never pass. */
export function pathKind(path, known) {
  if (typeof path !== "string" || path.length > 200) return null;
  if (Object.hasOwn(HOOK_KINDS, path)) return { kind: HOOK_KINDS[path] };
  const ok = (id) => known.has(id) && !PROTECTED.includes(id); let m;
  if ((m = P_ENTRY.exec(path))) return ok(m[1]) ? { kind: "entry", id: m[1] } : null;
  if ((m = P_LEAF.exec(path))) return ok(m[1]) ? { kind: "leaf", id: m[1], key: m[2] } : null;
  if ((m = P_TOOL.exec(path))) return ok(m[1]) ? { kind: "tool", id: m[1], key: m[2] } : null;
  if ((m = P_SUBA.exec(path))) return ok(m[1]) ? { kind: "suba", id: m[1] } : null;
  return null;
}
const priorOk = (p) => isObj(p) && ((p.state === "unset" && Object.keys(p).length === 1) || (p.state === "value" && Object.keys(p).length === 2 && p.value !== undefined));
const hooksWholeOk = (v, known) => isObj(v) && Object.keys(v).sort().join() === "allowRequestSessionKey,allowedAgentIds,allowedSessionKeyPrefixes,defaultSessionKey,enabled,path,token" && v.enabled === true && v.token === HOOKS_REF && v.path === "/hooks" && v.allowRequestSessionKey === true
  && v.defaultSessionKey === "hook:hq:unbound" && strList(v.allowedAgentIds, { max: 20, item: HID_ITEM }) && v.allowedAgentIds.length > 0 && v.allowedAgentIds.every((x) => known.has(x) && !PROTECTED.includes(x)) && sameJson(v.allowedSessionKeyPrefixes, ["hook:hq:"]);
const idsListOk = (v) => strList(v, { max: 200, item: HID_ITEM }) && !v.includes("*") && !v.some((x) => x.toLowerCase().replace(/[^a-z0-9]/g, "") === "main");   // "Main" / "m-a-i-n" must not slip past an exact compare
/** null when the write is one this module could have produced; else the reason. Used on the planner's own output AND on every journal entry at replay. */
export function validateWrite(w, ctx) {
  if (!isObj(w)) return "not an object"; for (const k of Object.keys(w)) if (!["path", "value", "unset", "prior", "after"].includes(k)) return `unexpected field ${shown(k)}`;
  const k = pathKind(w.path, ctx.known); if (!k) return `path not allowed: ${shown(w.path)}`;
  if (w.unset !== undefined && typeof w.unset !== "boolean") return "unset is not a boolean"; const unset = w.unset === true;
  if (!priorOk(w.prior)) return "prior malformed"; const pU = w.prior.state === "unset", pv = w.prior.value;
  if (w.after !== undefined && w.after !== null) { const a = w.after; if (!isObj(a) || !["unset", "value", "unknown"].includes(a.state) || (a.state === "value" ? !plain(a.value, ctx.secrets) : Object.keys(a).length !== 1)) return "re-read record malformed"; }
  switch (k.kind) {
    case "entry":
      if (unset) { if (w.value !== null) return "a removal carries a value"; if (pU) return "a removal needs the prior entry"; const r = removableReason(pv, ctx.secrets); return r ? `entry cannot be backed up safely: ${r}` : null; }
      if (!pU) return "a create needs prior unset"; { const v = w.value; if (!isObj(v) || !Object.keys(v).every((x) => ENTRY_KEYS.includes(x))) return "entry has keys outside the allow-list"; if (v.workspace !== dirOf(ctx.dataDir, k.id)) return "workspace is not this agent's directory"; if (!modelOk(v.model)) return "model malformed"; if (v.tools !== undefined && !toolsOk(v.tools)) return "tools malformed"; if (v.subagents !== undefined && !subagentsOk(v.subagents)) return "subagents malformed"; return plain(v, ctx.secrets) ? null : "entry value looks secret or is too large"; }
    case "leaf": {
      if (unset || !pU) return "a seed leaf is created from unset"; const v = w.value;
      if (k.key === "workspace") return v === dirOf(ctx.dataDir, k.id) ? null : "workspace is not this agent's directory"; if (k.key === "model") return modelOk(v) ? null : "model malformed";
      if (k.key === "tools") return toolsOk(v) ? null : "tools malformed"; if (k.key === "subagents") return subagentsOk(v) ? null : "subagents malformed"; if (k.key === "name" && !(typeof v === "string" && v.length <= 200)) return "name malformed"; return plain(v, ctx.secrets) ? null : "value looks secret or is too large"; }
    case "tool":
      if (unset) return k.key === "allow" && w.value === null && !pU && toolValueOk("allow", pv) ? null : "only tools.allow can be unset, with its prior list";
      return toolValueOk(k.key, w.value) && (pU || toolValueOk(k.key, pv)) ? null : "tool policy value malformed";
    case "suba": return !unset && strList(w.value, { max: 100 }) && (pU || strList(pv, { max: 100 })) ? null : "subagents.allowAgents malformed";
    case "hooks": return !unset && pU && hooksWholeOk(w.value, ctx.known) ? null : "hooks value is not the one this module creates";
    case "hids": return !unset && !pU && idsListOk(w.value) && idsListOk(pv) ? null : "hooks.allowedAgentIds malformed (main, '*' and odd ids are refused)";
    case "hpfx": return !unset && !pU && strList(w.value, { max: 50, item: PFX_ITEM }) && strList(pv, { max: 50, item: PFX_ITEM }) ? null : "hooks.allowedSessionKeyPrefixes malformed";
    case "hen": return !unset && w.value === false && !pU && pv === true ? null : "hooks.enabled may only go from true to false";
  }
  return "unhandled kind";
}

// ---- tool policy: per field, "tighter than or equal to the spec" ----
const subset = (a, b) => Array.isArray(a) && Array.isArray(b) && a.every((x) => b.includes(x));
/** Is the current value of one tools field at least as tight as the spec's? Absent: tighter for alsoAllow only (nothing extra allowed); looser for everything else. */
export function toolVerdict(k, cur, want) {
  if (cur === undefined) return k === "alsoAllow";
  if (k === "profile") return PROFILES.includes(cur) && PROFILES.includes(want) && PROFILES.indexOf(cur) <= PROFILES.indexOf(want);
  if (k === "alsoAllow" || k === "allow") return subset(cur, want);
  if (k === "deny") return subset(want, cur);
  return isObj(cur) && isObj(want) && Object.entries(want).every(([x, y]) => (Array.isArray(y) ? subset(cur[x], y) : sameJson(cur[x], y)));
}
/** An owner `allow` list when the spec has none: provably no wider than the spec when every entry is already in the spec's alsoAllow and none is denied. */
const allowOk = (cur, want) => (want.allow !== undefined ? toolVerdict("allow", cur, want.allow) : Array.isArray(cur) && cur.length > 0 && cur.every((x) => (want.alsoAllow ?? []).includes(x) && !(want.deny ?? []).includes(x)));
/** Is the whole current tools policy at least as tight as the spec (every spec field, plus an owner `allow`)? Unknown extra keys are not judged. */
export function tighterOrEqual(cur, want) {
  if (!isObj(cur) || !isObj(want)) return false;
  return Object.keys(want).every((k) => toolVerdict(k, cur[k], want[k])) && (cur.allow === undefined || allowOk(cur.allow, want));
}
const prior = (v) => (v === undefined ? { state: "unset" } : { state: "value", value: v });

function planTools(id, want, cur, log) {
  const at = (k) => `${entryKey(id)}.tools${k ? `.${k}` : ""}`;
  if (cur === undefined) return [{ path: at(), value: want, prior: { state: "unset" } }];
  if (!isObj(cur)) throw new PlanError(`${at()} is not an object: fix by hand`);
  const writes = [];
  for (const k of Object.keys(want)) {
    if (toolVerdict(k, cur[k], want[k])) { if (cur[k] !== undefined && !sameJson(cur[k], want[k])) log.warn?.("hq-agents", `${id}: tools.${k} is tighter than the spec: the owner's value is kept`); continue; }
    log.warn?.("hq-agents", `${id}: tools.${k} is looser than the spec (or not provably as tight): corrected`); writes.push({ path: at(k), value: want[k], prior: prior(cur[k]) });
  }
  if (cur.allow !== undefined && want.allow === undefined) { if (allowOk(cur.allow, want)) log.warn?.("hq-agents", `${id}: tools.allow narrows the spec: kept`); else { log.warn?.("hq-agents", `${id}: tools.allow is not provably within the spec: removed`); writes.push({ path: at("allow"), value: null, unset: true, prior: prior(cur.allow) }); } }
  return writes;
}
function planSubagents(id, want, cur, log) {
  const p = `${entryKey(id)}.subagents`;
  if (cur === undefined) return [{ path: p, value: want, prior: { state: "unset" } }];
  if (!isObj(cur)) throw new PlanError(`${p} is not an object: fix by hand`);
  if (cur.allowAgents !== undefined && subset(cur.allowAgents, want.allowAgents)) { if (!sameJson(cur.allowAgents, want.allowAgents)) log.warn?.("hq-agents", `${id}: subagents.allowAgents is tighter than the spec: kept`); return []; }
  log.warn?.("hq-agents", `${id}: subagents.allowAgents is looser than the spec (or absent): corrected`); return [{ path: `${p}.allowAgents`, value: want.allowAgents, prior: prior(cur.allowAgents) }];
}
/** Leaf writes for one agent. Pure. A missing entry is created whole; an existing one gets only missing seed-once keys and per-field tool/subagent corrections. */
export function planAgent(id, spec, cur, ws, model, fallbacks, log = {}) {
  const want = { ...structuredClone(spec.entry), workspace: ws, model: { primary: model, fallbacks: [...fallbacks] } };
  if (cur.state === "unset") return [{ path: entryKey(id), value: want, prior: cur }];
  const writes = [], e = cur.value;
  for (const k of SEED_ONCE) if (want[k] !== undefined && e[k] === undefined) writes.push({ path: `${entryKey(id)}.${k}`, value: want[k], prior: { state: "unset" } });
  if (want.tools !== undefined) writes.push(...planTools(id, want.tools, e.tools, log));
  if (want.subagents !== undefined) writes.push(...planSubagents(id, want.subagents, e.subagents, log));
  return writes;
}

/** hooks: {writes} or {stop}. Unset => created whole. Existing => must already be OURS (enabled, same token ref and path, allowRequestSessionKey, an explicit agent list without
 * "*" or "main"): only the two lists are extended. Removing the LAST id disables hooks (enabled=false) instead of leaving an empty list. Anything else stops. */
export function planHooks(cur, ids, remove = [], log = {}) {
  if (!cur || cur.state === "error") return { stop: `hooks could not be read (${cur?.why ?? "no answer"})` };
  if (cur.state === "unset") return ids.length ? { writes: [{ path: "hooks", value: { enabled: true, token: HOOKS_REF, path: "/hooks", allowRequestSessionKey: true, defaultSessionKey: "hook:hq:unbound", allowedAgentIds: [...ids], allowedSessionKeyPrefixes: ["hook:hq:"] }, prior: cur }] } : { writes: [] };
  const h = cur.value; if (!isObj(h)) return { stop: "hooks is not a JSON object" };
  if (!ids.length && h.enabled === false && h.token === HOOKS_REF && h.path === "/hooks") return { writes: [] };   // a REMOVE-only run after this module itself disabled hooks (the last id left): nothing to do, no noise on every start
  if (h.enabled !== true || h.token !== HOOKS_REF || h.path !== "/hooks" || h.allowRequestSessionKey !== true) return { stop: "hooks already configured differently (not ours, or disabled): merge by hand" };
  const ag = h.allowedAgentIds, pf = h.allowedSessionKeyPrefixes;
  if (!Array.isArray(ag) || ag.includes("*") || !idsListOk(ag)) return { stop: "hooks.allowedAgentIds is absent, '*', routes to main or is malformed: not ours" };
  if (!Array.isArray(pf) || !strList(pf, { max: 50, item: PFX_ITEM })) return { stop: "hooks.allowedSessionKeyPrefixes is absent or malformed: not ours" };
  const nextAg = [...new Set([...ag, ...ids])].filter((x) => !remove.includes(x)), nextPf = [...new Set([...pf, ...(ids.length ? ["hook:hq:"] : [])])]; const writes = [];
  if (nextAg.length === 0) {
    if (ag.length === 0) { log.warn?.("hq-agents", "hooks is enabled with an empty allowedAgentIds (not created by a REMOVE of this run): left alone, check it by hand"); return { writes }; }
    log.warn?.("hq-agents", "the last agent id leaves hooks.allowedAgentIds: hooks.enabled is set to false (an empty list would not be a restriction); re-enable it by hand when agents return");
    return { writes: [{ path: "hooks.enabled", value: false, prior: { state: "value", value: true } }] };
  }
  if (!sameJson(nextAg, ag)) writes.push({ path: "hooks.allowedAgentIds", value: nextAg, prior: prior(ag) });
  if (!sameJson(nextPf, pf)) writes.push({ path: "hooks.allowedSessionKeyPrefixes", value: nextPf, prior: prior(pf) });
  return { writes };
}

// ---- filesystem: no symlinks followed, exclusive creates, directory handles ----
const HAS_PROC_FD = existsSync("/proc/self/fd");
const openDir = (p) => open(p, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
const under = (fh, fallback, name) => (HAS_PROC_FD ? `/proc/self/fd/${fh.fd}/${name}` : join(fallback, name));   // a path that stays inside the directory the handle was opened on
async function plainDir(p, what) { const st = await lstat(p); if (st.isSymbolicLink() || !st.isDirectory()) throw new Error(`${what} is a symlink or not a directory: refused`); }
const ignoreExists = (e) => { if (e.code !== "EEXIST") throw e; };
/** Seed <dstDir>=<root>/<id>/workspace from srcDir, ONLY if that directory does not exist (a file the owner deleted never comes back, nothing existing is touched). The files are copied
 * (COPYFILE_EXCL) into a fresh private tmp dir created inside the <id> directory, which is held open without following links; the tmp dir is then renamed into place through that
 * handle, so a directory swapped for a symlink after the check is never followed. Returns the file names created ([] when the workspace already exists). `test` hooks are for tests. */
export async function seedWorkspace(srcDir, dstDir, root, test = {}) {
  const idDir = dirname(dstDir), id = basename(idDir);
  if (dirname(idDir) !== root || basename(dstDir) !== "workspace" || !ID_RE.test(id)) throw new Error("seed target is not <root>/<id>/workspace");
  if (!(await lstat(root).then(() => true, (e) => { if (e.code === "ENOENT") return false; throw e; }))) await mkdir(root, { mode: 0o700 }).catch(ignoreExists);
  await plainDir(root, "the hq-agents root");
  const rootFh = await openDir(root);
  try {
    await mkdir(under(rootFh, root, id), { mode: 0o700 }).catch(ignoreExists);
    const idFh = await openDir(under(rootFh, root, id));
    try {
      await test.afterOpen?.();
      if (await lstat(under(idFh, idDir, "workspace")).then(() => true, (e) => { if (e.code === "ENOENT") return false; throw e; })) return [];
      const files = (await readdir(srcDir)).filter((f) => /^[A-Za-z0-9._-]+\.md$/.test(f)).sort(); if (!files.length) return [];
      const tmpName = basename(await mkdtemp(under(idFh, idDir, ".seed-"))); let renamed = false;
      try {
        const tmpFh = await openDir(under(idFh, idDir, tmpName));
        try { for (const f of files) { const s = await lstat(join(srcDir, f)); if (!s.isFile()) continue; await copyFile(join(srcDir, f), under(tmpFh, join(idDir, tmpName), f), constants.COPYFILE_EXCL); } } finally { await tmpFh.close(); }
        await test.beforeRename?.();
        try { await rename(under(idFh, idDir, tmpName), under(idFh, idDir, "workspace")); renamed = true; } catch (e) { if (e.code === "ENOTEMPTY" || e.code === "EEXIST" || e.code === "ENOTDIR") return []; throw e; }
        return files;
      } finally { if (!renamed) await rm(under(idFh, idDir, tmpName), { recursive: true, force: true }).catch(() => {}); }
    } finally { await idFh.close(); }
  } finally { await rootFh.close(); }
}
async function writeAtomic(path, text) {
  const tmp = `${path}.${rnd()}.tmp`; const fh = await open(tmp, "wx", 0o600);        // O_EXCL: a pre-planted link or file of that name is an error, never followed
  try { try { await fh.writeFile(text); await fh.sync(); } finally { await fh.close(); } await rename(tmp, path); } catch (e) { await unlink(tmp).catch(() => {}); throw e; }
  try { const d = await open(dirname(path), "r"); try { await d.sync(); } finally { await d.close(); } } catch { /* best effort */ }
}
async function readSmall(path, max) {
  const fh = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try { const st = await fh.stat(); if (!st.isFile() || st.size > max) throw Object.assign(new Error("not a small regular file"), { code: "EBADF" }); return await fh.readFile("utf8"); } finally { await fh.close(); }
}

// ---- journal ----
const canon = (v) => (Array.isArray(v) ? `[${v.map(canon).join(",")}]` : isObj(v) ? `{${Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canon(v[k])}`).join(",")}}` : JSON.stringify(v) ?? "null");
const macOf = (body, tok) => createHmac("sha256", createHmac("sha256", tok).update("basht-hq-agents/journal/v2").digest()).update(canon(body)).digest("hex");   // the key is derived and never stored or logged
export const journalMac = macOf;
const clean = (w) => ({ path: w.path, value: w.unset ? null : w.value, unset: Boolean(w.unset), prior: w.prior, ...(w.after ? { after: w.after } : {}) });
async function saveJournal(ctx, gen, ts, writes) {
  const body = { v: 2, gen, ts, expires: ts + JOURNAL_TTL_MS, keyed: Boolean(ctx.tok), writes: writes.map(clean) };
  await writeAtomic(ctx.journalPath, JSON.stringify({ ...body, mac: ctx.tok ? macOf(body, ctx.tok) : null }));
}
/** null when the journal is acceptable (shape, allow-list on every entry, MAC rule), else the reason. */
export function validateJournal(j, ctx) {
  if (!isObj(j)) return "not an object"; const { mac, ...body } = j;
  if (Object.keys(body).sort().join() !== "expires,gen,keyed,ts,v,writes" || body.v !== 2) return "unknown shape or version";
  if (typeof body.gen !== "string" || !/^[0-9a-f]{16}$/.test(body.gen)) return "bad generation";
  if (!Number.isFinite(body.ts) || !Number.isFinite(body.expires) || body.expires - body.ts !== JOURNAL_TTL_MS) return "bad timestamps";
  if (body.ts > ctx.now() + FUTURE_SKEW_MS) return "timestamp in the future";
  if (!Array.isArray(body.writes) || body.writes.length < 1 || body.writes.length > 200) return "bad write list";
  for (const w of body.writes) { const r = validateWrite(w, ctx); if (r) return `entry ${shown(w?.path)}: ${r}`; }
  if (typeof body.keyed !== "boolean") return "bad keyed flag";
  if (ctx.tok) { if (!body.keyed || typeof mac !== "string" || !/^[0-9a-f]{64}$/.test(mac)) return "not signed with the current hooks token"; const a = Buffer.from(mac, "hex"), b = Buffer.from(macOf(body, ctx.tok), "hex"); if (!timingSafeEqual(a, b)) return "signature does not match"; }
  else if (mac !== null && !(typeof mac === "string" && /^[0-9a-f]{64}$/.test(mac))) return "malformed signature field";      // no token to verify with: the allow-list alone decides (an attacker could just as well omit the signature)
  return null;
}

// ---- restore (rollback and replay) ----
const stateOf = (w) => (w.unset ? { state: "unset" } : { state: "value", value: w.value });
function sameMasked(a, b) {            // a CLI may print a ${REF} as the redaction marker: that matches only where we wrote a reference
  if (typeof a === "string" && a === MASK && typeof b === "string" && REF_RE.test(b)) return true;
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, i) => sameMasked(x, b[i]));
  if (isObj(a) && isObj(b)) { const ka = Object.keys(a); return ka.length === Object.keys(b).length && ka.every((k) => Object.hasOwn(b, k) && sameMasked(a[k], b[k])); }
  return sameJson(a, b);
}
const sameState = (c, x) => Boolean(x) && ((x.state === "unset" && c.state === "unset") || (x.state === "value" && c.state === "value" && sameMasked(c.value, x.value)));
/** How to put one write's prior back: unset / set of a LEAF. A prior object is restored leaf by leaf (unset the path, then each leaf), never as one object read back. */
function undoOps(w, curState) {
  if (w.prior.state === "unset") return [{ unset: w.path }];
  const v = w.prior.value; if (!isObj(v) || !Object.keys(v).length) return [{ set: w.path, value: v }];
  const ops = curState === "unset" ? [] : [{ unset: w.path }];
  for (const [p, x] of flatten(w.path, v)) { if (!p.startsWith(`${w.path}.`)) throw new Error("restore path escaped its base"); ops.push({ set: p, value: x }); }
  return ops;
}
const setJson = (run, path, value) => run(["config", "set", path, JSON.stringify(value), "--strict-json"]);
/** Put back, newest first, ONLY where the current value is still ours (the planned value or the re-read taken right after our set). Returns {failed, skipped}: skipped = the value is
 * neither ours nor the prior (somebody else changed it, or the CLI normalised it): left alone and REPORTED, never counted as success. */
async function restoreWrites(run, writes, log) {
  const failed = [], skipped = [];
  for (const w of [...writes].reverse()) {
    const cur = await readConfig(run, w.path); if (cur.state === "error") { failed.push(w.path); continue; }
    if (sameState(cur, w.prior)) continue;                                                            // never applied, or already restored
    if (!(sameState(cur, stateOf(w)) || (w.after && w.after.state !== "unknown" && sameState(cur, w.after)))) { skipped.push(w.path); continue; }
    let ops; try { ops = undoOps(w, cur.state); } catch (e) { failed.push(`${w.path} (${e.message})`); continue; }
    for (const op of ops) { const r = op.unset ? await run(["config", "unset", op.unset]) : await setJson(run, op.set, op.value); if (r?.code !== 0) { failed.push(op.unset ?? op.set); break; } }
  }
  if (failed.length || skipped.length) log.warn?.("hq-agents", `restore incomplete. failed: [${failed.join(", ")}] skipped (changed by someone else or normalised, left alone): [${skipped.join(", ")}]: check the config by hand`);
  return { failed, skipped };
}
/** restore + `config validate`; the journal goes away only when nothing was skipped or failed and validate exited 0. */
async function rollback(run, writes, ctx) {
  const { failed, skipped } = await restoreWrites(run, writes, ctx.log); const v = await run(["config", "validate"]); const ok = !failed.length && !skipped.length && v?.code === 0;
  if (v?.code !== 0) ctx.log.warn?.("hq-agents", `config validate after the restore exited ${v?.code}: the journal is kept`);
  if (ok) await unlink(ctx.journalPath).catch((e) => ctx.log.warn?.("hq-agents", `could not delete the journal (${e.code})`));
  return { ok, failed, skipped, validateCode: v?.code };
}
async function quarantine(ctx, tag) { const to = `${ctx.journalPath}.${tag}-${ctx.now()}`; await rename(ctx.journalPath, to); return basename(to); }
/** Repair a run that was killed. Runs on every start under the lock, before the switches are acted on. {state:"none"|"expired"|"repaired"} or {state:"stop", why, failed?, skipped?}. */
async function replayJournal(run, ctx) {
  let raw; try { raw = await readSmall(ctx.journalPath, JOURNAL_MAX_BYTES); } catch (e) { if (e.code === "ENOENT") return { state: "none" }; return { state: "stop", why: `the journal cannot be read (${e.code ?? e.message}): nothing written, nothing deleted` }; }
  const digest = createHash("sha256").update(raw).digest("hex").slice(0, 16);
  if (ctx.env?.[DISCARD_ENV] === digest) { const to = await quarantine(ctx, "discarded"); ctx.log.warn?.("hq-agents", `the journal was moved aside to ${to} on the owner's request (${DISCARD_ENV}); remove the variable`); return { state: "none" }; }
  const stop = (why) => ({ state: "stop", why: `${why}: nothing written, nothing deleted; after checking the config by hand set ${DISCARD_ENV}=${digest} once to move the journal aside` });
  let j; try { j = JSON.parse(raw); } catch { return stop("the journal is not valid JSON"); }
  const bad = validateJournal(j, ctx); if (bad) return stop(`the journal is not acceptable (${bad})`);
  if (ctx.now() > j.expires) { const to = await quarantine(ctx, "expired"); ctx.log.warn?.("hq-agents", `a journal older than ${JOURNAL_TTL_MS / 3600_000} h was moved aside to ${to} and NOT replayed; the config may be half-applied: check it`); return { state: "expired" }; }
  ctx.log.warn?.("hq-agents", `a previous run did not finish: replaying its journal (${j.writes.length} write(s))`);
  const r = await rollback(run, j.writes, ctx);
  if (!r.ok) return { state: "stop", why: "a previous run left the config in an unverified state; it was NOT touched further (journal kept)", failed: r.failed, skipped: r.skipped };
  return { state: "repaired" };
}

/** Apply. Returns {changed, written, seeded, error?, locked?, failed?, skipped?}. Never throws. opts.lock = the wrapper-wide lock handle when the caller already holds it. */
export async function applyHqAgents(run, env = process.env, log = console, opts = {}) {
  try { return await applyInner(run, env, log, opts); }
  catch (err) { const msg = String(err?.message ?? err); try { log.warn?.("hq-agents", `error (${msg}); nothing further done`); } catch { /* the logger must not throw either */ } return { changed: false, written: [], seeded: [], error: msg }; }
}
const inside = (parent, child) => { const r = relative(parent, child); return r === "" || (r !== ".." && !r.startsWith(`..${sep}`) && !isAbsolute(r)); };
async function applyInner(run, env, log, { appDir = env?.BASHT_APP_DIR || "/app", dataDir = env?.OPENCLAW_DATA_DIR || "/data", io = { readFile, seedWorkspace }, now = Date.now, lock = null, sys, lockWaitMs = 0, test = {} } = {}) {
  const base = () => ({ changed: false, written: [], seeded: [] });
  const stop = (why, extra = {}) => { log.warn?.("hq-agents", `not applied (${why}); nothing written`); return { ...base(), error: why, ...extra }; };
  const pathsOk = isAbsolute(appDir) && isAbsolute(dataDir), journalPath = join(dataDir, WRAPPER_DIR, JOURNAL_FILE);
  let journalThere = false; if (pathsOk) { try { await lstat(journalPath); journalThere = true; } catch (e) { journalThere = e.code !== "ENOENT"; } }
  const p = parseAgentsEnv(env);
  if (!journalThere) { if (p.none) return base(); if (p.error) return stop(p.error); }    // inert: no switch and no journal = no read, no write, no lock
  if (!pathsOk) return stop("appDir and dataDir must be absolute paths");
  if (inside(dataDir, appDir)) return stop("appDir must not be inside dataDir (an agent could supply its own spec)");
  const root = join(dataDir, "hq-agents");

  const work = async (lk) => {
    const known = new Set((await readdir(join(appDir, "hq-agents")).catch(() => [])).filter((x) => ID_RE.test(x) && !PROTECTED.includes(x)));
    const ctx = { known, dataDir, tok: validToken(env), secrets: secretValues(env), now, log, env, journalPath };
    // 1. repair a killed run first, on every start, whatever the switches say
    const rp = await replayJournal(run, ctx);
    if (rp.state === "stop") { log.warn?.("hq-agents", rp.why); return { ...base(), error: rp.why, ...(rp.failed ? { failed: rp.failed, skipped: rp.skipped } : {}) }; }
    if (p.none) return { ...base(), ...(rp.state === "repaired" ? { repaired: true } : {}) };
    if (p.error) return stop(p.error);
    if (!(await lk.held())) return stop("the wrapper lock is no longer held");
    // 2. read everything, stop before any write on anything unexpected
    for (const id of p.remove) if (!known.has(id)) return stop(`${id} has no shipped spec: it cannot be removed here`);
    const specs = {};
    for (const id of p.ids) {
      let s; try { s = JSON.parse(await io.readFile(join(appDir, "hq-agents", id, "spec.json"), "utf8")); } catch { return stop(`no readable spec for ${id}`); }
      if (!isObj(s) || s.id !== id || !isObj(s.entry) || !known.has(id)) return stop(`spec of ${id} is malformed`);
      if (s.gateway !== p.gateway) return stop(`${id} belongs to ${s.gateway}, this gateway is ${p.gateway}`);
      if (!Object.keys(s.entry).every((k) => ENTRY_KEYS.includes(k)) || (s.entry.tools !== undefined && !toolsOk(s.entry.tools)) || (s.entry.subagents !== undefined && !subagentsOk(s.entry.subagents)) || !plain(s.entry, ctx.secrets)) return stop(`spec of ${id} has keys or values outside what this module may write`);
      specs[id] = s;
    }
    const cur = {}; for (const id of [...p.ids, ...p.remove]) cur[id] = await readConfig(run, entryKey(id));
    for (const [id, c] of Object.entries(cur)) { if (c.state === "error") return stop(`${entryKey(id)} could not be read (${c.why})`); if (c.state === "value" && (!isObj(c.value) || hasMask(c.value))) return stop(`${entryKey(id)} is not a plain readable object (masked or malformed)`); }
    const hooksCur = await readConfig(run, "hooks");
    if (hooksCur.state === "error") return stop(`hooks could not be read (${hooksCur.why})`);
    if (hooksCur.state === "value" && hasMask(hooksCur.value)) return stop("hooks carries a redaction marker: not readable, nothing written");
    if (hooksCur.state === "value" && hooksCur.value?.token === HOOKS_REF && !p.tokenSet) return stop(`hooks.token references ${HOOKS_TOKEN_ENV} but the variable is empty: the gateway would not start with it; restore the variable (nothing changed)`);
    if (p.ids.length && !p.tokenSet) log.warn?.("hq-agents", `${AGENTS_ENV} is set but ${HOOKS_TOKEN_ENV} is not: the agents are provisioned WITHOUT hooks (no webhook routing)`);
    const writes = [];
    try {
      const hp = p.ids.length && !p.tokenSet ? { writes: [] } : planHooks(hooksCur, p.ids, p.remove, log); if (hp.stop) return stop(hp.stop);
      for (const id of p.ids) writes.push(...planAgent(id, specs[id], cur[id], dirOf(dataDir, id), p.model, p.fallbacks, log));
      for (const id of p.remove) if (cur[id].state === "value") writes.push({ path: entryKey(id), value: null, unset: true, prior: cur[id] });
      writes.push(...hp.writes);
    } catch (e) { if (e instanceof PlanError) return stop(e.message); throw e; }
    for (const w of writes) { const bad = validateWrite(w, ctx); if (bad) return stop(`${shown(w.path)} is outside what this module may write or back up (${bad})`); }   // the planner obeys the same allow-list as a journal
    // 3. journal, then write leaf by leaf (re-reading after each), then validate. Any exception after the journal exists puts back what was written.
    const written = []; let journaled = false;
    const undo = async (why) => { try { const rb = await rollback(run, writes, ctx); return { ...base(), error: why, ...(rb.ok ? {} : { failed: rb.failed, skipped: rb.skipped }) }; } catch (e) { log.warn?.("hq-agents", `rollback threw (${e?.message ?? e}); journal kept`); return { ...base(), error: why, failed: ["(rollback threw)"], skipped: [] }; } };
    try {
      if (writes.length) {
        const gen = rnd(), ts = now();
        if (!(await lk.held())) return stop("the wrapper lock is no longer held");
        await saveJournal(ctx, gen, ts, writes); journaled = true;
        for (const w of writes) {
          if (!(await lk.held())) { log.warn?.("hq-agents", "the wrapper lock was lost mid-run: no further writes; the journal is kept for the next start"); return { ...base(), error: "the wrapper lock was lost mid-run" }; }
          const r = w.unset ? await run(["config", "unset", w.path]) : await setJson(run, w.path, w.value);
          if (r?.code !== 0) { log.warn?.("hq-agents", `config ${w.unset ? "unset" : "set"} ${w.path} failed (exit=${r?.code}); putting back`); return await undo(`${w.path} exit ${r?.code}`); }
          written.push(w);
          const rr = await readConfig(run, w.path); w.after = rr.state === "unset" ? { state: "unset" } : rr.state === "value" && plain(rr.value, ctx.secrets) ? { state: "value", value: rr.value } : { state: "unknown" };
          await saveJournal(ctx, gen, ts, writes);
        }
      }
      const v = await run(["config", "validate"]);
      if (v?.code !== 0) {
        if (!written.length) { log.warn?.("hq-agents", "the config does not validate (nothing of this run is written): left as is"); return { ...base(), error: `config validate exit ${v?.code}` }; }
        log.warn?.("hq-agents", `config validate failed (exit=${v?.code}); putting back ${written.length} change(s)`); return await undo(`config validate exit ${v?.code}`);
      }
    } catch (e) { log.warn?.("hq-agents", `error (${e?.message ?? e}); putting back ${written.length} change(s)`); return journaled ? await undo(String(e?.message ?? e)) : { ...base(), error: String(e?.message ?? e) }; }
    if (writes.length) await unlink(journalPath).catch((e) => log.warn?.("hq-agents", `could not delete the journal (${e.code}): the next start will replay it and re-apply`));
    // 4. only now the filesystem: one agent's trouble never blocks the others or the config
    const seeded = [];
    for (const id of p.ids) {
      const ws = cur[id].state === "value" && typeof cur[id].value.workspace === "string" ? cur[id].value.workspace : dirOf(dataDir, id);
      if (ws !== dirOf(dataDir, id)) { log.warn?.("hq-agents", `${id}: its workspace is configured elsewhere (${shown(ws)}): not seeded`); continue; }
      try { seeded.push(...(await io.seedWorkspace(join(appDir, "hq-agents", id, "workspace"), dirOf(dataDir, id), root, test.seed)).map((f) => `${id}/${f}`)); } catch (e) { log.warn?.("hq-agents", `${id}: workspace not seeded (${e?.message ?? e}); the other agents are unaffected`); }
    }
    log.info?.("hq-agents", written.length ? `applied (${written.map((w) => w.path).join(", ")}); workspaces seeded: ${seeded.length} file(s)` : "already in place; nothing written");
    return { changed: written.length > 0, written: written.map((w) => w.path), seeded };
  };

  if (lock) return await work(lock);                                       // the caller (server.js) holds the wrapper-wide lock
  const res = await withWrapperLock(dataDir, work, { now, sys, waitMs: lockWaitMs });
  if (res.locked) { log.warn?.("hq-agents", "another start holds the lock: skipped (nothing written)"); return { ...base(), locked: true }; }
  if (res.error) { if (res.phase === "run") throw res.cause; return stop(`the lock or its directory is unusable (${res.error})`); }
  return res.value;
}
