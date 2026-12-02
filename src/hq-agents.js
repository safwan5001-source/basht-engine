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
// What is true, and tested (src/hq-agents.test.mjs, src/wrapper-lock.test.mjs; src/hq-agents.realcli.test.mjs against a real OpenClaw CLI when OPENCLAW_PACKAGE_ROOT is set):
//  1. Inert: without the switches and without a journal nothing is read, written or locked. `main` is never created, changed or removed: every config path this module writes
//     (planner output AND every journal entry on replay) must pass one allow-list (agents.entries.<shipped spec id, never main>[.<known key>] and the exact hooks paths) with a strict
//     value shape. For a journal what matters is the PRIOR (that is what a restore writes): see 4. Before the first write `agents list --json` must show main as the default agent (and
//     nobody else), and before the commit main's default status, model and entry (workspace aside) must be exactly as they were, else everything is put back. OpenClaw's OWN
//     normalisation when the first extra entry appears (agents.defaults.systemAgent, agents.ownership, agents.entries.main.workspace) is the CLI's, is not journaled and is never undone.
//     (OpenClaw's hooks.allowedAgentIds also covers the default-agent path, so a hook that falls back to main is refused while the list holds only HQ ids; the checks above are the
//     defence in depth.)
//  2. Fail closed before any write: bad switches, unknown spec, other gateway, an unreadable or masked value, hooks that are not ours (also: another defaultSessionKey, mappings, presets,
//     a prefix outside hook:hq:, a listed id without an entry), an existing entry with a key a shipped agent lacks (agentDir, default, env...) or a workspace that is not its own directory,
//     an unknown `tools.*` or `subagents.*` key, a spec or a prior of an unexpected shape, or a config that does not validate BEFORE the first write all stop the run with nothing
//     written. Only the literal `${BASHT_HQ_HOOKS_TOKEN}` is ever written for the token (a marker printed in its place by the CLI is read as that reference, at hooks.token only, and
//     never written back); a value read back is persisted only after the secret check; error text is redacted (this process's secret-named env values of 20+ chars that are not paths or
//     URLs, secret shapes) BEFORE it is cut. A `run` that goes through a shell would expand the reference (server.js uses spawn without a shell, checked statically; the token value never
//     appears in any argv: tested).
//  3. An existing entry gets only missing seed keys, plus per-field tool-policy corrections. Policy: a field is kept when it is tighter than or equal to the spec (profile: the spec's own
//     value or "minimal"; alsoAllow subset; deny superset; objects: NO key the spec lacks, scalars equal, lists subset; an owner `allow` only inside the spec's alsoAllow and not denied;
//     subagents.allowAgents subset); a looser or unprovable field, or a known tools key the spec lacks, is corrected (unset) with a warning.
//  4. Crash recovery. Before the first write (and after the baseline `config validate` passed) a journal (allow-listed paths, strict shapes, 24 h expiry, committed flag) is saved atomically
//     in <dataDir>/.basht-wrapper/ (0700, not in any agent's workspace tree) and re-saved after each set with the value re-read right after it. EVERY journal is signed (HMAC, key = a random
//     32-byte file in that dir, created with the first journal; the hooks token plays no part): an unsigned, wrongly signed or tampered journal is never replayed. It is replayed on EVERY
//     start under the wrapper lock, before the switches are acted on. EVERY RESTORE STEP IS ONE CLI CALL (an unset, or a set of one validated value), so a kill can only leave each path at
//     the written or at the prior value, and a replay continues from whatever is left: there is no partial state to recover from. (A leaf-by-leaf restore of a removed entry was considered
//     and rejected: a kill between its calls leaves an HQ agent without tool policy. An entry is restored whole only if it carries nothing a shipped agent does not, has its own workspace,
//     and a tool policy and subagents at least as tight as the spec: `removableReason`.) A restore never loosens: tool/subagent fields written by a run stay when their prior is unset or
//     not provably as tight as the spec, and a workspace is never un-set; such KEPT writes count as ours: if `config validate` still fails the journal is kept and reported. The lock is
//     re-checked before every restore step and before the journal is deleted or moved. After validate passes and main is verified, the journal is marked committed BEFORE it is
//     unlinked, and a committed journal is deleted (after the signature check) without restoring anything or checking the allow-list; an expired one is moved aside the same way. An invalid
//     journal stops the module: nothing written, nothing deleted. Owner escape hatch: BASHT_HQ_AGENTS_DISCARD_JOURNAL=<digest in the log>, or `unreadable:<ino>-<size>-<mtime>` (bound to that
//     very file) when it cannot even be read, moves it aside, once.
//  5. One lock (src/wrapper-lock.js) around every config-writing step of a start (server.js passes its handle in; stand-alone calls take their own). Two overlapping starts never both hold
//     it; a lock left by a killed run (also after PID reuse) is taken over; a running holder is never stale by age; held() is checked before every journal save, write and restore.
//  6. REMOVE: the hooks change comes BEFORE the entry is unset (a kill in between leaves an entry that no hook names, never the reverse); it never leaves hooks enabled with an empty
//     allowedAgentIds (hooks.enabled=false instead; re-enable by hand), and only ids named in the REMOVE list leave the list: an id the owner added stays.
//  7. Workspaces are seeded after validate and commit: an exclusive mkdir inside the <id> directory held open without following links (or an existing plain directory), the shipped files that
//     are missing are copied through a handle with COPYFILE_EXCL, then a completion marker is written in the wrapper dir. A swapped directory is never followed, nothing is replaced or
//     overwritten, a killed or failed seed is continued at the next start, and once finished a file the owner deleted never comes back (delete the workspace directory to seed again).
//  8. Never throws: the whole body is wrapped; any error is returned as {error} and the gateway starts.
// NOT guaranteed (residual): the wrapper and every agent run as one OS user, so an agent that can run code as that user (main with exec) can read the journal key and the env, or replace
// anything; the signature stops forgery by agents limited to their workspace. hooks.allowedAgentIds priors of a journal are not limited to shipped ids. Other steps that run under the same
// lock before this one may change the same paths (a replay then reports them as skipped). The window between the lock check and the next write. A CLI that normalises values after our
// re-read makes a rollback report "skipped" (journal kept). A resolved secret under an innocuous key is detected only by shape, key name and equality with this process's secret-named env
// values. A kill between the final validate and the commit marker undoes a finished run. How OpenClaw routes a hook that names no agent is documented, not verified here.
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, constants } from "node:fs";
import { copyFile, lstat, mkdir, open, readdir, readFile, realpath, rename, unlink } from "node:fs/promises";
import { basename, dirname, isAbsolute, join, relative, sep } from "node:path";
import { parseConfigGet } from "./agent-admin-tools.js";
import { readConfig, sameJson } from "./protection-plugins.js";
import { WRAPPER_DIR, withWrapperLock } from "./wrapper-lock.js";

export const AGENTS_ENV = "BASHT_HQ_AGENTS", REMOVE_ENV = "BASHT_HQ_AGENTS_REMOVE", GATEWAY_ENV = "BASHT_HQ_GATEWAY", MODEL_ENV = "BASHT_HQ_AGENT_MODEL", FALLBACKS_ENV = "BASHT_HQ_AGENT_FALLBACKS", HOOKS_TOKEN_ENV = "BASHT_HQ_HOOKS_TOKEN", DISCARD_ENV = "BASHT_HQ_AGENTS_DISCARD_JOURNAL";
export const ID_RE = /^[a-z][a-z0-9_-]{1,31}$/; export const MODEL_RE = /^[a-z0-9][a-z0-9._-]{0,40}\/[A-Za-z0-9][A-Za-z0-9._:-]{0,80}$/;
export const TOKEN_RE = /^[A-Za-z0-9._~+/=:@%^*!#,-]{24,512}$/;
export const PROTECTED = Object.freeze(["main"]); export const MASK = "__OPENCLAW_REDACTED__"; export const MIN_TOKEN = 24;
export const JOURNAL_FILE = "hq-agents.journal.json", JOURNAL_TTL_MS = 24 * 3600_000; const JOURNAL_MAX_BYTES = 1 << 20, FUTURE_SKEW_MS = 60_000;
const SEED_ONCE = ["name", "identity", "workspace", "model", "skills", "memory", "params"]; const ENFORCED = ["tools", "subagents"]; const ENTRY_KEYS = [...SEED_ONCE, ...ENFORCED];
const TOOL_KEYS = ["profile", "allow", "alsoAllow", "deny", "fs", "elevated", "agentToAgent"]; const PROFILES = ["minimal", "messaging", "coding", "full"];   // tightest first
const SEG_RE = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/, SAFE_ITEM = /^[A-Za-z0-9_.:*/-]{1,128}$/, HID_ITEM = /^[A-Za-z0-9_-]{1,64}$/, PFX_ITEM = /^hook:hq:[A-Za-z0-9:_-]{0,50}$/, REF_RE = /^\$\{[A-Z][A-Z0-9_]{1,63}\}$/;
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
  if (ids.length) { if (!MODEL_RE.test(model)) return { error: `${MODEL_ENV} must be provider/model` }; if (!fallbacks.length || fallbacks.some((f) => !MODEL_RE.test(f))) return { error: `${FALLBACKS_ENV} must list provider/model fallbacks (explicit, never empty)` }; if (fallbacks.length > 8) return { error: `${FALLBACKS_ENV} lists more than 8 fallbacks` }; }
  const raw = env?.[HOOKS_TOKEN_ENV], tok = typeof raw === "string" ? raw : "";
  if (tok !== "") {
    if (tok !== tok.trim()) return { error: `${HOOKS_TOKEN_ENV} has leading or trailing whitespace` };
    if (!TOKEN_RE.test(tok)) return { error: `${HOOKS_TOKEN_ENV} must be ${MIN_TOKEN}-512 characters of [A-Za-z0-9._~+/=:@%^*!#,-] (no whitespace)` };
  }
  return { ids, remove, gateway, model, fallbacks, hooks: tok !== "", tokenSet: tok !== "" };
}

// ---- values that may be persisted or written: shape, secrets, allow-list ----
/** Does anything in v look like a redaction marker, a secret shape, a literal under a secret-ish key, or a literal env/headers value? (a ${VAR} reference is fine) */
export function looksSecret(v, key = "", envish = false, secrets = []) {
  if (typeof v === "string") return v.includes(MASK) || SECRET_SHAPES.test(v) || (v !== "" && !REF_RE.test(v) && (SECRETISH_KEY.test(key) || envish)) || secrets.some((x) => v.includes(x));   // secrets: the values of this process's secret-named env vars (a RESOLVED ${VAR})
  if (Array.isArray(v)) return v.some((x) => looksSecret(x, key, envish, secrets));
  if (isObj(v)) return Object.entries(v).some(([k, x]) => looksSecret(x, k, envish || ENVISH_KEY.test(k), secrets));
  return false;
}
const SECRET_ENV_NAME = /TOKEN|SECRET|PASSW|API_?KEY|CREDENTIAL|PRIVATE_?KEY|AUTH/i;
/** Values of the secret-named env vars (20+ chars, no paths or URLs): if one shows up inside a value read back from the CLI, the CLI printed a resolved ${VAR}. Never logged or stored. */
export const secretValues = (env) => Object.entries(env ?? {}).filter(([k, v]) => SECRET_ENV_NAME.test(k) && typeof v === "string" && v.length >= 20 && !v.startsWith("/") && !v.includes("://") && !/^[A-Za-z]:[\\/]/.test(v)).map(([, v]) => v);     // 20+ chars, not a path or URL (OAUTH_CALLBACK_URL, SOME_AUTH_DIR...)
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
const subagentsOk = (s) => isObj(s) && Object.keys(s).length === 1 && strList(s.allowAgents, { max: 100, item: HID_ITEM }) && idsListOk(s.allowAgents);   // never main, never "*"
const modelAnyOk = (m) => (typeof m === "string" ? MODEL_RE.test(m) : isObj(m) && Object.keys(m).every((k) => k === "primary" || k === "fallbacks") && typeof m.primary === "string" && MODEL_RE.test(m.primary) && (m.fallbacks === undefined || (Array.isArray(m.fallbacks) && m.fallbacks.length <= 8 && m.fallbacks.every((f) => typeof f === "string" && MODEL_RE.test(f)))));
/** Why a whole entry read back from the CLI may NOT be journaled and written back later (null = it may). The restore is ONE `config set` of this value, so it must be safe to write verbatim:
 * only keys a shipped agent carries, its workspace (if any) is its own directory, and its tool policy and subagents are at least as tight as the shipped spec (a restore never
 * brings back a looser HQ agent), nothing secret-looking or resolved. */
function removableReason(e, id, ctx) {
  if (!isObj(e)) return "the entry is not an object";
  const bad = Object.keys(e).find((k) => !ENTRY_KEYS.includes(k)); if (bad) return `it has the key ${shown(bad)}, which a shipped agent does not carry: remove it by hand`;
  if (e.workspace !== undefined && e.workspace !== dirOf(ctx.dataDir, id)) return "its workspace is not this agent's own directory";
  if (e.model !== undefined && !modelAnyOk(e.model)) return "its model has an unexpected shape";
  if (e.name !== undefined && !(typeof e.name === "string" && e.name.length <= 200)) return "its name has an unexpected shape";
  const sp = ctx.specs?.[id]; if (!isObj(sp)) return "the shipped spec of this agent is not available to check it against";
  if (sp.tools !== undefined && !(toolsOk(e.tools) && tighterOrEqual(e.tools, sp.tools))) return "its tool policy is missing or looser than the shipped one (run BASHT_HQ_AGENTS for it first, or fix by hand)";
  if (sp.subagents !== undefined && !(subagentsOk(e.subagents) && subset(e.subagents.allowAgents, sp.subagents.allowAgents))) return "its subagents setting is missing or looser than the shipped one";
  if (!plain(e, ctx.secrets)) return "it contains something that looks like a secret or a resolved/masked value, or is too large";
  return null;
}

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
// OpenClaw keeps its OWN internal-hook settings (e.g. hooks.internal.entries.session-memory) in the same `hooks` object. They are not ours and never become ours: a whole-object write may carry
// `internal` ONLY as an unchanged copy of what the prior held (anything else, or an `internal` the prior did not have, is refused), and a restore puts the prior back whole, `internal` included.
const hooksWholeOk = (v, known, internal) => isObj(v) && Object.keys(v).filter((k) => k !== "internal").sort().join() === "allowRequestSessionKey,allowedAgentIds,allowedSessionKeyPrefixes,defaultSessionKey,enabled,path,token"
  && Object.hasOwn(v, "internal") === (internal !== undefined) && (internal === undefined || sameJson(v.internal, internal)) && v.enabled === true && v.token === HOOKS_REF && v.path === "/hooks" && v.allowRequestSessionKey === true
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
      if (unset) { if (w.value !== null) return "a removal carries a value"; if (pU) return "a removal needs the prior entry"; const r = removableReason(pv, k.id, ctx); return r ? `entry cannot be backed up safely: ${r}` : null; }
      if (!pU) return "a create needs prior unset"; { const v = w.value; if (!isObj(v) || !Object.keys(v).every((x) => ENTRY_KEYS.includes(x))) return "entry has keys outside the allow-list"; if (v.workspace !== dirOf(ctx.dataDir, k.id)) return "workspace is not this agent's directory"; if (!modelOk(v.model)) return "model malformed"; if (v.tools !== undefined && !toolsOk(v.tools)) return "tools malformed"; if (v.subagents !== undefined && !subagentsOk(v.subagents)) return "subagents malformed"; return plain(v, ctx.secrets) ? null : "entry value looks secret or is too large"; }
    case "leaf": {
      if (unset || !pU) return "a seed leaf is created from unset"; const v = w.value;
      if (k.key === "workspace") return v === dirOf(ctx.dataDir, k.id) ? null : "workspace is not this agent's directory"; if (k.key === "model") return modelOk(v) ? null : "model malformed";
      if (k.key === "tools") return toolsOk(v) ? null : "tools malformed"; if (k.key === "subagents") return subagentsOk(v) ? null : "subagents malformed"; if (k.key === "name" && !(typeof v === "string" && v.length <= 200)) return "name malformed"; return plain(v, ctx.secrets) ? null : "value looks secret or is too large"; }
    case "tool":
      if (unset) return w.value === null && !pU && toolValueOk(k.key, pv) ? null : "a tools field can only be unset with its prior value";
      return toolValueOk(k.key, w.value) && (pU || toolValueOk(k.key, pv)) ? null : "tool policy value malformed";
    case "suba": return !unset && strList(w.value, { max: 100, item: HID_ITEM }) && idsListOk(w.value) && (pU || (strList(pv, { max: 100, item: HID_ITEM }) && idsListOk(pv))) ? null : "subagents.allowAgents malformed";
    case "hooks": {
      const keep = !pU && isObj(pv) && Object.keys(pv).length === 1 && isObj(pv.internal) && plain(pv.internal, ctx.secrets) ? pv.internal : undefined;   // the prior may be OpenClaw's own `internal` and nothing else
      return !unset && (pU || keep !== undefined) && hooksWholeOk(w.value, ctx.known, keep) ? null : "hooks value is not the one this module creates"; }
    case "hids": return !unset && !pU && idsListOk(w.value) && idsListOk(pv) ? null : "hooks.allowedAgentIds malformed (main, '*' and odd ids are refused)";
    case "hpfx": return !unset && !pU && strList(w.value, { max: 50, item: PFX_ITEM }) && strList(pv, { max: 50, item: PFX_ITEM }) ? null : "hooks.allowedSessionKeyPrefixes malformed";
    case "hen": return !unset && w.value === false && !pU && pv === true ? null : "hooks.enabled may only go from true to false";
  }
  return "unhandled kind";
}

// ---- tool policy: per field, "tighter than or equal to the spec" ----
const subset = (a, b) => Array.isArray(a) && Array.isArray(b) && a.every((x) => b.includes(x));
/** Is the current value of one tools field (that the spec also has) at least as tight as the spec's? Absent: tighter for alsoAllow only (nothing extra allowed); looser for the rest.
 * profile: only the spec's own value or "minimal" (profiles are not assumed to nest); objects: no key the spec does not have, scalars equal, lists subset. */
export function toolVerdict(k, cur, want) {
  if (cur === undefined) return k === "alsoAllow";
  if (k === "profile") return cur === want || cur === "minimal";
  if (k === "alsoAllow" || k === "allow") return subset(cur, want);
  if (k === "deny") return subset(want, cur);
  return isObj(cur) && isObj(want) && Object.keys(cur).every((x) => Object.hasOwn(want, x)) && Object.entries(want).every(([x, y]) => (Array.isArray(y) ? subset(cur[x], y) : sameJson(cur[x], y)));
}
/** A tools field the owner set that the spec does not have: acceptable only when provably narrower (allow within the spec's alsoAllow and not denied; extra deny; empty alsoAllow; profile minimal). */
export function extraVerdict(k, cur, want) {
  if (k === "allow") return Array.isArray(cur) && cur.length > 0 && cur.every((x) => (want.alsoAllow ?? []).includes(x) && !(want.deny ?? []).includes(x));
  if (k === "deny") return Array.isArray(cur);
  if (k === "alsoAllow") return Array.isArray(cur) && cur.length === 0;
  if (k === "profile") return cur === "minimal";
  return false;
}
/** Is the whole current tools policy at least as tight as the spec? Every spec field, AND every other key (a TOOL_KEYS member the spec lacks must be provably narrower; an unknown key is never ok). */
export function tighterOrEqual(cur, want) {
  if (!isObj(cur) || !isObj(want)) return false;
  return Object.keys(want).every((k) => toolVerdict(k, cur[k], want[k])) && Object.keys(cur).every((k) => Object.hasOwn(want, k) || (TOOL_KEYS.includes(k) && extraVerdict(k, cur[k], want)));
}
const prior = (v) => (v === undefined ? { state: "unset" } : { state: "value", value: v });

function planTools(id, want, cur, log) {
  const at = (k) => `${entryKey(id)}.tools${k ? `.${k}` : ""}`;
  if (cur === undefined) return [{ path: at(), value: want, prior: { state: "unset" } }];
  if (!isObj(cur)) throw new PlanError(`${at()} is not an object: fix by hand`);
  const unknown = Object.keys(cur).find((k) => !TOOL_KEYS.includes(k)); if (unknown) throw new PlanError(`${at(unknown)} is not part of the shipped tool policy: remove it by hand (nothing written)`);
  const writes = [];
  for (const k of Object.keys(want)) {
    if (toolVerdict(k, cur[k], want[k])) { if (cur[k] !== undefined && !sameJson(cur[k], want[k])) log.warn?.("hq-agents", `${id}: tools.${k} is tighter than the spec: the owner's value is kept`); continue; }
    log.warn?.("hq-agents", `${id}: tools.${k} is looser than the spec (or not provably as tight): corrected`); writes.push({ path: at(k), value: want[k], prior: prior(cur[k]) });
  }
  for (const k of Object.keys(cur)) {
    if (Object.hasOwn(want, k)) continue;
    if (extraVerdict(k, cur[k], want)) log.warn?.("hq-agents", `${id}: tools.${k} narrows the spec: kept`);
    else { log.warn?.("hq-agents", `${id}: tools.${k} is not in the spec and not provably narrower: removed`); writes.push({ path: at(k), value: null, unset: true, prior: prior(cur[k]) }); }
  }
  return writes;
}
function planSubagents(id, want, cur, log) {
  const p = `${entryKey(id)}.subagents`;
  if (cur === undefined) return [{ path: p, value: want, prior: { state: "unset" } }];
  if (!isObj(cur)) throw new PlanError(`${p} is not an object: fix by hand`);
  const extra = Object.keys(cur).find((k) => k !== "allowAgents"); if (extra) throw new PlanError(`${p}.${extra} is not part of the shipped subagents setting: remove it by hand (nothing written)`);
  if (cur.allowAgents !== undefined && subset(cur.allowAgents, want.allowAgents)) { if (!sameJson(cur.allowAgents, want.allowAgents)) log.warn?.("hq-agents", `${id}: subagents.allowAgents is tighter than the spec: kept`); return []; }
  log.warn?.("hq-agents", `${id}: subagents.allowAgents is looser than the spec (or absent): corrected`); return [{ path: `${p}.allowAgents`, value: want.allowAgents, prior: prior(cur.allowAgents) }];
}
/** Leaf writes for one agent. Pure. A missing entry is created whole; an existing one gets only missing seed-once keys and per-field tool/subagent corrections. */
export function planAgent(id, spec, cur, ws, model, fallbacks, log = {}) {
  const want = { ...structuredClone(spec.entry), workspace: ws, model: { primary: model, fallbacks: [...fallbacks] } };
  if (cur.state === "unset") return [{ path: entryKey(id), value: want, prior: cur }];
  const writes = [], e = cur.value;
  const foreign = Object.keys(e).find((k) => !ENTRY_KEYS.includes(k)); if (foreign) throw new PlanError(`${entryKey(id)} has the key ${shown(foreign)}, which a shipped agent does not carry (e.g. agentDir, default, env could share main's identity): remove it by hand; nothing written`);
  if (e.workspace !== undefined && e.workspace !== ws) throw new PlanError(`${entryKey(id)}.workspace is ${shown(e.workspace)}, not this agent's own directory: fix it by hand (an HQ agent must never share another agent's workspace); nothing written`);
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
  const h0 = cur.value; if (!isObj(h0)) return { stop: "hooks is not a JSON object" };
  // `internal` is OpenClaw's own (internal hook handlers such as session-memory): preserved untouched, never judged as ours. Only a plain object is accepted there.
  const hasInternal = Object.hasOwn(h0, "internal"), { internal, ...h } = h0;
  if (hasInternal && !isObj(internal)) return { stop: "hooks.internal is not a plain object: merge by hand" };
  if (hasInternal && Object.keys(h).length === 0) {   // nothing but OpenClaw's own settings: create ours next to them (prior = the whole object, so a restore puts exactly that back)
    return ids.length ? { writes: [{ path: "hooks", value: { enabled: true, token: HOOKS_REF, path: "/hooks", allowRequestSessionKey: true, defaultSessionKey: "hook:hq:unbound", allowedAgentIds: [...ids], allowedSessionKeyPrefixes: ["hook:hq:"], internal: structuredClone(internal) }, prior: cur }] } : { writes: [] };
  }
  if (!ids.length && h.enabled === false && h.token === HOOKS_REF && h.path === "/hooks") return { writes: [] };   // a REMOVE-only run after this module itself disabled hooks (the last id left): nothing to do, no noise on every start
  if (h.enabled !== true || h.token !== HOOKS_REF || h.path !== "/hooks" || h.allowRequestSessionKey !== true) return { stop: "hooks already configured differently (not ours, or disabled): merge by hand" };
  if (h.defaultSessionKey !== "hook:hq:unbound" || !Object.keys(h).every((k) => ["enabled", "token", "path", "allowRequestSessionKey", "defaultSessionKey", "allowedAgentIds", "allowedSessionKeyPrefixes"].includes(k))) return { stop: "hooks has a default session key, mappings, presets or other keys this module did not create: not ours, merge by hand" };
  const ag = h.allowedAgentIds, pf = h.allowedSessionKeyPrefixes;
  if (!Array.isArray(ag) || ag.includes("*") || !idsListOk(ag)) return { stop: "hooks.allowedAgentIds is absent, '*', routes to main or is malformed: not ours" };
  if (!Array.isArray(pf) || !strList(pf, { max: 50, item: PFX_ITEM })) return { stop: "hooks.allowedSessionKeyPrefixes is absent, malformed or has a prefix outside hook:hq: : not ours" };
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
const gone = (e) => { if (e.code === "ENOENT") return false; throw e; };
/** Seed <dstDir>=<root>/<id>/workspace from srcDir. The <id> directory is held open without following links; the workspace is created with an EXCLUSIVE mkdir inside it (or an existing
 * plain directory is used), opened without following links, and the shipped files that are MISSING are copied into it through that handle (COPYFILE_EXCL: nothing is ever overwritten,
 * nothing is ever replaced). Only when all of them are there, a completion marker `marker` (a file in the private wrapper dir, outside any agent's reach) is written. With the marker
 * present and the workspace there, nothing is touched again (a file the owner deleted never comes back; delete the workspace directory to seed again). Without the marker, a seed that was
 * killed or hit ENOSPC is simply continued at the next start. Without a `marker` argument (legacy callers) an existing workspace is left entirely alone. Returns the names created.
 * `test` hooks are for tests. */
export async function seedWorkspace(srcDir, dstDir, root, test = {}, marker = null) {
  const idDir = dirname(dstDir), id = basename(idDir);
  if (dirname(idDir) !== root || basename(dstDir) !== "workspace" || !ID_RE.test(id)) throw new Error("seed target is not <root>/<id>/workspace");
  if (!(await lstat(root).then(() => true, gone))) await mkdir(root, { mode: 0o700 }).catch(ignoreExists);
  await plainDir(root, "the hq-agents root");
  const rootFh = await openDir(root);
  try {
    await mkdir(under(rootFh, root, id), { mode: 0o700 }).catch(ignoreExists);
    const idFh = await openDir(under(rootFh, root, id));
    try {
      await test.afterOpen?.();
      const there = await lstat(under(idFh, idDir, "workspace")).then(() => true, gone);
      if (there && !marker) return [];
      if (there && (await lstat(marker).then(() => true, gone))) return [];
      const files = (await readdir(srcDir)).filter((f) => /^[A-Za-z0-9._-]+\.md$/.test(f)).sort(); if (!files.length) return [];
      await test.beforeCreate?.();
      if (!there) { try { await mkdir(under(idFh, idDir, "workspace"), { mode: 0o700 }); } catch (e) { if (e.code !== "EEXIST") throw e; if (!marker) return []; } }
      await test.afterMkdir?.();
      const wsFh = await openDir(under(idFh, idDir, "workspace")), made = [];                  // a link here (swapped in meanwhile) is ELOOP: refused
      try {
        for (const f of files) { const s = await lstat(join(srcDir, f)); if (!s.isFile()) continue; try { await test.beforeCopy?.(f); await copyFile(join(srcDir, f), under(wsFh, dstDir, f), constants.COPYFILE_EXCL); made.push(f); } catch (e) { if (e.code !== "EEXIST") throw e; } }
      } finally { await wsFh.close(); }
      if (marker) { try { const m = await open(marker, "wx", 0o600); await m.writeFile(`${new Date().toISOString()}\n`); await m.close(); } catch (e) { if (e.code !== "EEXIST") throw e; } }
      return made;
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
// Every journal is signed with a random 32-byte key kept in a file in the private wrapper dir (created with the first journal; the hooks token plays no part, so rotating or removing it
// never strands a journal). Whoever cannot read that dir (an agent limited to its workspace) cannot forge a journal.
const canon = (v) => (Array.isArray(v) ? `[${v.map(canon).join(",")}]` : isObj(v) ? `{${Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canon(v[k])}`).join(",")}}` : JSON.stringify(v) ?? "null");
export const deriveJournalKey = (fileKey) => createHmac("sha256", fileKey).update("basht-hq-agents/journal/v3").digest();
export const journalMac = (body, key) => createHmac("sha256", key).update(canon(body)).digest("hex");
/** A short fingerprint of the key's identity (not the key): lets a refusal say "the key or token changed" instead of "bad signature". */
export const journalKid = (key) => createHmac("sha256", key).update("kid").digest("hex").slice(0, 8);
export const KEY_FILE = "hq-agents.journal.key";
/** The random file key, or null if there is none yet (create=true makes it). */
export async function loadFileKey(wrapDir, create) {
  const path = join(wrapDir, KEY_FILE);
  try { const k = await readSmall(path, 64); const b = Buffer.from(k, "hex"); if (b.length !== 32) throw new Error("the journal key file is malformed"); return b; }
  catch (e) {
    if (e.code !== "ENOENT") throw e; if (!create) return null;
    const b = randomBytes(32); const fh = await open(path, "wx", 0o600); try { await fh.writeFile(b.toString("hex")); await fh.sync(); } finally { await fh.close(); } return b;
  }
}
const clean = (w) => ({ path: w.path, value: w.unset ? null : w.value, unset: Boolean(w.unset), prior: w.prior, ...(w.after ? { after: w.after } : {}) });
async function saveJournal(ctx, gen, ts, writes, committed = false) {
  if (!ctx.key) { ctx.key = deriveJournalKey(await loadFileKey(dirname(ctx.journalPath), true)); }
  const body = { v: 3, gen, ts, expires: ts + JOURNAL_TTL_MS, kid: journalKid(ctx.key), baseline: 0, committed, writes: writes.map(clean) };
  await writeAtomic(ctx.journalPath, JSON.stringify({ ...body, mac: journalMac(body, ctx.key) }));
}
/** The envelope: shape, timestamps and the signature (null = fine). The per-write allow-list is `validateJournalWrites`: a committed or expired journal needs only the envelope. */
export function validateEnvelope(j, ctx) {
  if (!isObj(j)) return "not an object"; const { mac, ...body } = j;
  if (Object.keys(body).sort().join() !== "baseline,committed,expires,gen,kid,ts,v,writes" || body.v !== 3) return "unknown shape or version";
  if (body.baseline !== 0) return "no passing baseline validate recorded"; if (typeof body.committed !== "boolean") return "bad committed flag";
  if (typeof body.gen !== "string" || !/^[0-9a-f]{16}$/.test(body.gen)) return "bad generation";
  if (!Number.isFinite(body.ts) || !Number.isFinite(body.expires) || body.expires - body.ts !== JOURNAL_TTL_MS) return "bad timestamps";
  if (body.ts > ctx.now() + FUTURE_SKEW_MS) return "timestamp in the future";
  if (!Array.isArray(body.writes) || body.writes.length < 1 || body.writes.length > 200) return "bad write list";
  if (typeof body.kid !== "string" || !/^[0-9a-f]{8}$/.test(body.kid)) return "bad key id";
  if (!ctx.key) return "the journal key is missing: it cannot be verified";
  if (typeof mac !== "string" || !/^[0-9a-f]{64}$/.test(mac)) return "not signed";
  if (body.kid !== journalKid(ctx.key)) return "signed with another key (the journal key file was replaced since the journal was written)";
  if (!timingSafeEqual(Buffer.from(mac, "hex"), Buffer.from(journalMac(body, ctx.key), "hex"))) return "signature does not match";
  return null;
}
export function validateJournalWrites(j, ctx) { for (const w of j.writes) { const r = validateWrite(w, ctx); if (r) return `entry ${shown(w?.path)}: ${r}`; } return null; }
export const validateJournal = (j, ctx) => validateEnvelope(j, ctx) ?? validateJournalWrites(j, ctx);

// ---- restore (rollback and replay) ----
// Every restore step is ONE CLI call (an `unset` or a `set` of one validated value), so a kill can only ever leave each journaled path either at the written value or at its prior value:
// replay sees "at the prior value" as done and continues with the rest. A restore never brings back something LOOSER than the shipped policy: tool and subagent fields written by this module
// stay (they are only ever tightenings or first-time creations), and a workspace leaf is never un-set; an entry that is put back whole was checked by `removableReason` to be at least as
// tight as the spec. OpenClaw itself normalises the config when the first extra agent entry is written (agents.defaults.systemAgent, agents.ownership, agents.entries.main.workspace): those
// writes are the CLI's, are not in the journal, and are neither undone nor counted as a change of `main` here.
const stateOf = (w) => (w.unset ? { state: "unset" } : { state: "value", value: w.value });
function sameMasked(a, b) {            // a CLI may print a ${REF} as the redaction marker: that matches only where we wrote a reference
  if (typeof a === "string" && a === MASK && typeof b === "string" && REF_RE.test(b)) return true;
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, i) => sameMasked(x, b[i]));
  if (isObj(a) && isObj(b)) { const ka = Object.keys(a); return ka.length === Object.keys(b).length && ka.every((k) => Object.hasOwn(b, k) && sameMasked(a[k], b[k])); }
  return sameJson(a, b);
}
const sameState = (c, x) => Boolean(x) && ((x.state === "unset" && c.state === "unset") || (x.state === "value" && c.state === "value" && sameMasked(c.value, x.value)));
const setJson = (run, path, value) => run(["config", "set", path, JSON.stringify(value), "--strict-json"]);
/** True when putting this write's prior back is a no-go: tool policy whose prior is not provably at least as tight as the shipped spec (or unset, or the spec is unknown), or a workspace leaf. */
function keepWritten(w, k, ctx) {
  if (k.kind === "leaf" && k.key === "workspace") return true;
  const policy = k.kind === "tool" || k.kind === "suba" || (k.kind === "leaf" && (k.key === "tools" || k.key === "subagents")); if (!policy) return false;
  if (w.prior.state !== "value") return true; const sp = ctx.specs?.[k.id], v = w.prior.value; if (!isObj(sp)) return true;
  if (k.kind === "suba") return !(sp.subagents && subset(v, sp.subagents.allowAgents));
  if (k.kind === "leaf" && k.key === "subagents") return !(sp.subagents && subset(v?.allowAgents, sp.subagents.allowAgents));
  if (k.kind === "leaf") return !(sp.tools && tighterOrEqual(v, sp.tools));
  return !(sp.tools && (Object.hasOwn(sp.tools, k.key) ? toolVerdict(k.key, v, sp.tools[k.key]) : extraVerdict(k.key, v, sp.tools)));
}
/** Put back, newest first, ONLY where the current value is still ours (the planned value or the re-read taken right after our set), and only while the lock is still held. Returns {failed,
 * skipped, kept, acted}: skipped = the value is neither ours nor the prior (somebody else changed it, or the CLI normalised it): left alone and REPORTED, never counted as success; kept = a
 * write of this run that is deliberately not put back (policy, workspace): still OURS in the config. */
async function restoreWrites(run, writes, ctx) {
  const failed = [], skipped = [], kept = []; let acted = 0;
  for (const w of [...writes].reverse()) {
    if (ctx.lk && !(await ctx.lk.held())) { failed.push("(the wrapper lock was lost: no further restore)"); break; }
    const cur = await readConfig(run, w.path); if (cur.state === "error") { failed.push(w.path); continue; }
    if (sameState(cur, w.prior)) continue;                                                            // never applied, or already restored
    if (!(sameState(cur, stateOf(w)) || (w.after && w.after.state !== "unknown" && sameState(cur, w.after)))) { skipped.push(w.path); continue; }
    if (keepWritten(w, pathKind(w.path, ctx.known), ctx)) { kept.push(w.path); ctx.log.warn?.("hq-agents", `${w.path}: the value written by this run is kept (its prior is not provably as tight as the shipped policy, or it is a workspace)`); continue; }
    const r = w.prior.state === "unset" ? await run(["config", "unset", w.path]) : await setJson(run, w.path, w.prior.value); acted++;
    if (r?.code !== 0) failed.push(w.path);
  }
  if (failed.length || skipped.length) ctx.log.warn?.("hq-agents", `restore incomplete. failed: [${failed.join(", ")}] skipped (changed by someone else or normalised, left alone): [${skipped.join(", ")}]: check the config by hand`);
  return { failed, skipped, kept, acted };
}
/** restore + `config validate`; the journal goes away only when nothing was skipped or failed and validate exited 0 (or nothing of ours, restored OR kept, is left: then an invalid config is not ours). */
async function rollback(run, writes, ctx) {
  const { failed, skipped, kept, acted } = await restoreWrites(run, writes, ctx); const v = await run(["config", "validate"]);
  const ok = !failed.length && !skipped.length && (v?.code === 0 || (acted === 0 && kept.length === 0));
  if (v?.code !== 0) ctx.log.warn?.("hq-agents", acted || kept.length ? `config validate after the restore exited ${v?.code}${kept.length ? ` while ${kept.join(", ")} of this run stay in the config` : ""}: the journal is kept` : `config validate exits ${v?.code} although nothing of this module is left in the config: not ours`);
  if (ok) { if (ctx.lk && !(await ctx.lk.held())) return { ok: false, failed: ["(the wrapper lock was lost before the journal was deleted)"], skipped, kept, validateCode: v?.code }; await unlink(ctx.journalPath).catch((e) => ctx.log.warn?.("hq-agents", `could not delete the journal (${e.code})`)); }
  return { ok, failed, skipped, kept, validateCode: v?.code };
}
async function quarantine(ctx, tag) { if (ctx.lk && !(await ctx.lk.held())) throw new Error("the wrapper lock is no longer held"); const to = `${ctx.journalPath}.${tag}-${ctx.now()}`; await rename(ctx.journalPath, to); return basename(to); }
/** Repair a run that was killed. Runs on every start under the lock, before the switches are acted on. {state:"none"|"expired"|"repaired"} or {state:"stop", why, failed?, skipped?}. */
async function replayJournal(run, ctx) {
  let raw; try { raw = await readSmall(ctx.journalPath, JOURNAL_MAX_BYTES); }
  catch (e) {
    if (e.code === "ENOENT") return { state: "none" };
    const st = await lstat(ctx.journalPath).catch(() => null), fp = st ? `unreadable:${st.ino}-${st.size}-${Math.floor(st.mtimeMs)}` : "unreadable:none";   // bound to THIS file: a later one needs a new value
    if (ctx.env?.[DISCARD_ENV] === fp) { const to = await quarantine(ctx, "discarded"); ctx.log.warn?.("hq-agents", `an unreadable journal (${e.code ?? e.message}) was moved aside to ${to} on the owner's request; remove ${DISCARD_ENV}`); return { state: "none" }; }
    return { state: "stop", why: `the journal cannot be read (${e.code ?? "error"}): nothing written, nothing deleted; set ${DISCARD_ENV}=${fp} once to move it aside` };
  }
  const digest = createHash("sha256").update(raw).digest("hex").slice(0, 16);
  if (ctx.env?.[DISCARD_ENV] === digest) { const to = await quarantine(ctx, "discarded"); ctx.log.warn?.("hq-agents", `the journal was moved aside to ${to} on the owner's request (${DISCARD_ENV}); remove the variable`); return { state: "none" }; }
  const stop = (why) => ({ state: "stop", why: `${why}: nothing written, nothing deleted; after checking the config by hand set ${DISCARD_ENV}=${digest} once to move the journal aside` });
  let j; try { j = JSON.parse(raw); } catch { return stop("the journal is not valid JSON"); }
  const bad = validateEnvelope(j, ctx); if (bad) return stop(`the journal is not acceptable (${bad})`);
  if (j.committed) { if (ctx.lk && !(await ctx.lk.held())) return stop("the wrapper lock is no longer held"); await unlink(ctx.journalPath).catch(() => {}); ctx.log.info?.("hq-agents", "the journal of a finished run was removed (nothing to undo)"); return { state: "none" }; }
  if (ctx.now() > j.expires) { const to = await quarantine(ctx, "expired"); ctx.log.warn?.("hq-agents", `a journal older than ${JOURNAL_TTL_MS / 3600_000} h was moved aside to ${to} and NOT replayed; the config may be half-applied: check it`); return { state: "expired" }; }
  const bad2 = validateJournalWrites(j, ctx); if (bad2) return stop(`the journal is not acceptable (${bad2})`);
  ctx.log.warn?.("hq-agents", `a previous run did not finish: replaying its journal (${j.writes.length} write(s))`);
  const r = await rollback(run, j.writes, ctx);
  if (!r.ok) return { state: "stop", why: "a previous run left the config in an unverified state; it was NOT touched further (journal kept)", failed: r.failed, skipped: r.skipped };
  return { state: "repaired" };
}

/** What must not change: `agents list --json` has main as the default agent (and nobody else), main's model, and main's entry without its workspace (the CLI itself pins that when the first extra entry is written). */
async function mainSnapshot(run) {
  const l = await run(["agents", "list", "--json"]); const p = parseConfigGet(l?.code, l?.output);
  if (p.state !== "value" || !Array.isArray(p.value)) return { error: "`agents list --json` could not be read" };
  const main = p.value.find((r) => isObj(r) && r.id === "main"); if (!main) return { error: "main is not among the agents" };
  if (main.isDefault !== true || p.value.some((r) => isObj(r) && r.id !== "main" && r.isDefault === true)) return { error: "main is not the default agent" };
  const e = await readConfig(run, "agents.entries.main"); if (e.state === "error") return { error: `agents.entries.main could not be read (${e.why})` };
  const { workspace: _w, ...entry } = e.state === "value" && isObj(e.value) ? e.value : {};
  return { snap: { model: main.model ?? null, entry } };
}

const redact = (s, secrets = []) => { let t = String(s); for (const x of secrets) t = t.split(x).join("[redacted]"); return t.replace(new RegExp(SECRET_SHAPES.source, "g"), "[redacted]").slice(0, 300); };   // replace FIRST, cut after: a cut can never leave the start of a secret behind
/** Apply. Returns {changed, written, seeded, error?, locked?, failed?, skipped?}. Never throws. opts.lock = the wrapper-wide lock handle when the caller already holds it. Error texts are redacted. */
export async function applyHqAgents(run, env = process.env, log = console, opts = {}) {
  try { return await applyInner(run, env, log, opts); }
  catch (err) { const msg = redact(err?.message ?? err, secretValues(env)); try { log.warn?.("hq-agents", `error (${msg}); nothing further done`); } catch { /* the logger must not throw either */ } return { changed: false, written: [], seeded: [], error: msg }; }
}
const inside = (parent, child) => { const r = relative(parent, child); return r === "" || (r !== ".." && !r.startsWith(`..${sep}`) && !isAbsolute(r)); };
async function applyInner(run, env, log, { appDir = env?.BASHT_APP_DIR || "/app", dataDir = env?.OPENCLAW_DATA_DIR || "/data", io = { readFile, seedWorkspace }, now = Date.now, lock = null, sys, lockWaitMs = 0, test = {} } = {}) {
  const base = () => ({ changed: false, written: [], seeded: [] }), secrets = secretValues(env);
  const stop = (why, extra = {}) => { const w = redact(why, secrets); log.warn?.("hq-agents", `not applied (${w}); nothing written`); return { ...base(), error: w, ...extra }; };
  const pathsOk = isAbsolute(appDir) && isAbsolute(dataDir), wrapDir = join(dataDir, WRAPPER_DIR), journalPath = join(wrapDir, JOURNAL_FILE);
  let journalThere = false; if (pathsOk) { try { await lstat(journalPath); journalThere = true; } catch (e) { journalThere = e.code !== "ENOENT"; } }
  const p = parseAgentsEnv(env);
  if (!journalThere) { if (p.none) return base(); if (p.error) return stop(p.error); }    // inert: no switch and no journal = no read, no write, no lock
  if (!pathsOk) return stop("appDir and dataDir must be absolute paths");
  if (inside(dataDir, appDir)) return stop("appDir must not be inside dataDir (an agent could supply its own spec)");
  const realApp = await realpath(appDir).catch(() => null), realData = await realpath(dataDir).catch(() => null);          // links resolved: a BASHT_APP_DIR that points into the data volume is refused too
  if (!realApp) return stop("appDir cannot be resolved"); if (realData && inside(realData, realApp)) return stop("appDir resolves to a place inside dataDir (an agent could supply its own spec)");
  const root = join(dataDir, "hq-agents");

  const work = async (lk) => {
    const known = new Set((await readdir(join(appDir, "hq-agents")).catch(() => [])).filter((x) => ID_RE.test(x) && !PROTECTED.includes(x)));
    const parsed = {}; for (const id of known) { try { const s = JSON.parse(await io.readFile(join(appDir, "hq-agents", id, "spec.json"), "utf8")); if (isObj(s) && s.id === id && isObj(s.entry)) parsed[id] = s; } catch { /* unreadable spec: that agent cannot be checked against it */ } }
    const specs = Object.fromEntries(Object.entries(parsed).map(([id, s]) => [id, s.entry]));
    const fileKey = await loadFileKey(wrapDir, false);
    const ctx = { known, dataDir, key: fileKey ? deriveJournalKey(fileKey) : null, secrets, specs, now, log, env, journalPath, lk };
    // 1. repair a killed run first, on every start, whatever the switches say
    const rp = await replayJournal(run, ctx);
    if (rp.state === "stop") { log.warn?.("hq-agents", redact(rp.why, secrets)); return { ...base(), error: redact(rp.why, secrets), ...(rp.failed ? { failed: rp.failed, skipped: rp.skipped } : {}) }; }
    if (p.none) return { ...base(), ...(rp.state === "repaired" ? { repaired: true } : {}) };
    if (p.error) return stop(p.error);
    if (!(await lk.held())) return stop("the wrapper lock is no longer held");
    // 2. read everything, stop before any write on anything unexpected
    for (const id of p.remove) if (!known.has(id)) return stop(`${id} has no shipped spec: it cannot be removed here`);
    for (const id of p.ids) {
      const s = parsed[id]; if (!s) return stop(`no readable spec for ${id}`);
      if (s.gateway !== p.gateway) return stop(`${id} belongs to ${s.gateway}, this gateway is ${p.gateway}`);
      if (!Object.keys(s.entry).every((k) => ENTRY_KEYS.includes(k)) || (s.entry.tools !== undefined && !toolsOk(s.entry.tools)) || (s.entry.subagents !== undefined && !subagentsOk(s.entry.subagents)) || !plain(s.entry, secrets)) return stop(`spec of ${id} has keys or values outside what this module may write`);
    }
    const hooksRaw = await readConfig(run, "hooks");
    // the CLI may print the token reference as the redaction marker: accepted at hooks.token ONLY, as the reference it stands for, and never written back
    const hooksCur = hooksRaw.state === "value" && isObj(hooksRaw.value) && hooksRaw.value.token === MASK ? { state: "value", value: { ...hooksRaw.value, token: HOOKS_REF } } : hooksRaw;
    const listed = hooksCur.state === "value" && isObj(hooksCur.value) && Array.isArray(hooksCur.value.allowedAgentIds) ? hooksCur.value.allowedAgentIds.filter((x) => typeof x === "string" && known.has(x)) : [];
    const cur = {}; for (const id of new Set([...p.ids, ...p.remove, ...listed])) cur[id] = await readConfig(run, entryKey(id));
    for (const [id, c] of Object.entries(cur)) { if (c.state === "error") return stop(`${entryKey(id)} could not be read (${c.why})`); if (c.state === "value" && (!isObj(c.value) || hasMask(c.value))) return stop(`${entryKey(id)} is not a plain readable object (masked or malformed)`); }
    for (const id of listed) if (cur[id].state === "unset" && !p.ids.includes(id) && !p.remove.includes(id)) return stop(`hooks.allowedAgentIds lists ${id}, which has no entry (an unknown id may fall back to the default agent): fix it by hand`);
    if (hooksCur.state === "error") return stop(`hooks could not be read (${hooksCur.why})`);
    if (hooksCur.state === "value" && hasMask(hooksCur.value)) return stop("hooks carries a redaction marker outside hooks.token: not readable, nothing written");
    if (hooksCur.state === "value" && hooksCur.value?.token === HOOKS_REF && !p.tokenSet) return stop(`hooks.token references ${HOOKS_TOKEN_ENV} but the variable is empty: the gateway would not start with it; restore the variable (nothing changed)`);
    if (p.ids.length && !p.tokenSet) log.warn?.("hq-agents", `${AGENTS_ENV} is set but ${HOOKS_TOKEN_ENV} is not: the agents are provisioned WITHOUT hooks (no webhook routing)`);
    const writes = [];
    try {
      const hp = p.ids.length && !p.tokenSet ? { writes: [] } : planHooks(hooksCur, p.ids, p.remove, log); if (hp.stop) return stop(hp.stop);
      // order: new entries, THEN the hooks change, THEN entries are removed: an enabled hook never names an agent that has no entry (restore runs in reverse and keeps that true)
      for (const id of p.ids) writes.push(...planAgent(id, parsed[id], cur[id], dirOf(dataDir, id), p.model, p.fallbacks, log));
      writes.push(...hp.writes);
      for (const id of p.remove) if (cur[id].state === "value") writes.push({ path: entryKey(id), value: null, unset: true, prior: cur[id] });
    } catch (e) { if (e instanceof PlanError) return stop(e.message); throw e; }
    for (const w of writes) { const bad = validateWrite(w, ctx); if (bad) return stop(`${shown(w.path)} is outside what this module may write or back up (${bad})`); }   // the planner obeys the same allow-list as a journal
    // 3. checks on main, baseline validate, journal, then write leaf by leaf (re-reading after each), then validate, check main again and commit. Any exception after the journal exists puts back what was written.
    const written = []; let journaled = false, committed = false;
    const undo = async (why) => { try { const rb = await rollback(run, writes, ctx); return { ...base(), error: redact(why, secrets), ...(rb.ok ? {} : { failed: rb.failed, skipped: rb.skipped, kept: rb.kept }) }; } catch (e) { log.warn?.("hq-agents", `rollback threw (${redact(e?.message ?? e, secrets)}); journal kept`); return { ...base(), error: redact(why, secrets), failed: ["(rollback threw)"], skipped: [] }; } };
    try {
      if (writes.length) {
        const m0 = await mainSnapshot(run); if (m0.error) return stop(`${m0.error}: an HQ agent is never provisioned or removed unless main is provably the default agent`);
        const b = await run(["config", "validate"]); if (b?.code !== 0) return stop(`config validate exits ${b?.code} BEFORE this run writes anything: the config is already invalid, fix it first`);
        const gen = rnd(), ts = now();
        if (!(await lk.held())) return stop("the wrapper lock is no longer held");
        await saveJournal(ctx, gen, ts, writes); journaled = true;
        for (const w of writes) {
          if (!(await lk.held())) { log.warn?.("hq-agents", "the wrapper lock was lost mid-run: no further writes; the journal is kept for the next start"); return { ...base(), error: "the wrapper lock was lost mid-run" }; }
          const r = w.unset ? await run(["config", "unset", w.path]) : await setJson(run, w.path, w.value);
          if (r?.code !== 0) { log.warn?.("hq-agents", `config ${w.unset ? "unset" : "set"} ${w.path} failed (exit=${r?.code}); putting back`); return await undo(`${w.path} exit ${r?.code}`); }
          written.push(w);
          const rr = await readConfig(run, w.path); w.after = rr.state === "unset" ? { state: "unset" } : rr.state === "value" && plain(rr.value, secrets) ? { state: "value", value: rr.value } : { state: "unknown" };
          if (!(await lk.held())) { log.warn?.("hq-agents", "the wrapper lock was lost mid-run: no further writes; the journal is kept for the next start"); return { ...base(), error: "the wrapper lock was lost mid-run" }; }
          await saveJournal(ctx, gen, ts, writes);
        }
        const v = await run(["config", "validate"]);
        if (v?.code !== 0) { log.warn?.("hq-agents", `config validate failed (exit=${v?.code}); putting back ${written.length} change(s)`); return await undo(`config validate exit ${v?.code}`); }
        const m1 = await mainSnapshot(run); if (m1.error || !sameJson(m0.snap, m1.snap)) { log.warn?.("hq-agents", `main changed during this run (${m1.error ?? "model, entry or default agent differ"}); putting back`); return await undo(`main is not as it was (${m1.error ?? "changed"})`); }
        await saveJournal(ctx, gen, ts, writes, true); committed = true;   // COMMIT: from here a replay deletes the journal and restores nothing
      } else {
        const v = await run(["config", "validate"]); if (v?.code !== 0) { log.warn?.("hq-agents", "the config does not validate (nothing of this run is written): left as is"); return { ...base(), error: `config validate exit ${v?.code}` }; }
      }
    } catch (e) { log.warn?.("hq-agents", `error (${redact(e?.message ?? e, secrets)}); putting back ${written.length} change(s)`); return journaled ? await undo(String(e?.message ?? e)) : { ...base(), error: redact(e?.message ?? e, secrets) }; }
    if (committed) { await test.afterCommit?.(); if (await lk.held()) await unlink(journalPath).catch((e) => log.warn?.("hq-agents", `could not delete the committed journal (${e.code}): the next start removes it without undoing anything`)); }
    // 4. only now the filesystem: one agent's trouble never blocks the others or the config
    const seeded = [];
    for (const id of p.ids) {
      try { seeded.push(...(await io.seedWorkspace(join(appDir, "hq-agents", id, "workspace"), dirOf(dataDir, id), root, test.seed, join(wrapDir, `hq-agents.seeded.${id}`))).map((f) => `${id}/${f}`)); } catch (e) { log.warn?.("hq-agents", `${id}: workspace not seeded (${redact(e?.message ?? e, secrets)}); it is continued at the next start`); }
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
