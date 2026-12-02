// W2-P (owner approval 2026-12-01): load the two BASHT protection plugins from a Railway variable, so that turning the protection on
// and off never depends on the agent (whose tools it restricts) or on a shell in the container.
//
// Switch: BASHT_PROTECTION_PLUGINS, applied by the wrapper before every gateway start (like BASHT_AGENT_ADMIN_TOOLS):
//   unset (default) / anything else  no change at all (a merge or deploy changes nothing)
//   "on"   plugins.load.paths gains the two plugin files (merged, other entries kept, order kept), and the entries are set to
//          basht-resume-guard {"enabled":true,"hooks":{"allowConversationAccess":true}} and basht-thread-tools {"enabled":true};
//          then `openclaw config validate`. Every value is read first. Only the fields this switch OWNS are compared (guard: enabled
//          true and hooks.allowConversationAccess true; thread-tools: enabled true): OpenClaw adds fields of its own to an entry, so an
//          entry with extra fields counts as in place and is not written (a start with nothing to change logs "already in place").
//          When a write IS needed it is MERGED onto the current object (unknown fields kept, only the owned fields set); a current value
//          that holds OpenClaw's masking placeholder (__OPENCLAW_REDACTED__) anywhere is unreadable: stop, nothing written.
//   "off"  each entry that exists and is not disabled gets `enabled: false`; a listed plugin file with NO entry (loaded and enabled
//          by default) gets {"enabled":false}. The load paths stay (removing a path while its entry exists is BUG-3). A disable that
//          fails does not undo the others (the rollback never re-enables anything).
// Failure handling: a read that fails, or a value that is not what the procedure expects, stops BEFORE any write. A failed write or
// an invalid config after "on" puts back every value this run changed, in reverse order (exact prior values; a key that was unset
// is unset again; the paths are left if an entry could not be put back), and logs it. Never throws: the gateway always starts.
import { parseConfigGet } from "./agent-admin-tools.js";

export const PROTECTION_PLUGINS_ENV = "BASHT_PROTECTION_PLUGINS";
export const GUARD_ID = "basht-resume-guard";
export const THREAD_TOOLS_ID = "basht-thread-tools";
export const LOAD_PATHS = "plugins.load.paths";
export const ENTRY_VALUES = Object.freeze({
  [GUARD_ID]: Object.freeze({ enabled: true, hooks: Object.freeze({ allowConversationAccess: true }) }),
  [THREAD_TOOLS_ID]: Object.freeze({ enabled: true }),
});

/** "on" | "off" | null (exact values only). */
export function protectionPluginsMode(env = process.env) {
  const v = typeof env?.[PROTECTION_PLUGINS_ENV] === "string" ? env[PROTECTION_PLUGINS_ENV].trim() : "";
  return v === "on" || v === "off" ? v : null;
}

export const pluginFiles = (appDir = "/app") => {
  const base = String(appDir || "/app").replace(/\/+$/, "") || "/app";
  return [`${base}/src/plugins/${GUARD_ID}.mjs`, `${base}/src/plugins/${THREAD_TOOLS_ID}.mjs`];
};

/** OpenClaw prints a secret field as this placeholder in some outputs; a masked value must never be written back (B6-0 review). */
export const REDACTED_PLACEHOLDER = "__OPENCLAW_REDACTED__";
const isMasked = (state) => state?.state === "value" && JSON.stringify(state.value)?.includes(REDACTED_PLACEHOLDER);
const isStringList = (v) => Array.isArray(v) && v.every((x) => typeof x === "string");
const isPlainObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
/** Is every field of `want` (the owned ones, recursively) already what `have` holds? Extra fields in `have` do not matter. */
export function ownedInPlace(have, want) {
  if (!isPlainObject(want)) return sameJson(have, want);
  return isPlainObject(have) && Object.keys(want).every((k) => Object.prototype.hasOwnProperty.call(have, k) && ownedInPlace(have[k], want[k]));
}
/** `have` with the owned fields of `want` set (recursively); every other field of `have` is kept. Pure: neither argument changes. */
export function mergeOwned(have, want) {
  if (!isPlainObject(want)) return structuredClone(want);
  const out = isPlainObject(have) ? { ...structuredClone(have) } : {};
  for (const k of Object.keys(want)) out[k] = mergeOwned(isPlainObject(have) ? have[k] : undefined, want[k]);
  return out;
}
/** Deep equality for JSON values. */
export function sameJson(a, b) {
  if (a === b) return true;
  if (Array.isArray(a) || Array.isArray(b)) return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((x, i) => sameJson(x, b[i]));
  if (isPlainObject(a) && isPlainObject(b)) {
    const ka = Object.keys(a), kb = Object.keys(b);
    return ka.length === kb.length && ka.every((k) => Object.prototype.hasOwnProperty.call(b, k) && sameJson(a[k], b[k]));
  }
  return false;
}

const ANSI = /\x1b\[[0-9;]*m/g;
/** `openclaw config get <path> --json`: {state:"unset"} only for OpenClaw's own "valid but unset: <path>." answer; else value/error. */
export async function readConfig(run, path) {
  const g = await run(["config", "get", path, "--json"]);
  if (g?.code === 0) return parseConfigGet(0, g.output);
  if (String(g?.output ?? "").replace(ANSI, "").includes(`Config path is valid but unset: ${path}.`)) return { state: "unset" };
  return { state: "error", why: `config get exit ${g?.code}` };
}
const read = readConfig;
const setJson = (run, path, value) => run(["config", "set", path, JSON.stringify(value), "--strict-json"]);
const unset = (run, path) => run(["config", "unset", path]);

/**
 * The writes for a mode, from the current values: {writes:[{path, value, prior}]} or {stop: why}. prior is {state:"unset"} or
 * {state:"value", value}. Pure (tested directly).
 */
export function planProtection(mode, current, appDir = "/app") {
  const writes = [];
  if (mode === "on") {
    const p = current[LOAD_PATHS];
    if (!p || p.state === "error") return { stop: `${LOAD_PATHS} could not be read (${p?.why ?? "no answer"})` };
    const list = p.state === "unset" ? [] : p.value;
    if (!isStringList(list)) return { stop: `${LOAD_PATHS} is not a JSON array of strings` };
    if (isMasked(p)) return { stop: `${LOAD_PATHS} contains a masked value (${REDACTED_PLACEHOLDER}): not readable, nothing written` };
    const missing = pluginFiles(appDir).filter((f) => !list.includes(f));
    if (missing.length) writes.push({ path: LOAD_PATHS, value: [...list, ...missing], prior: p });
    for (const [id, want] of Object.entries(ENTRY_VALUES)) {
      const key = `plugins.entries.${id}`;
      const e = current[key];
      if (!e || e.state === "error") return { stop: `${key} could not be read (${e?.why ?? "no answer"})` };
      if (e.state === "value" && !isPlainObject(e.value)) return { stop: `${key} is not a JSON object` };
      if (isMasked(e)) return { stop: `${key} contains a masked value (${REDACTED_PLACEHOLDER}): not readable, nothing written` };
      if (e.state === "value" && ownedInPlace(e.value, want)) continue; // extra fields OpenClaw added do not count
      writes.push({ path: key, value: e.state === "value" ? mergeOwned(e.value, want) : structuredClone(want), prior: e });
    }
    return { writes };
  }
  if (mode === "off") {
    // review: a load path with NO entry is loaded AND enabled by default (OpenClaw 2026.11.10), so "off" also reads the paths and
    // gives each listed plugin file without an entry an explicit {"enabled":false}
    const p = current[LOAD_PATHS];
    if (!p || p.state === "error") return { stop: `${LOAD_PATHS} could not be read (${p?.why ?? "no answer"})` };
    const listed = p.state === "unset" ? [] : p.value;
    if (!isStringList(listed)) return { stop: `${LOAD_PATHS} is not a JSON array of strings` };
    const files = pluginFiles(appDir);
    for (const [i, id] of Object.keys(ENTRY_VALUES).entries()) {
      const key = `plugins.entries.${id}`;
      const e = current[key];
      if (!e || e.state === "error") return { stop: `${key} could not be read (${e?.why ?? "no answer"})` };
      if (e.state === "unset") {
        if (listed.includes(files[i])) writes.push({ path: key, value: { enabled: false }, prior: e });
        continue;
      }
      if (!isPlainObject(e.value)) return { stop: `${key} is not a JSON object` };
      if (e.value.enabled === false) continue;
      writes.push({ path: `${key}.enabled`, value: false, prior: e.value.enabled === undefined ? { state: "unset" } : { state: "value", value: e.value.enabled } });
    }
    return { writes };
  }
  return { writes: [] };
}

/** Put back what this run changed, newest first. Returns the paths that could not be restored. Once an entry could not be put back,
 * the load paths are left as they are (an entry without its path is the invalid shape BUG-3 describes). */
async function restore(run, done, log) {
  const failed = [];
  for (const w of [...done].reverse()) {
    if (w.path === LOAD_PATHS && failed.length) { failed.push(`${w.path} (left: an entry could not be put back)`); continue; }
    const r = w.prior.state === "unset" ? await unset(run, w.path) : await setJson(run, w.path, w.prior.value);
    if (r?.code !== 0) failed.push(w.path);
  }
  if (failed.length) log.warn?.("protection-plugins", `restore FAILED for ${failed.join(", ")}: check the config by hand`);
  return failed;
}

/**
 * Apply the switch. Returns {mode, changed, written, error?}. Never throws.
 */
export async function applyProtectionPlugins(run, env = process.env, log = console, { appDir = env?.BASHT_APP_DIR || "/app" } = {}) {
  const mode = protectionPluginsMode(env);
  if (!mode) {
    const raw = env?.[PROTECTION_PLUGINS_ENV];
    if (raw !== undefined && raw !== "") log.warn?.("protection-plugins", `${PROTECTION_PLUGINS_ENV}=${JSON.stringify(String(raw).slice(0, 20))} is not "on" or "off": no change`);
    return { mode: null, changed: false, written: [] };
  }
  const done = [];
  const failedOff = [];
  try {
    const keys = [LOAD_PATHS, ...Object.keys(ENTRY_VALUES).map((id) => `plugins.entries.${id}`)];
    const current = {};
    for (const k of keys) current[k] = await read(run, k);
    const plan = planProtection(mode, current, appDir);
    if (plan.stop) { log.warn?.("protection-plugins", `${mode}: not applied (${plan.stop}); nothing written`); return { mode, changed: false, written: [], error: plan.stop }; }
    if (!plan.writes.length) { log.info?.("protection-plugins", `${mode}: already in place; nothing written`); return { mode, changed: false, written: [] }; }
    for (const w of plan.writes) {
      const r = await setJson(run, w.path, w.value);
      if (r?.code !== 0) {
        // "off" is the rollback: a disable already done is kept (never re-enabled), the rest is still attempted
        if (mode === "off") { failedOff.push(w.path); continue; }
        log.warn?.("protection-plugins", `${mode}: config set ${w.path} failed (exit=${r?.code}); putting back ${done.length} earlier change(s)`);
        await restore(run, done, log);
        return { mode, changed: false, written: [], error: `config set ${w.path} exit ${r?.code}` };
      }
      done.push(w);
    }
    if (mode === "on") {
      const v = await run(["config", "validate"]);
      if (v?.code !== 0) {
        log.warn?.("protection-plugins", `on: config validate failed (exit=${v?.code}); putting back ${done.length} change(s)`);
        await restore(run, done, log);
        return { mode, changed: false, written: [], error: `config validate exit ${v?.code}` };
      }
    }
    const written = done.map((w) => w.path);
    if (failedOff.length) {
      log.warn?.("protection-plugins", `off: INCOMPLETE, could not write ${failedOff.join(", ")} (done: ${written.join(", ") || "none"})`);
      return { mode, changed: written.length > 0, written, error: `config set failed: ${failedOff.join(", ")}` };
    }
    log.info?.("protection-plugins", `${mode}: applied (${written.join(", ")})`);
    return { mode, changed: true, written };
  } catch (err) {
    log.warn?.("protection-plugins", `${mode}: error (${err?.message ?? err}); putting back ${done.length} change(s)`);
    try { await restore(run, done, log); } catch { /* logged above */ }
    return { mode, changed: false, written: [], error: String(err?.message ?? err) };
  }
}
