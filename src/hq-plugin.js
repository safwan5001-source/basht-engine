// BASHT HQ: load/unload the `basht-hq` governance plugin from Railway variables, so that enabling the first-team control (and rolling it
// back) never depends on an agent or on a shell in the container. Same discipline as src/protection-plugins.js (W2-P).
//
// Switch: BASHT_HQ_PLUGIN, applied by the wrapper before every gateway start:
//   unset (default) / anything else   no change at all (shipping the image changes nothing)
//   "on"   needs BASHT_HQ_PLUGIN_CONFIG (the plugin's NON-SECRET config as one JSON object; secrets are only ever referenced by env-var
//          NAME inside it). plugins.load.paths gains <appDir>/plugins/basht-hq (merged, order kept) and
//          plugins.entries.basht-hq = {enabled:true, hooks:{allowConversationAccess:true}, config:<that JSON>}; then `config validate`.
//          Every value is read first; a value already right is not written. Bad/missing config => stop BEFORE any write.
//   "off"  the entry (if any, and not already disabled) gets enabled:false; a listed plugin dir with NO entry gets {"enabled":false}.
//          The load path stays (removing a path while its entry exists is BUG-3). The rollback never re-enables anything.
// A failed write or an invalid config after "on" puts back every value this run changed (newest first). Never throws: the gateway
// always starts. The plugin governs NEW agents only; `main` (Basht) stays on its local fast path (plugin config `mainAgentId`).
import { readConfig, sameJson } from "./protection-plugins.js";

export const HQ_PLUGIN_ENV = "BASHT_HQ_PLUGIN";
export const HQ_PLUGIN_CONFIG_ENV = "BASHT_HQ_PLUGIN_CONFIG";
export const HQ_PLUGIN_ID = "basht-hq";
export const LOAD_PATHS = "plugins.load.paths";
const ENTRY_KEY = `plugins.entries.${HQ_PLUGIN_ID}`;
const ENV_NAME_RE = /^[A-Z][A-Z0-9_]{2,63}$/;
const SECRET_SHAPES = /\b(?:sk|pk|rk)-[A-Za-z0-9_-]{8,}|\bgh[pousr]_[A-Za-z0-9]{16,}|\bgithub_pat_|\bxox[abeposr]-|\bAKIA[0-9A-Z]{12,}|\beyJ[A-Za-z0-9_-]{8,}\.|\bBearer\s+\S{8,}/;

/** "on" | "off" | null (exact values only). */
export function hqPluginMode(env = process.env) {
  const v = typeof env?.[HQ_PLUGIN_ENV] === "string" ? env[HQ_PLUGIN_ENV].trim() : "";
  return v === "on" || v === "off" ? v : null;
}
export const hqPluginDir = (appDir = "/app") => `${String(appDir || "/app").replace(/\/+$/, "") || "/app"}/plugins/${HQ_PLUGIN_ID}`;

const isPlainObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isStringList = (v) => Array.isArray(v) && v.every((x) => typeof x === "string");
function walkStrings(v, out = []) { if (typeof v === "string") out.push(v); else if (Array.isArray(v)) v.forEach((x) => walkStrings(x, out)); else if (isPlainObject(v)) Object.values(v).forEach((x) => walkStrings(x, out)); return out; }

/** Parse and validate BASHT_HQ_PLUGIN_CONFIG. {config} or {error}. Pure. */
export function parseHqPluginConfig(raw) {
  let c;
  try { c = JSON.parse(String(raw ?? "")); } catch { return { error: `${HQ_PLUGIN_CONFIG_ENV} is not valid JSON` }; }
  if (!isPlainObject(c)) return { error: `${HQ_PLUGIN_CONFIG_ENV} is not a JSON object` };
  for (const k of ["controlPlaneUrl", "brokerUrl"]) if (typeof c[k] !== "string" || !c[k]) return { error: `${k} is required` };
  for (const k of ["controlPlaneUrl", "brokerUrl"]) {
    let u; try { u = new URL(c[k]); } catch { return { error: `${k} is not a URL` }; }
    const internal = u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname.endsWith(".railway.internal");
    if (!(u.protocol === "https:" || (u.protocol === "http:" && internal))) return { error: `${k} must be https (http only for *.railway.internal)` };
    if (u.username || u.password) return { error: `${k} must not carry credentials` };
  }
  if (c.allowLoopback === true) return { error: "allowLoopback is for tests only" };
  if (c.gateway !== undefined && !["TD-A", "TD-B"].includes(c.gateway)) return { error: "gateway must be TD-A or TD-B" };
  if (c.mode !== undefined && !["enforce", "observe"].includes(c.mode)) return { error: "mode must be enforce or observe" };
  for (const [k, v] of Object.entries(c)) if (/Env$|EnvPrefix$/.test(k) && !(typeof v === "string" && ENV_NAME_RE.test(v))) return { error: `${k} must be an env-var NAME` };
  if (c.observeAgents !== undefined && !isStringList(c.observeAgents)) return { error: "observeAgents must be a list of agent ids" };
  if (walkStrings(c).some((s) => SECRET_SHAPES.test(s))) return { error: "the config contains something shaped like a secret: reference secrets by env-var NAME only" };
  return { config: c };
}

/** The entry this switch owns. */
export const entryValue = (config) => ({ enabled: true, hooks: { allowConversationAccess: true }, config });
const ownedSame = (have, want) => isPlainObject(have) && have.enabled === true && sameJson(have.hooks, want.hooks) && sameJson(have.config, want.config);

/** {writes:[{path,value,prior}]} or {stop}. Pure (tested directly). */
export function planHqPlugin(mode, current, config, appDir = "/app") {
  const dir = hqPluginDir(appDir); const writes = [];
  const p = current[LOAD_PATHS]; const e = current[ENTRY_KEY];
  if (!p || p.state === "error") return { stop: `${LOAD_PATHS} could not be read (${p?.why ?? "no answer"})` };
  const list = p.state === "unset" ? [] : p.value;
  if (!isStringList(list)) return { stop: `${LOAD_PATHS} is not a JSON array of strings` };
  if (!e || e.state === "error") return { stop: `${ENTRY_KEY} could not be read (${e?.why ?? "no answer"})` };
  if (e.state === "value" && !isPlainObject(e.value)) return { stop: `${ENTRY_KEY} is not a JSON object` };
  if (mode === "on") {
    const want = entryValue(config);
    if (!list.includes(dir)) writes.push({ path: LOAD_PATHS, value: [...list, dir], prior: p });
    if (!(e.state === "value" && ownedSame(e.value, want))) writes.push({ path: ENTRY_KEY, value: e.state === "value" ? { ...e.value, ...want } : want, prior: e });
    return { writes };
  }
  if (mode === "off") {
    if (e.state === "unset") { if (list.includes(dir)) writes.push({ path: ENTRY_KEY, value: { enabled: false }, prior: e }); return { writes }; }
    if (e.value.enabled === false) return { writes };
    writes.push({ path: `${ENTRY_KEY}.enabled`, value: false, prior: e.value.enabled === undefined ? { state: "unset" } : { state: "value", value: e.value.enabled } });
    return { writes };
  }
  return { writes };
}

const setJson = (run, path, value) => run(["config", "set", path, JSON.stringify(value), "--strict-json"]);
const unsetKey = (run, path) => run(["config", "unset", path]);
async function restore(run, done, log) {
  const failed = [];
  for (const w of [...done].reverse()) {
    if (w.path === LOAD_PATHS && failed.length) { failed.push(`${w.path} (left: an entry could not be put back)`); continue; }
    const r = w.prior.state === "unset" ? await unsetKey(run, w.path) : await setJson(run, w.path, w.prior.value);
    if (r?.code !== 0) failed.push(w.path);
  }
  if (failed.length) log.warn?.("hq-plugin", `restore FAILED for ${failed.join(", ")}: check the config by hand`);
  return failed;
}

/** Apply the switch. Returns {mode, changed, written, error?}. Never throws. */
export async function applyHqPlugin(run, env = process.env, log = console, { appDir = env?.BASHT_APP_DIR || "/app" } = {}) {
  const mode = hqPluginMode(env);
  if (!mode) {
    const raw = env?.[HQ_PLUGIN_ENV];
    if (raw !== undefined && raw !== "") log.warn?.("hq-plugin", `${HQ_PLUGIN_ENV}=${JSON.stringify(String(raw).slice(0, 20))} is not "on" or "off": no change`);
    return { mode: null, changed: false, written: [] };
  }
  const done = []; const failedOff = [];
  try {
    let config = null;
    if (mode === "on") {
      const parsed = parseHqPluginConfig(env?.[HQ_PLUGIN_CONFIG_ENV]);
      if (parsed.error) { log.warn?.("hq-plugin", `on: not applied (${parsed.error}); nothing written`); return { mode, changed: false, written: [], error: parsed.error }; }
      config = parsed.config;
    }
    const current = { [LOAD_PATHS]: await readConfig(run, LOAD_PATHS), [ENTRY_KEY]: await readConfig(run, ENTRY_KEY) };
    const plan = planHqPlugin(mode, current, config, appDir);
    if (plan.stop) { log.warn?.("hq-plugin", `${mode}: not applied (${plan.stop}); nothing written`); return { mode, changed: false, written: [], error: plan.stop }; }
    if (!plan.writes.length) { log.info?.("hq-plugin", `${mode}: already in place; nothing written`); return { mode, changed: false, written: [] }; }
    for (const w of plan.writes) {
      const r = await setJson(run, w.path, w.value);
      if (r?.code !== 0) {
        if (mode === "off") { failedOff.push(w.path); continue; }
        log.warn?.("hq-plugin", `${mode}: config set ${w.path} failed (exit=${r?.code}); putting back ${done.length} earlier change(s)`);
        await restore(run, done, log);
        return { mode, changed: false, written: [], error: `config set ${w.path} exit ${r?.code}` };
      }
      done.push(w);
    }
    if (mode === "on") {
      const v = await run(["config", "validate"]);
      if (v?.code !== 0) {
        log.warn?.("hq-plugin", `on: config validate failed (exit=${v?.code}); putting back ${done.length} change(s)`);
        await restore(run, done, log);
        return { mode, changed: false, written: [], error: `config validate exit ${v?.code}` };
      }
    }
    const written = done.map((w) => w.path);
    if (failedOff.length) { log.warn?.("hq-plugin", `off: INCOMPLETE, could not write ${failedOff.join(", ")}`); return { mode, changed: written.length > 0, written, error: `config set failed: ${failedOff.join(", ")}` }; }
    log.info?.("hq-plugin", `${mode}: applied (${written.join(", ")})`);
    return { mode, changed: true, written };
  } catch (err) {
    log.warn?.("hq-plugin", `${mode}: error (${err?.message ?? err}); putting back ${done.length} change(s)`);
    try { await restore(run, done, log); } catch { /* logged above */ }
    return { mode, changed: false, written: [], error: String(err?.message ?? err) };
  }
}
