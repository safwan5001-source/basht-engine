// BASHT HQ: provision the first-team agents (mizan, rawaj, ibdaa, mimar on TD-A; miyar, haseen on TD-B) from Railway variables, so that adding an agent
// (and taking it away) never depends on an agent or on a shell. Same discipline as src/protection-plugins.js and src/hq-plugin.js.
//
//   BASHT_HQ_AGENTS          comma list of agent ids to ENSURE present (each must have a spec in <appDir>/hq-agents/<id>/ for THIS gateway). Unset = no change.
//   BASHT_HQ_AGENTS_REMOVE   comma list of agent ids to ENSURE absent (agents.entries.<id> unset; the workspace is kept).
//   BASHT_HQ_GATEWAY         TD-A | TD-B (default TD-A): only specs of this gateway are accepted.
//   BASHT_HQ_AGENT_MODEL     "provider/model" primary, REQUIRED with BASHT_HQ_AGENTS; BASHT_HQ_AGENT_FALLBACKS  comma list (each agent gets EXPLICIT fallbacks).
//   BASHT_HQ_HOOKS_TOKEN     NAME is referenced as ${BASHT_HQ_HOOKS_TOKEN} in `hooks.token`; the value is never written to the config. Without it hooks are not touched.
// `main` (Basht) is never created, changed or removed here. A workspace is seeded ONCE (files that exist are never overwritten).
// Any read that fails, any spec that does not match, any existing `hooks` that conflicts => stop BEFORE a write. A failed write or an invalid config puts back
// every value this run changed (newest first). Never throws: the gateway always starts.
import { copyFile, mkdir, readFile, readdir, stat } from "node:fs/promises";
import { join } from "node:path";
import { readConfig, sameJson } from "./protection-plugins.js";

export const AGENTS_ENV = "BASHT_HQ_AGENTS", REMOVE_ENV = "BASHT_HQ_AGENTS_REMOVE", GATEWAY_ENV = "BASHT_HQ_GATEWAY", MODEL_ENV = "BASHT_HQ_AGENT_MODEL", FALLBACKS_ENV = "BASHT_HQ_AGENT_FALLBACKS", HOOKS_TOKEN_ENV = "BASHT_HQ_HOOKS_TOKEN";
export const ID_RE = /^[a-z][a-z0-9_-]{1,31}$/; export const MODEL_RE = /^[a-z0-9][a-z0-9._-]{0,40}\/[A-Za-z0-9][A-Za-z0-9._:-]{0,80}$/;
export const PROTECTED = Object.freeze(["main"]);
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const list = (v) => (typeof v === "string" ? v.split(",").map((x) => x.trim()).filter(Boolean) : []);
const entryKey = (id) => `agents.entries.${id}`;

/** Parse the switches. {ids, remove, gateway, model, fallbacks, hooks} or {error}. Pure. */
export function parseAgentsEnv(env = process.env) {
  const ids = [...new Set(list(env?.[AGENTS_ENV]))], remove = [...new Set(list(env?.[REMOVE_ENV]))];
  if (!ids.length && !remove.length) return { none: true };
  for (const id of [...ids, ...remove]) { if (!ID_RE.test(id)) return { error: `bad agent id ${JSON.stringify(id.slice(0, 40))}` }; if (PROTECTED.includes(id)) return { error: `${id} is protected: never provisioned or removed here` }; }
  if (ids.some((i) => remove.includes(i))) return { error: "an id is in both BASHT_HQ_AGENTS and BASHT_HQ_AGENTS_REMOVE" };
  const gateway = (env?.[GATEWAY_ENV] || "TD-A").trim(); if (!["TD-A", "TD-B"].includes(gateway)) return { error: "BASHT_HQ_GATEWAY must be TD-A or TD-B" };
  const model = (env?.[MODEL_ENV] || "").trim(), fallbacks = list(env?.[FALLBACKS_ENV]);
  if (ids.length) { if (!MODEL_RE.test(model)) return { error: `${MODEL_ENV} must be provider/model` }; if (!fallbacks.length || fallbacks.some((f) => !MODEL_RE.test(f))) return { error: `${FALLBACKS_ENV} must list provider/model fallbacks (explicit, never empty)` }; }
  return { ids, remove, gateway, model, fallbacks, hooks: Boolean(env?.[HOOKS_TOKEN_ENV]) };
}

/** The entry this switch owns for one agent. Pure. */
export function entryFor(spec, workspace, model, fallbacks) { return { ...structuredClone(spec.entry), workspace, model: { primary: model, fallbacks: [...fallbacks] } }; }
export const dirOf = (dataDir, id) => join(dataDir || "/data", "hq-agents", id, "workspace");

/** hooks: {writes} / {stop}. Existing hooks must be ours or compatible (same token ref and path); lists are merged, never narrowed. Pure. */
export function planHooks(current, ids) {
  const want = { enabled: true, token: `\${${HOOKS_TOKEN_ENV}}`, path: "/hooks", allowRequestSessionKey: true, defaultSessionKey: "hook:hq:unbound" };
  if (!current || current.state === "error") return { stop: `hooks could not be read (${current?.why ?? "no answer"})` };
  if (current.state === "unset") return { value: { ...want, allowedAgentIds: [...ids], allowedSessionKeyPrefixes: ["hook:hq:"] }, prior: current };
  const h = current.value; if (!isObj(h)) return { stop: "hooks is not a JSON object" };
  if (h.token !== undefined && h.token !== want.token) return { stop: "hooks already configured with another token: merge by hand" };
  if (h.path !== undefined && h.path !== want.path) return { stop: "hooks already configured with another path: merge by hand" };
  const ag = Array.isArray(h.allowedAgentIds) ? h.allowedAgentIds : [], pf = Array.isArray(h.allowedSessionKeyPrefixes) ? h.allowedSessionKeyPrefixes : [];
  if (![...ag, ...pf].every((x) => typeof x === "string")) return { stop: "hooks lists are not string arrays" };
  const value = { ...h, ...want, allowedAgentIds: [...new Set([...ag, ...ids])], allowedSessionKeyPrefixes: [...new Set([...pf, "hook:hq:"])] };
  return sameJson(value, h) ? { same: true } : { value, prior: current };
}

async function seedWorkspace(srcDir, dstDir) {
  const made = []; await mkdir(dstDir, { recursive: true });
  for (const f of await readdir(srcDir)) { const to = join(dstDir, f); let exists = true; try { await stat(to); } catch { exists = false; } if (!exists) { await copyFile(join(srcDir, f), to); made.push(f); } }
  return made;
}
const setJson = (run, path, value) => run(["config", "set", path, JSON.stringify(value), "--strict-json"]);
async function restore(run, done, log) {
  const failed = [];
  for (const w of [...done].reverse()) { const r = w.prior.state === "unset" ? await run(["config", "unset", w.path]) : await setJson(run, w.path, w.prior.value); if (r?.code !== 0) failed.push(w.path); }
  if (failed.length) log.warn?.("hq-agents", `restore FAILED for ${failed.join(", ")}: check the config by hand`);
}

/** Apply. Returns {changed, written, seeded, error?}. Never throws. */
export async function applyHqAgents(run, env = process.env, log = console, { appDir = env?.BASHT_APP_DIR || "/app", dataDir = env?.OPENCLAW_DATA_DIR || "/data", io = { readFile, seedWorkspace } } = {}) {
  const p = parseAgentsEnv(env);
  if (p.none) return { changed: false, written: [], seeded: [] };
  if (p.error) { log.warn?.("hq-agents", `not applied (${p.error}); nothing written`); return { changed: false, written: [], seeded: [], error: p.error }; }
  const done = []; const seeded = [];
  try {
    const specs = {};
    for (const id of p.ids) {
      let s; try { s = JSON.parse(await io.readFile(join(appDir, "hq-agents", id, "spec.json"), "utf8")); } catch { return fail(`no readable spec for ${id}`); }
      if (!isObj(s) || s.id !== id || !isObj(s.entry)) return fail(`spec of ${id} is malformed`);
      if (s.gateway !== p.gateway) return fail(`${id} belongs to ${s.gateway}, this gateway is ${p.gateway}`);
      specs[id] = s;
    }
    function fail(why) { log.warn?.("hq-agents", `not applied (${why}); nothing written`); return { changed: false, written: [], seeded, error: why }; }
    const cur = {}; for (const id of [...p.ids, ...p.remove]) cur[id] = await readConfig(run, entryKey(id));
    for (const [id, c] of Object.entries(cur)) { if (c.state === "error") return fail(`${entryKey(id)} could not be read (${c.why})`); if (c.state === "value" && !isObj(c.value)) return fail(`${entryKey(id)} is not a JSON object`); }
    const hooksCur = p.hooks && p.ids.length ? await readConfig(run, "hooks") : null; const hp = hooksCur ? planHooks(hooksCur, p.ids) : null;
    if (hp?.stop) return fail(hp.stop);
    const writes = [];
    for (const id of p.ids) {
      const ws = dirOf(dataDir, id); const want = entryFor(specs[id], ws, p.model, p.fallbacks); const c = cur[id];
      const same = c.state === "value" && Object.keys(want).every((k) => sameJson(c.value[k], want[k]));
      if (!same) writes.push({ path: entryKey(id), value: c.state === "value" ? { ...c.value, ...want } : want, prior: c });
    }
    for (const id of p.remove) if (cur[id].state === "value") writes.push({ path: entryKey(id), unset: true, prior: cur[id] });
    if (hp?.value) writes.push({ path: "hooks", value: hp.value, prior: hp.prior });
    for (const id of p.ids) seeded.push(...(await io.seedWorkspace(join(appDir, "hq-agents", id, "workspace"), dirOf(dataDir, id))).map((f) => `${id}/${f}`));
    if (!writes.length) { log.info?.("hq-agents", "already in place; nothing written"); return { changed: false, written: [], seeded }; }
    for (const w of writes) {
      const r = w.unset ? await run(["config", "unset", w.path]) : await setJson(run, w.path, w.value);
      if (r?.code !== 0) { log.warn?.("hq-agents", `config ${w.unset ? "unset" : "set"} ${w.path} failed (exit=${r?.code}); putting back ${done.length} change(s)`); await restore(run, done, log); return { changed: false, written: [], seeded, error: `${w.path} exit ${r?.code}` }; }
      done.push(w);
    }
    const v = await run(["config", "validate"]);
    if (v?.code !== 0) { log.warn?.("hq-agents", `config validate failed (exit=${v?.code}); putting back ${done.length} change(s)`); await restore(run, done, log); return { changed: false, written: [], seeded, error: `config validate exit ${v?.code}` }; }
    log.info?.("hq-agents", `applied (${done.map((w) => w.path).join(", ")}); workspaces seeded: ${seeded.length} file(s)`);
    return { changed: true, written: done.map((w) => w.path), seeded };
  } catch (err) {
    log.warn?.("hq-agents", `error (${err?.message ?? err}); putting back ${done.length} change(s)`);
    try { await restore(run, done, log); } catch { /* logged */ }
    return { changed: false, written: [], seeded, error: String(err?.message ?? err) };
  }
}
