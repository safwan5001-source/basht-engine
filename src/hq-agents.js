// BASHT HQ: provision the first-team agents (mizan, rawaj, ibdaa, mimar on TD-A; miyar, haseen on TD-B) from Railway variables, so that adding an agent
// (and taking it away) never depends on an agent or on a shell. Same discipline as src/protection-plugins.js and src/hq-plugin.js, hardened after an
// independent adversarial review (Opus, 2026-12-01: symlinks, kill recovery, masked secrets, hooks, locking, ownership of keys).
//
//   BASHT_HQ_AGENTS          comma list of agent ids to ENSURE present (each needs a shipped spec in <appDir>/hq-agents/<id>/ for THIS gateway). Unset = no change.
//   BASHT_HQ_AGENTS_REMOVE   comma list of agent ids to ENSURE absent. Only ids that have a shipped spec can be removed (a typo can never remove another agent).
//   BASHT_HQ_GATEWAY         TD-A | TD-B (default TD-A).
//   BASHT_HQ_AGENT_MODEL / BASHT_HQ_AGENT_FALLBACKS   initial model for a NEW entry (provider/model; fallbacks explicit). An existing model is NEVER overwritten:
//                            the owner's manual per-agent choice (/model -a) wins.
//   BASHT_HQ_HOOKS_TOKEN     must be a real secret (>= 24 chars); `hooks.token` references it as ${BASHT_HQ_HOOKS_TOKEN}, the value is never written to the config.
//
// Guarantees (each one is tested): `main` is never created/changed/removed; config is written LEAF by LEAF (never a whole object read back from `config get`, so a masked
// or resolved secret can never be written); any value read that carries OpenClaw's redaction marker stops the run before a write; a journal of every write is saved
// atomically BEFORE the first write and replayed (restore only where the value is still ours, then validate) at the next start, so a SIGKILL mid-run is repaired;
// a lock file prevents two overlapping starts; workspace files are created with O_EXCL, never through a symlink, only after the config validated, one agent's
// filesystem trouble never blocks the others; owner-tightened tool policy is kept, a looser one is corrected to the spec. Never throws: the gateway always starts.
import { constants } from "node:fs";
import { copyFile, lstat, mkdir, open, readFile, readdir, rename, unlink, writeFile } from "node:fs/promises";
import { isAbsolute, join, relative, sep } from "node:path";
import { readConfig, sameJson } from "./protection-plugins.js";

export const AGENTS_ENV = "BASHT_HQ_AGENTS", REMOVE_ENV = "BASHT_HQ_AGENTS_REMOVE", GATEWAY_ENV = "BASHT_HQ_GATEWAY", MODEL_ENV = "BASHT_HQ_AGENT_MODEL", FALLBACKS_ENV = "BASHT_HQ_AGENT_FALLBACKS", HOOKS_TOKEN_ENV = "BASHT_HQ_HOOKS_TOKEN";
export const ID_RE = /^[a-z][a-z0-9_-]{1,31}$/; export const MODEL_RE = /^[a-z0-9][a-z0-9._-]{0,40}\/[A-Za-z0-9][A-Za-z0-9._:-]{0,80}$/;
export const PROTECTED = Object.freeze(["main"]); export const MASK = "__OPENCLAW_REDACTED__"; export const MIN_TOKEN = 24;
const SEED_ONCE = ["name", "identity", "workspace", "model", "skills", "memory", "params"]; const ENFORCED = ["tools", "subagents"];
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const list = (v) => (typeof v === "string" ? v.split(",").map((x) => x.trim()).filter(Boolean) : []);
const hasMask = (v) => JSON.stringify(v ?? null).includes(MASK);
const entryKey = (id) => `agents.entries.${id}`; const HOOKS_REF = `\${${HOOKS_TOKEN_ENV}}`;
export const dirOf = (dataDir, id) => join(dataDir, "hq-agents", id, "workspace");

/** Parse the switches. {ids, remove, gateway, model, fallbacks, hooks} or {none:true} or {error}. Pure. */
export function parseAgentsEnv(env = process.env) {
  const ids = [...new Set(list(env?.[AGENTS_ENV]))], remove = [...new Set(list(env?.[REMOVE_ENV]))];
  if (!ids.length && !remove.length) return { none: true };
  for (const id of [...ids, ...remove]) { if (!ID_RE.test(id)) return { error: `bad agent id ${JSON.stringify(id.slice(0, 40))}` }; if (PROTECTED.includes(id)) return { error: `${id} is protected: never provisioned or removed here` }; }
  if (ids.some((i) => remove.includes(i))) return { error: "an id is in both BASHT_HQ_AGENTS and BASHT_HQ_AGENTS_REMOVE" };
  const gateway = (env?.[GATEWAY_ENV] || "TD-A").trim(); if (!["TD-A", "TD-B"].includes(gateway)) return { error: "BASHT_HQ_GATEWAY must be TD-A or TD-B" };
  const model = (env?.[MODEL_ENV] || "").trim(), fallbacks = list(env?.[FALLBACKS_ENV]);
  if (ids.length) { if (!MODEL_RE.test(model)) return { error: `${MODEL_ENV} must be provider/model` }; if (!fallbacks.length || fallbacks.some((f) => !MODEL_RE.test(f))) return { error: `${FALLBACKS_ENV} must list provider/model fallbacks (explicit, never empty)` }; }
  const tok = env?.[HOOKS_TOKEN_ENV] || ""; if (tok && tok.length < MIN_TOKEN) return { error: `${HOOKS_TOKEN_ENV} is shorter than ${MIN_TOKEN} characters` };
  return { ids, remove, gateway, model, fallbacks, hooks: Boolean(tok), tokenSet: Boolean(tok) };
}

/** Is the current tool policy at least as tight as the spec (deny ⊇ spec.deny, alsoAllow ⊆ spec.alsoAllow)? Then it is the owner's tightening and is kept. */
export function tighterOrEqual(cur, want) {
  if (!isObj(cur) || !isObj(want)) return false; const a = (x) => (Array.isArray(x) ? x : []);
  return a(want.deny).every((d) => a(cur.deny).includes(d)) && a(cur.alsoAllow).every((x) => a(want.alsoAllow).includes(x)) && sameJson({ ...cur, deny: 0, alsoAllow: 0 }, { ...want, deny: 0, alsoAllow: 0 });
}
const prior = (v) => (v === undefined ? { state: "unset" } : { state: "value", value: v });

/** Leaf writes for one agent. Pure. A missing entry is created whole; an existing one gets only missing seed-once keys and the enforced keys. */
export function planAgent(id, spec, cur, ws, model, fallbacks, log = {}) {
  const want = { ...structuredClone(spec.entry), workspace: ws, model: { primary: model, fallbacks: [...fallbacks] } };
  if (cur.state === "unset") return [{ path: entryKey(id), value: want, prior: cur }];
  const writes = [];
  for (const k of SEED_ONCE) if (want[k] !== undefined && cur.value[k] === undefined) writes.push({ path: `${entryKey(id)}.${k}`, value: want[k], prior: { state: "unset" } });
  for (const k of ENFORCED) {
    if (want[k] === undefined || sameJson(cur.value[k], want[k])) continue;
    if (k === "tools" && tighterOrEqual(cur.value[k], want[k])) { log.warn?.("hq-agents", `${id}: the owner's tighter tool policy is kept`); continue; }
    writes.push({ path: `${entryKey(id)}.${k}`, value: want[k], prior: prior(cur.value[k]) });
  }
  return writes;
}

/** hooks: {writes} or {stop}. Unset => created whole. Existing => must already be OURS (enabled, same token ref and path, allowRequestSessionKey, an explicit agent list
 * without "*"): only the two lists are extended (leaf writes). Anything else stops: the owner's hooks are never loosened, narrowed or re-enabled. */
export function planHooks(cur, ids, remove = []) {
  if (!cur || cur.state === "error") return { stop: `hooks could not be read (${cur?.why ?? "no answer"})` };
  if (cur.state === "unset") return ids.length ? { writes: [{ path: "hooks", value: { enabled: true, token: HOOKS_REF, path: "/hooks", allowRequestSessionKey: true, defaultSessionKey: "hook:hq:unbound", allowedAgentIds: [...ids], allowedSessionKeyPrefixes: ["hook:hq:"] }, prior: cur }] } : { writes: [] };
  const h = cur.value; if (!isObj(h)) return { stop: "hooks is not a JSON object" };
  if (h.enabled !== true || h.token !== HOOKS_REF || h.path !== "/hooks" || h.allowRequestSessionKey !== true) return { stop: "hooks already configured differently (not ours): merge by hand" };
  const ag = h.allowedAgentIds, pf = h.allowedSessionKeyPrefixes;
  if (!Array.isArray(ag) || ag.includes("*") || !ag.every((x) => typeof x === "string")) return { stop: "hooks.allowedAgentIds is absent, '*' or malformed: not ours" };
  if (!Array.isArray(pf) || !pf.every((x) => typeof x === "string")) return { stop: "hooks.allowedSessionKeyPrefixes is absent or malformed: not ours" };
  const nextAg = [...new Set([...ag, ...ids])].filter((x) => !remove.includes(x)), nextPf = [...new Set([...pf, ...(ids.length ? ["hook:hq:"] : [])])]; const writes = [];
  if (!sameJson(nextAg, ag)) writes.push({ path: "hooks.allowedAgentIds", value: nextAg, prior: prior(ag) });
  if (!sameJson(nextPf, pf)) writes.push({ path: "hooks.allowedSessionKeyPrefixes", value: nextPf, prior: prior(pf) });
  return { writes };
}

// ---- filesystem (symlink-proof, exclusive create) ----
async function assertPlain(root, target) {          // no component of <root>/<rel> may be a symlink; a missing component is fine
  const rel = relative(root, target); if (rel.startsWith("..") || isAbsolute(rel)) throw new Error("path escapes the data root");
  let p = root; for (const part of rel.split(sep).filter(Boolean)) { p = join(p, part); try { const st = await lstat(p); if (st.isSymbolicLink() || !st.isDirectory()) throw new Error(`not a plain directory: ${p}`); } catch (e) { if (e.code === "ENOENT") return; throw e; } }
}
export async function seedWorkspace(srcDir, dstDir, root) {
  await assertPlain(root, dstDir); await mkdir(dstDir, { recursive: true }); await assertPlain(root, dstDir); const made = [];
  for (const f of await readdir(srcDir)) {
    if (!/^[A-Za-z0-9._-]+\.md$/.test(f)) continue; const to = join(dstDir, f);
    try { await lstat(to); continue; } catch (e) { if (e.code !== "ENOENT") throw e; }       // exists (even a link): never written through
    try { await copyFile(join(srcDir, f), to, constants.COPYFILE_EXCL); made.push(f); } catch (e) { if (e.code !== "EEXIST") throw e; }
  }
  return made;
}
async function writeAtomic(path, text) { const tmp = `${path}.${process.pid}.tmp`; const fh = await open(tmp, "w", 0o600); try { await fh.writeFile(text); await fh.sync(); } finally { await fh.close(); } await rename(tmp, path); }
async function withLock(dir, fn, now = Date.now) {
  await mkdir(dir, { recursive: true }); const lock = join(dir, ".lock");
  for (let attempt = 0; attempt < 2; attempt++) {
    try { const fh = await open(lock, "wx", 0o600); await fh.writeFile(JSON.stringify({ pid: process.pid, ts: now() })); await fh.close(); break; }
    catch (e) { if (e.code !== "EEXIST") throw e;
      let stale = false; try { const j = JSON.parse(await readFile(lock, "utf8")); stale = now() - j.ts > 10 * 60_000; if (!stale) { try { process.kill(j.pid, 0); } catch { stale = true; } } } catch { stale = true; }
      if (!stale || attempt) return { locked: true }; await unlink(lock).catch(() => {}); }
  }
  try { return await fn(); } finally { await unlink(lock).catch(() => {}); }
}

const setJson = (run, path, value) => run(["config", "set", path, JSON.stringify(value), "--strict-json"]);
/** Put back what a run wrote, newest first, ONLY where the value is still the one we wrote (never overwrite someone else's later change). Returns failed paths. */
async function restore(run, writes, log) {
  const failed = [];
  for (const w of [...writes].reverse()) {
    const cur = await readConfig(run, w.path);
    if (cur.state === "error") { failed.push(w.path); continue; }
    if (!(cur.state === "value" && sameJson(cur.value, w.value)) && !(w.unset && cur.state === "unset")) continue;   // not ours any more: left alone
    if (w.prior.state === "value" && hasMask(w.prior.value)) { failed.push(`${w.path} (prior is masked)`); continue; }
    const r = w.prior.state === "unset" ? await run(["config", "unset", w.path]) : await setJson(run, w.path, w.prior.value);
    if (r?.code !== 0) failed.push(w.path);
  }
  if (failed.length) log.warn?.("hq-agents", `restore FAILED for ${failed.join(", ")}: check the config by hand`);
  return failed;
}

/** Apply. Returns {changed, written, seeded, error?, locked?}. Never throws. */
export async function applyHqAgents(run, env = process.env, log = console, { appDir = env?.BASHT_APP_DIR || "/app", dataDir = env?.OPENCLAW_DATA_DIR || "/data", io = { readFile, seedWorkspace }, now = Date.now } = {}) {
  const p = parseAgentsEnv(env); if (p.none) return { changed: false, written: [], seeded: [] };
  const stop = (why) => { log.warn?.("hq-agents", `not applied (${why}); nothing written`); return { changed: false, written: [], seeded: [], error: why }; };
  if (p.error) return stop(p.error);
  if (!isAbsolute(appDir) || !isAbsolute(dataDir)) return stop("appDir and dataDir must be absolute paths");
  if (relative(dataDir, appDir) === "" || !relative(dataDir, appDir).startsWith("..")) return stop("appDir must not be inside dataDir (an agent could supply its own spec)");
  const root = join(dataDir, "hq-agents"), journalPath = join(root, ".journal.json");
  const out = await withLock(root, async () => {
    let written = [];
    try {
      // 1. repair a killed run first: restore only what is still ours, then validate; the journal goes away only after a valid config
      let j = null; try { j = JSON.parse(await readFile(journalPath, "utf8")); } catch (e) { if (e.code !== "ENOENT") log.warn?.("hq-agents", "an unreadable journal was ignored"); }
      if (j?.writes?.length) {
        log.warn?.("hq-agents", `a previous run did not finish: replaying its journal (${j.writes.length} write(s))`);
        const failed = await restore(run, j.writes, log); const v0 = await run(["config", "validate"]);
        if (failed.length || v0?.code !== 0) return { changed: false, written: [], seeded: [], error: "a previous run left the config in an unverified state; it was NOT touched further" };
        await unlink(journalPath).catch(() => {});
      }
      // 2. read everything, stop before any write on anything unexpected
      const known = new Set((await readdir(join(appDir, "hq-agents")).catch(() => [])).filter((x) => ID_RE.test(x)));
      for (const id of p.remove) if (!known.has(id)) return stop(`${id} has no shipped spec: it cannot be removed here`);
      const specs = {};
      for (const id of p.ids) {
        let s; try { s = JSON.parse(await io.readFile(join(appDir, "hq-agents", id, "spec.json"), "utf8")); } catch { return stop(`no readable spec for ${id}`); }
        if (!isObj(s) || s.id !== id || !isObj(s.entry)) return stop(`spec of ${id} is malformed`);
        if (s.gateway !== p.gateway) return stop(`${id} belongs to ${s.gateway}, this gateway is ${p.gateway}`); specs[id] = s;
      }
      const cur = {}; for (const id of [...p.ids, ...p.remove]) cur[id] = await readConfig(run, entryKey(id));
      for (const [id, c] of Object.entries(cur)) { if (c.state === "error") return stop(`${entryKey(id)} could not be read (${c.why})`); if (c.state === "value" && (!isObj(c.value) || hasMask(c.value))) return stop(`${entryKey(id)} is not a plain readable object (masked or malformed)`); }
      const hooksCur = await readConfig(run, "hooks");
      if (hooksCur.state === "error") return stop(`hooks could not be read (${hooksCur.why})`);
      if (hooksCur.state === "value" && hasMask(hooksCur.value)) return stop("hooks carries a redaction marker: not readable, nothing written");
      if (hooksCur.state === "value" && hooksCur.value?.token === HOOKS_REF && !p.tokenSet) return stop(`hooks.token references ${HOOKS_TOKEN_ENV} but the variable is empty: the gateway would not start with it; restore the variable (nothing changed)`);
      const hp = p.ids.length && !p.tokenSet ? { writes: [] } : planHooks(hooksCur, p.ids, p.remove); if (hp.stop) return stop(hp.stop);
      const writes = [];
      for (const id of p.ids) writes.push(...planAgent(id, specs[id], cur[id], dirOf(dataDir, id), p.model, p.fallbacks, log));
      for (const id of p.remove) if (cur[id].state === "value") writes.push({ path: entryKey(id), value: null, unset: true, prior: cur[id] });
      writes.push(...hp.writes);
      // 3. journal, then write leaf by leaf, then validate
      if (writes.length) {
        await mkdir(root, { recursive: true });
        await writeAtomic(journalPath, JSON.stringify({ v: 1, ts: now(), writes: writes.map((w) => ({ path: w.path, value: w.unset ? null : w.value, unset: Boolean(w.unset), prior: w.prior })) }));
        for (const w of writes) {
          const r = w.unset ? await run(["config", "unset", w.path]) : await setJson(run, w.path, w.value);
          if (r?.code !== 0) { log.warn?.("hq-agents", `config ${w.unset ? "unset" : "set"} ${w.path} failed (exit=${r?.code}); putting back ${written.length} change(s)`); const f = await restore(run, written, log); if (!f.length) await unlink(journalPath).catch(() => {}); return { changed: false, written: [], seeded: [], error: `${w.path} exit ${r?.code}` }; }
          written.push(w);
        }
      }
      const v = await run(["config", "validate"]);
      if (v?.code !== 0) {
        if (!written.length) { log.warn?.("hq-agents", "the config does not validate (nothing of this run is written): left as is"); return { changed: false, written: [], seeded: [], error: `config validate exit ${v?.code}` }; }
        log.warn?.("hq-agents", `config validate failed (exit=${v?.code}); putting back ${written.length} change(s)`); const f = await restore(run, written, log); if (!f.length) await unlink(journalPath).catch(() => {});
        return { changed: false, written: [], seeded: [], error: `config validate exit ${v?.code}` };
      }
      await unlink(journalPath).catch(() => {});
      // 4. only now the filesystem: one agent's trouble never blocks the others or the config
      const seeded = [];
      for (const id of p.ids) { try { seeded.push(...(await io.seedWorkspace(join(appDir, "hq-agents", id, "workspace"), dirOf(dataDir, id), root)).map((f) => `${id}/${f}`)); } catch (e) { log.warn?.("hq-agents", `${id}: workspace not seeded (${e?.message ?? e}); the other agents are unaffected`); } }
      log.info?.("hq-agents", written.length ? `applied (${written.map((w) => w.path).join(", ")}); workspaces seeded: ${seeded.length} file(s)` : "already in place; nothing written");
      return { changed: written.length > 0, written: written.map((w) => w.path), seeded };
    } catch (err) {
      log.warn?.("hq-agents", `error (${err?.message ?? err}); putting back ${written.length} change(s)`);
      try { const f = await restore(run, written, log); if (!f.length && written.length) await unlink(journalPath).catch(() => {}); } catch { /* logged */ }
      return { changed: false, written: [], seeded: [], error: String(err?.message ?? err) };
    }
  }, now);
  if (out?.locked) { log.warn?.("hq-agents", "another start holds the lock: skipped (nothing written)"); return { changed: false, written: [], seeded: [], locked: true }; }
  return out;
}
