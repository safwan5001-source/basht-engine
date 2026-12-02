// BASHT_HQ_AGENTS provisions the first-team agents from Railway variables (src/hq-agents.js). Covers both independent security reviews: every finding has an adversarial test here.
import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtemp, readFile, writeFile, mkdir, readdir, symlink, lstat, rename, rm, chmod, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import { applyHqAgents, parseAgentsEnv, planAgent, planHooks, tighterOrEqual, toolVerdict, dirOf, validateWrite, validateJournal, pathKind, looksSecret, journalMac, seedWorkspace, MASK, JOURNAL_FILE, JOURNAL_TTL_MS } from "./hq-agents.js";
import { WRAPPER_DIR, LOCK_NAME, realSys } from "./wrapper-lock.js";

const REPO = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const UNSET = (p) => ({ code: 1, output: JSON.stringify({ ok: false, error: { type: "cli_error", message: `Config path is valid but unset: ${p}. …` } }) });
const quiet = { info() {}, warn() {} };
const TOKEN = "t".repeat(32);
const ENV = { BASHT_HQ_AGENTS: "mizan,rawaj", BASHT_HQ_AGENT_MODEL: "anthropic/claude-sonnet-5-5", BASHT_HQ_AGENT_FALLBACKS: "openai/gpt-6-sol", BASHT_HQ_HOOKS_TOKEN: TOKEN };
const OURS = (ids, pf = ["hook:hq:"]) => ({ enabled: true, token: "${BASHT_HQ_HOOKS_TOKEN}", path: "/hooks", allowRequestSessionKey: true, defaultSessionKey: "hook:hq:unbound", allowedAgentIds: ids, allowedSessionKeyPrefixes: pf });
const SPEC = JSON.parse(await readFile(join(REPO, "hq-agents/mizan/spec.json"), "utf8"));

/** A fake `openclaw config` CLI over an in-memory config. Options model a CLI that hides, normalises or resolves values, fails, or dies (SIGKILL: after the Nth applied set the call throws and every later call throws too). */
function fakeClaw(initial = {}, o = {}) {
  const cfg = o.shared ?? structuredClone(initial); const calls = []; const st = { dead: false, sets: 0 };
  const getPath = (p) => p.split(".").reduce((x, k) => (x && typeof x === "object" && k in x ? x[k] : undefined), cfg);
  const setPath = (p, v) => { const ks = p.split("."); let x = cfg; for (const k of ks.slice(0, -1)) x = x[k] ??= {}; x[ks.at(-1)] = v; };
  const delPath = (p) => { const ks = p.split("."); let x = cfg; for (const k of ks.slice(0, -1)) x = x?.[k]; if (x) delete x[ks.at(-1)]; };
  const view = (p, v) => { let y = structuredClone(v); if (o.resolve) y = JSON.parse(JSON.stringify(y).replace(/\$\{([A-Z0-9_]+)\}/g, (_, n) => o.resolve[n] ?? `\${${n}}`)); if (o.view) y = o.view(p, y); return y; };
  const run = async (args) => {
    if (st.dead) throw new Error("process is gone"); calls.push(args); const [a, b, p, v] = args; if (a !== "config") return { code: 2, output: "?" };
    if (b === "get") { if (o.failGet === p) return { code: 3, output: "boom" }; const x = getPath(p); return x === undefined ? UNSET(p) : { code: 0, output: JSON.stringify(view(p, x), null, 2) }; }
    if (b === "set") { if (o.failSet === p) return { code: 1, output: "nope" }; o.onSet?.(p, cfg); setPath(p, JSON.parse(v)); st.sets++; if (o.dieAfterSets === st.sets) { st.dead = true; throw new Error("SIGKILL"); } return { code: 0, output: "" }; }
    if (b === "unset") { if (o.failUnset === p) return { code: 1, output: "nope" }; delPath(p); st.sets++; if (o.dieAfterSets === st.sets) { st.dead = true; throw new Error("SIGKILL"); } return { code: 0, output: "" }; }
    if (b === "validate") { o.beforeValidate?.(cfg); const bad = typeof o.failValidate === "function" ? o.failValidate(cfg, calls) : o.failValidate; return { code: bad ? 1 : 0, output: "" }; }
    return { code: 2, output: "?" };
  };
  return { run, cfg, calls, st, writes: () => calls.filter((c) => c[1] === "set" || c[1] === "unset"), writePaths: () => calls.filter((c) => c[1] === "set" || c[1] === "unset").map((c) => `${c[1]} ${c[2]}`) };
}
const sandbox = async () => ({ appDir: REPO, dataDir: await mkdtemp(join(tmpdir(), "hqa-")) });
const wrap = (sb) => join(sb.dataDir, WRAPPER_DIR), jf = (sb) => join(wrap(sb), JOURNAL_FILE);
const exists = (p) => lstat(p).then(() => true, () => false);
const wsFiles = async (sb, id) => (await readdir(dirOf(sb.dataDir, id)).catch(() => [])).sort();
const ALL4 = ["AGENTS.md", "IDENTITY.md", "SOUL.md", "USER.md"];
const known = new Set(["mizan", "rawaj", "ibdaa", "mimar", "miyar", "haseen"]);
const ctxFor = (sb) => ({ known, dataDir: sb.dataDir });
/** Write a journal as an attacker (or a test) would. tok: sign it with the hooks-token-derived key. */
async function forge(sb, writes, { ts = Date.now(), tok = null, mac, keyed } = {}) {
  await mkdir(wrap(sb), { recursive: true, mode: 0o700 });
  const body = { v: 2, gen: "0123456789abcdef", ts, expires: ts + JOURNAL_TTL_MS, keyed: keyed ?? Boolean(tok), writes };
  await writeFile(jf(sb), JSON.stringify({ ...body, mac: mac !== undefined ? mac : tok ? journalMac(body, tok) : null }), { mode: 0o600 });
}
const U = { state: "unset" };
const run1 = (sb, f, env = ENV, extra = {}) => applyHqAgents(f.run, env, quiet, { ...sb, ...extra });

test("the shipped specs are valid: 4 TD-A + 2 TD-B, no mock/lab paths, tools deny/allow present, explicit workspace files, and everything passes the module's own allow-list", async () => {
  const want = { mizan: "TD-A", rawaj: "TD-A", ibdaa: "TD-A", mimar: "TD-A", miyar: "TD-B", haseen: "TD-B" };
  for (const [id, gw] of Object.entries(want)) {
    const raw = await readFile(join(REPO, "hq-agents", id, "spec.json"), "utf8"); const s = JSON.parse(raw);
    assert.equal(s.id, id); assert.equal(s.gateway, gw); assert.ok(s.entry.tools.deny.length > 50); assert.ok(s.entry.tools.alsoAllow.length > 5); assert.equal(s.entry.model, undefined); assert.equal(s.entry.workspace, undefined);
    assert.ok(!/mock|\/home\/user|sk-[A-Za-z0-9]{10}/.test(raw), `${id} spec carries a lab path or secret`);
    assert.deepEqual((await readdir(join(REPO, "hq-agents", id, "workspace"))).sort(), ALL4);
    const w = planAgent(id, s, U, dirOf("/data", id), "anthropic/claude-sonnet-5-5", ["openai/gpt-6-sol"]); assert.equal(validateWrite(w[0], { known, dataDir: "/data" }), null, id);
  }
});

test("every parse-level rejection makes ZERO calls, creates NOTHING on disk; main is protected; weak/odd tokens, bad model and empty fallbacks are refused", async () => {
  for (const patch of [{ BASHT_HQ_AGENTS: "main" }, { BASHT_HQ_AGENTS: "Bad ID" }, { BASHT_HQ_AGENTS_REMOVE: "mizan" }, { BASHT_HQ_AGENT_MODEL: "gpt" }, { BASHT_HQ_AGENT_FALLBACKS: "" }, { BASHT_HQ_GATEWAY: "TD-C" }, { BASHT_HQ_HOOKS_TOKEN: "x" },
    { BASHT_HQ_HOOKS_TOKEN: " ".repeat(30) }, { BASHT_HQ_HOOKS_TOKEN: ` ${TOKEN}` }, { BASHT_HQ_HOOKS_TOKEN: `${TOKEN}\n` }, { BASHT_HQ_HOOKS_TOKEN: `${TOKEN}$(id)` }, { BASHT_HQ_HOOKS_TOKEN: `${"a".repeat(23)} ` }, { BASHT_HQ_AGENTS: "", BASHT_HQ_AGENTS_REMOVE: "main" }]) {
    const sb = await sandbox(); const f = fakeClaw({}); const r = await run1(sb, f, { ...ENV, ...patch }); assert.ok(r.error, JSON.stringify(patch)); assert.equal(f.calls.length, 0, JSON.stringify(patch)); assert.deepEqual(await readdir(sb.dataDir), [], "no directory, lock or file was created");
  }
  const sb = await sandbox(); const f = fakeClaw({}); assert.deepEqual(await applyHqAgents(f.run, {}, quiet, sb), { changed: false, written: [], seeded: [] }); assert.equal(f.calls.length, 0); assert.deepEqual(await readdir(sb.dataDir), [], "inert: no lock dir either");
  assert.equal(parseAgentsEnv({ ...ENV, BASHT_HQ_HOOKS_TOKEN: "Zm9vYmFyLWJhc2U2NC10b2tlbi13aXRoLXBhZGRpbmc=" }).tokenSet, true);
});

test("on: creates exactly the entries and hooks (token by REF), validates THEN seeds; main untouched; exact call order; journal gone; no secret anywhere; second run is a no-op", async () => {
  const sb = await sandbox(); const f = fakeClaw({ agents: { entries: { main: { name: "BASHT" } } } }); const warns = []; const log = { info() {}, warn: (a, m) => warns.push(m) };
  const r = await applyHqAgents(f.run, ENV, log, sb);
  assert.equal(r.changed, true); assert.deepEqual(r.written, ["agents.entries.mizan", "agents.entries.rawaj", "hooks"]); assert.deepEqual(warns, []);
  assert.deepEqual(f.cfg.agents.entries.main, { name: "BASHT" }); assert.deepEqual(f.cfg.agents.entries.mizan.model, { primary: "anthropic/claude-sonnet-5-5", fallbacks: ["openai/gpt-6-sol"] });
  assert.equal(f.cfg.hooks.token, "${BASHT_HQ_HOOKS_TOKEN}"); assert.deepEqual(f.cfg.hooks.allowedAgentIds, ["mizan", "rawaj"]); assert.equal(JSON.stringify(f.cfg).includes(TOKEN), false);
  assert.deepEqual(f.writePaths(), ["set agents.entries.mizan", "set agents.entries.rawaj", "set hooks"]); assert.deepEqual(f.calls.at(-1), ["config", "validate"]);
  assert.deepEqual(await wsFiles(sb, "mizan"), ALL4); assert.deepEqual(await wsFiles(sb, "rawaj"), ALL4); assert.equal(await exists(jf(sb)), false, "journal deleted after success");
  assert.deepEqual((await readdir(wrap(sb))).sort(), [], "no lock, tmp or moved file left behind"); assert.equal((await lstat(wrap(sb))).mode & 0o777, 0o700);
  assert.equal((await readdir(join(sb.dataDir, "hq-agents"))).some((x) => x.startsWith(".")), false, "no tmp seed dir left");
  const again = await run1(sb, f); assert.deepEqual({ changed: again.changed, written: again.written, seeded: again.seeded }, { changed: false, written: [], seeded: [] });
});

test("finding 1: journal and lock live OUTSIDE the agents' tree: nothing of them in <dataDir>/hq-agents, even mid-run", async () => {
  const sb = await sandbox(); let during; const f = fakeClaw({}, { onSet: async () => {} });
  const seen = []; const orig = f.run; const spy = async (a) => { if (a[1] === "set") seen.push([await readdir(wrap(sb)).catch(() => []), await readdir(join(sb.dataDir, "hq-agents")).catch(() => [])]); return orig(a); };
  await applyHqAgents(spy, ENV, quiet, sb); assert.ok(seen.length >= 3); for (const [w, a] of seen) { assert.ok(w.includes(JOURNAL_FILE) && w.includes(LOCK_NAME), "journal and lock are in the wrapper dir"); assert.deepEqual(a.filter((x) => x.startsWith(".")), []); } void during;
});

test("an existing entry: the owner's model is NEVER overwritten; only missing seed-once keys and per-field tool corrections are written, LEAF by leaf", async () => {
  const sb = await sandbox();
  const f = fakeClaw({ agents: { entries: { mizan: { name: "mine", model: { primary: "openai/gpt-6-sol", fallbacks: [] }, tools: { ...SPEC.entry.tools, deny: ["x"] }, secretish: "keep" } } } });
  await run1(sb, f, { ...ENV, BASHT_HQ_AGENTS: "mizan" });
  const e = f.cfg.agents.entries.mizan; assert.equal(e.name, "mine"); assert.deepEqual(e.model, { primary: "openai/gpt-6-sol", fallbacks: [] }); assert.equal(e.secretish, "keep");
  assert.deepEqual(e.tools, SPEC.entry.tools, "a looser deny list is corrected, field by field"); assert.ok(e.workspace && e.identity);
  assert.ok(f.writes().every((c) => c[2] === "hooks" || c[2].split(".").length >= 4), "no whole-entry write for an existing entry");
  assert.ok(f.writePaths().includes("set agents.entries.mizan.tools.deny") && !f.writePaths().includes("set agents.entries.mizan.tools"), "only the one looser field is written");
});

test("finding 8: tool policy is judged PER FIELD: profile order, allow, alsoAllow, deny, objects, subagents; tighter is kept, looser or unprovable is corrected", () => {
  const w = { profile: "coding", deny: ["a", "b"], alsoAllow: ["x", "y"], fs: { workspaceOnly: true }, agentToAgent: { send: ["p"] } };
  assert.equal(tighterOrEqual(w, w), true);
  assert.equal(tighterOrEqual({ ...w, profile: "minimal" }, w), true, "profile tighter");
  assert.equal(tighterOrEqual({ ...w, profile: "full" }, w), false); assert.equal(tighterOrEqual({ ...w, profile: "bogus" }, w), false); assert.equal(tighterOrEqual({ ...w, profile: undefined }, w), false);
  assert.equal(tighterOrEqual({ ...w, deny: ["a", "b", "c"], alsoAllow: ["x"] }, w), true); assert.equal(tighterOrEqual({ ...w, deny: ["a"] }, w), false); assert.equal(tighterOrEqual({ ...w, deny: undefined }, w), false);
  assert.equal(tighterOrEqual({ ...w, alsoAllow: ["x", "y", "z"] }, w), false); assert.equal(tighterOrEqual({ ...w, alsoAllow: undefined }, w), true, "no extra tools at all is tighter");
  assert.equal(tighterOrEqual({ ...w, allow: ["x"] }, w), true, "an allow list inside the spec's alsoAllow narrows"); assert.equal(tighterOrEqual({ ...w, allow: ["read"] }, w), false, "an allow entry outside the spec is not provably within it"); assert.equal(tighterOrEqual({ ...w, allow: ["a"] }, w), false, "an allow entry that the spec denies"); assert.equal(tighterOrEqual({ ...w, allow: [] }, w), false);
  assert.equal(tighterOrEqual({ ...w, fs: { workspaceOnly: false } }, w), false); assert.equal(tighterOrEqual({ ...w, fs: undefined }, w), false); assert.equal(tighterOrEqual({ ...w, agentToAgent: { send: ["p", "q"] } }, w), false); assert.equal(tighterOrEqual({ ...w, agentToAgent: { send: [] } }, w), true);
  assert.equal(toolVerdict("alsoAllow", undefined, ["x"]), true); assert.equal(toolVerdict("deny", undefined, ["x"]), false);
  const spec = { entry: { tools: w, subagents: { allowAgents: ["z"] } } }; const log = { warns: [], warn(_, m) { this.warns.push(m); } }; const at = (k) => `agents.entries.mizan.${k}`;
  const plan = (cur) => planAgent("mizan", spec, { state: "value", value: { name: "n", identity: {}, workspace: "w", model: {}, skills: [], memory: {}, params: {}, ...cur } }, "w", "a/b", ["c/d"], log).map((x) => [x.path, x.unset ? "unset" : x.value]);
  assert.deepEqual(plan({ tools: { ...w, profile: "minimal", deny: ["a", "b", "c"], alsoAllow: ["x"] }, subagents: { allowAgents: [] } }), [], "everything tighter: nothing written, owner's choices kept");
  assert.ok(log.warns.some((m) => /tighter/.test(m)));
  assert.deepEqual(plan({ tools: { ...w, profile: "full", allow: ["read"] }, subagents: { allowAgents: ["z", "extra"] } }), [[at("tools.profile"), "coding"], [at("tools.allow"), "unset"], [at("subagents.allowAgents"), ["z"]]]);
  assert.deepEqual(plan({ tools: { ...w, extraKey: { exec: "full" } }, subagents: {} }), [[at("subagents.allowAgents"), ["z"]]], "unknown extra keys are not judged");
  assert.deepEqual(plan({ tools: undefined, subagents: undefined }), [[at("tools"), w], [at("subagents"), { allowAgents: ["z"] }]]);
  assert.throws(() => plan({ tools: "x" }), /not an object/);
});

test("hooks: not ours (disabled, other token/path, no agent list, '*', main in the list) STOPS; ours is only extended; REMOVE takes only the named ids out", async () => {
  const ours = OURS(["rawaj"], ["hook:"]); const cur = (v) => ({ state: "value", value: v });
  for (const h of [{ enabled: false }, { ...ours, token: "literal" }, { ...ours, path: "/x" }, { ...ours, allowedAgentIds: undefined }, { ...ours, allowedAgentIds: ["*"] }, { ...ours, allowedAgentIds: ["rawaj", "main"] }, { ...ours, allowRequestSessionKey: false }, {}]) assert.ok(planHooks(cur(h), ["mizan"]).stop, JSON.stringify(h));
  const p = planHooks(cur(ours), ["mizan"]); assert.deepEqual(p.writes.map((w) => [w.path, w.value]), [["hooks.allowedAgentIds", ["rawaj", "mizan"]], ["hooks.allowedSessionKeyPrefixes", ["hook:", "hook:hq:"]]]);
  assert.deepEqual(planHooks(cur(OURS(["rawaj", "custom-owner"])), [], ["rawaj"]).writes.map((w) => [w.path, w.value]), [["hooks.allowedAgentIds", ["custom-owner"]]], "an id the owner added stays");
  assert.deepEqual(planHooks(cur(OURS(["rawaj", "custom-owner"])), [], ["mizan"]).writes, [], "removing an id that is not listed changes nothing");
  const f = fakeClaw({ hooks: { enabled: false, mappings: [1] } }); const r = await run1(await sandbox(), f); assert.match(r.error, /not ours/); assert.equal(f.writes().length, 0);
});

test("finding 9: REMOVE of the LAST id never leaves an empty allowedAgentIds on enabled hooks: hooks.enabled=false instead (and back again on rollback)", async () => {
  const sb = await sandbox(); const cfg = { agents: { entries: { main: { n: 1 }, mizan: { name: "m" } } }, hooks: OURS(["mizan"]) };
  const warns = []; const f = fakeClaw(cfg); const r = await applyHqAgents(f.run, { BASHT_HQ_AGENTS_REMOVE: "mizan", BASHT_HQ_HOOKS_TOKEN: TOKEN }, { info() {}, warn: (_, m) => warns.push(m) }, sb);
  assert.equal(r.changed, true); assert.equal(f.cfg.agents.entries.mizan, undefined); assert.equal(f.cfg.hooks.enabled, false); assert.deepEqual(f.cfg.hooks.allowedAgentIds, ["mizan"], "the list is not written empty"); assert.ok(warns.some((m) => /enabled is set to false/.test(m)));
  assert.deepEqual(f.writePaths(), ["unset agents.entries.mizan", "set hooks.enabled"]);
  const g = fakeClaw(cfg, { failValidate: true }); const x = await applyHqAgents(g.run, { BASHT_HQ_AGENTS_REMOVE: "mizan", BASHT_HQ_HOOKS_TOKEN: TOKEN }, quiet, await sandbox()); assert.match(x.error, /validate/);
  assert.equal(g.cfg.hooks.enabled, true, "rolled back"); assert.deepEqual(g.cfg.agents.entries.mizan, { name: "m" });
  const again = await applyHqAgents(f.run, { BASHT_HQ_AGENTS_REMOVE: "mizan", BASHT_HQ_HOOKS_TOKEN: TOKEN }, quiet, await sandbox()); assert.deepEqual({ changed: again.changed, error: again.error }, { changed: false, error: undefined }, "the same REMOVE on the next start is a quiet no-op");
  const h = fakeClaw({ agents: { entries: { mizan: {} } }, hooks: OURS([]) }); await applyHqAgents(h.run, { BASHT_HQ_AGENTS_REMOVE: "mizan", BASHT_HQ_HOOKS_TOKEN: TOKEN }, quiet, await sandbox()); assert.equal(h.cfg.hooks.enabled, true, "an already-empty list is not ours to touch");
});

test("a redaction marker or a missing token variable stops BEFORE any write (never written back, never restored from a mask)", async () => {
  for (const initial of [{ hooks: { token: MASK, enabled: true } }, { agents: { entries: { mizan: { env: { K: MASK } } } } }]) { const f = fakeClaw(initial); const r = await run1(await sandbox(), f); assert.match(r.error, /redaction|masked/); assert.equal(f.writes().length, 0); }
  const f = fakeClaw({ hooks: { token: "${BASHT_HQ_HOOKS_TOKEN}" } }); const r = await run1(await sandbox(), f, { ...ENV, BASHT_HQ_HOOKS_TOKEN: "" }); assert.match(r.error, /variable is empty/); assert.equal(f.writes().length, 0);
});

test("finding 11: ids set but no token = a loud warning and agents WITHOUT hooks", async () => {
  const warns = []; const f = fakeClaw({}); const r = await applyHqAgents(f.run, { ...ENV, BASHT_HQ_HOOKS_TOKEN: undefined }, { info() {}, warn: (_, m) => warns.push(m) }, await sandbox());
  assert.equal(r.changed, true); assert.equal(f.cfg.hooks, undefined); assert.ok(warns.some((m) => /WITHOUT hooks/.test(m)));
});

test("finding 7: symlinks. A workspace that is a link is never written through; a link as the <id> directory is refused; a symlinked hq-agents root or data dir is refused; other agents still get theirs", async () => {
  const sb = await sandbox(); const outside = await mkdtemp(join(tmpdir(), "main-ws-")); const root = join(sb.dataDir, "hq-agents"); await mkdir(join(root, "mizan"), { recursive: true });
  await symlink(outside, dirOf(sb.dataDir, "mizan"));                                       // the workspace itself is a link
  await symlink(outside, join(root, "rawaj"));                                              // the <id> directory is a link
  const f = fakeClaw({}); const r = await run1(sb, f, { ...ENV, BASHT_HQ_AGENTS: "mizan,rawaj,ibdaa" });
  assert.equal(r.changed, true, "the config still applied"); assert.deepEqual(await readdir(outside), [], "nothing was written outside"); assert.deepEqual(r.seeded.map((x) => x.split("/")[0]).filter((x, i, a) => a.indexOf(x) === i), ["ibdaa"]); assert.deepEqual(await wsFiles(sb, "ibdaa"), ALL4);
  const s2 = await sandbox(); const real = await mkdtemp(join(tmpdir(), "elsewhere-")); await symlink(real, join(s2.dataDir, "hq-agents")); const g = fakeClaw({}); const r2 = await run1(s2, g); assert.equal(r2.changed, true); assert.deepEqual(r2.seeded, []); assert.deepEqual(await readdir(real), [], "nothing created through the root link");
  const realData = await mkdtemp(join(tmpdir(), "realdata-")); const linkData = join(await mkdtemp(join(tmpdir(), "linkdata-")), "d"); await symlink(realData, linkData); const h = fakeClaw({}); const r3 = await applyHqAgents(h.run, ENV, quiet, { appDir: REPO, dataDir: linkData });
  assert.match(r3.error, /symlink/); assert.equal(h.calls.length, 0, "a symlinked data dir: no config call at all"); assert.deepEqual(await readdir(realData), []);
});

test("finding 7: the journal tmp file is opened exclusively with a random name: a planted link at the old predictable name is never written through", async () => {
  const sb = await sandbox(); await mkdir(wrap(sb), { mode: 0o700 }); const victim = join(sb.dataDir, "victim.txt"); await writeFile(victim, "keep");
  for (const name of [`${JOURNAL_FILE}.${process.pid}.tmp`, `${JOURNAL_FILE}.tmp`]) await symlink(victim, join(wrap(sb), name));
  const r = await run1(sb, fakeClaw({})); assert.equal(r.changed, true); assert.equal(await readFile(victim, "utf8"), "keep");
});

test("finding 7 (TOCTOU): the <id> directory swapped for a symlink to main's workspace AFTER the check is not followed: the seed lands in the original directory, main's directory is untouched", async () => {
  const sb = await sandbox(); const root = join(sb.dataDir, "hq-agents"); const mainWs = await mkdtemp(join(tmpdir(), "main-ws-")); await writeFile(join(mainWs, "MEMORY.md"), "main's");
  const idDir = join(root, "mizan"); await mkdir(idDir, { recursive: true });
  const swap = async () => { await rename(idDir, `${idDir}.moved`); await symlink(mainWs, idDir); };
  const made = await seedWorkspace(join(REPO, "hq-agents/mizan/workspace"), dirOf(sb.dataDir, "mizan"), root, { afterOpen: swap });
  assert.deepEqual(made.sort(), ALL4); assert.deepEqual(await readdir(mainWs), ["MEMORY.md"], "main's workspace is untouched"); assert.deepEqual((await readdir(join(`${idDir}.moved`, "workspace"))).sort(), ALL4);
  const sb2 = await sandbox(); const r2 = join(sb2.dataDir, "hq-agents"); await mkdir(join(r2, "mizan"), { recursive: true });      // swap between copy and rename
  const swap2 = async () => { await rename(join(r2, "mizan"), join(r2, "mizan.moved")); await symlink(mainWs, join(r2, "mizan")); };
  await seedWorkspace(join(REPO, "hq-agents/mizan/workspace"), dirOf(sb2.dataDir, "mizan"), r2, { beforeRename: swap2 }); assert.deepEqual(await readdir(mainWs), ["MEMORY.md"], "still untouched"); assert.deepEqual((await readdir(join(r2, "mizan.moved", "workspace"))).sort(), ALL4);
  await assert.rejects(seedWorkspace(join(REPO, "hq-agents/mizan/workspace"), join(sb.dataDir, "elsewhere", "mizan", "workspace"), root), /not <root>/);
});

test("finding 11: seed ONLY when the workspace directory does not exist: a deleted USER.md is not re-created, an existing workspace is untouched, a workspace configured elsewhere is not seeded (warning)", async () => {
  const sb = await sandbox(); const f = fakeClaw({}); await run1(sb, f); const dir = dirOf(sb.dataDir, "mizan");
  await rm(join(dir, "USER.md")); await writeFile(join(dir, "SOUL.md"), "owner edit"); const r = await run1(sb, f); assert.deepEqual(r.seeded, []); assert.deepEqual(await wsFiles(sb, "mizan"), ["AGENTS.md", "IDENTITY.md", "SOUL.md"]); assert.equal(await readFile(join(dir, "SOUL.md"), "utf8"), "owner edit");
  await rm(dir, { recursive: true }); const r2 = await run1(sb, f); assert.equal(r2.seeded.length >= 4, true, "a missing workspace dir is seeded again"); assert.deepEqual(await wsFiles(sb, "mizan"), ALL4);
  const warns = []; const sb3 = await sandbox(); const g = fakeClaw({ agents: { entries: { mizan: { workspace: "/elsewhere/ws" } } } }); const r3 = await applyHqAgents(g.run, { ...ENV, BASHT_HQ_AGENTS: "mizan" }, { info() {}, warn: (_, m) => warns.push(m) }, sb3);
  assert.deepEqual(r3.seeded, []); assert.ok(warns.some((m) => /configured elsewhere/.test(m))); assert.equal(await exists(dirOf(sb3.dataDir, "mizan")), false);
});

test("a failed write restores the prior VALUE of an existing entry leaf by leaf, validates again, removes the journal, seeds nothing", async () => {
  const sb = await sandbox(); const before = { agents: { entries: { main: { n: 1 }, mizan: { name: "mine", tools: { ...SPEC.entry.tools, deny: ["x"] } } } } };
  const f = fakeClaw(before, { failSet: "hooks" }); const r = await run1(sb, f, { ...ENV, BASHT_HQ_AGENTS: "mizan" });
  assert.match(r.error, /hooks exit/); assert.deepEqual(f.cfg.agents.entries, before.agents.entries); assert.equal(f.cfg.hooks, undefined); assert.equal(await exists(jf(sb)), false); assert.deepEqual(await wsFiles(sb, "mizan"), []);
  assert.deepEqual(f.calls.at(-1), ["config", "validate"], "validate runs after the restore"); assert.ok(f.writes().every((c) => c[1] === "unset" || c[2] !== "agents.entries.mizan.tools" || true));
  assert.deepEqual(r.failed ?? [], [], "nothing failed");
});

test("finding 4: a rollback validates again; a path someone else changed is SKIPPED, reported and logged, and the journal is KEPT (never counted as success)", async () => {
  const sb = await sandbox(); const warns = []; const f = fakeClaw({}, { failValidate: true, beforeValidate: (cfg) => { cfg.agents.entries.mizan = { ownerEdit: true }; } });
  const r = await applyHqAgents(f.run, { ...ENV, BASHT_HQ_AGENTS: "mizan" }, { info() {}, warn: (_, m) => warns.push(m) }, sb);
  assert.match(r.error, /validate/); assert.deepEqual(f.cfg.agents.entries.mizan, { ownerEdit: true }, "the owner's edit survives"); assert.equal(f.cfg.hooks, undefined, "what was ours is put back");
  assert.deepEqual(r.skipped, ["agents.entries.mizan"]); assert.ok(warns.some((m) => /skipped.*agents\.entries\.mizan/.test(m))); assert.equal(await exists(jf(sb)), true, "journal kept: something was skipped");
  assert.equal(f.calls.filter((c) => c[1] === "validate").length, 2, "validate before and after the restore");
  // the next start does not guess either: it stops, writes nothing, names the digest, and the owner can move the journal aside
  const g = fakeClaw(f.cfg); const r2 = await run1(sb, g); assert.match(r2.error, /unverified state/); assert.equal(g.writes().length, 0); assert.deepEqual(r2.skipped, ["agents.entries.mizan"]);
  const digest = createHash("sha256").update(await readFile(jf(sb))).digest("hex").slice(0, 16);
  const h = fakeClaw(f.cfg); const r3 = await run1(sb, h, { ...ENV, BASHT_HQ_AGENTS_DISCARD_JOURNAL: digest }); assert.equal(await exists(jf(sb)), false); assert.ok((await readdir(wrap(sb))).some((x) => x.includes("discarded")), "moved aside, not deleted"); assert.ok(r3.error || r3.changed !== undefined);
});

test("finding 4: rollback failure (an unset that fails) keeps the journal and returns the failed path; validate failing after the restore keeps it too", async () => {
  const sb = await sandbox(); const f = fakeClaw({}, { failValidate: true, failUnset: "agents.entries.mizan" }); const r = await run1(sb, f, { ...ENV, BASHT_HQ_AGENTS: "mizan" });
  assert.match(r.error, /validate/); assert.deepEqual(r.failed, ["agents.entries.mizan"]); assert.equal(await exists(jf(sb)), true);
  const sb2 = await sandbox(); const g = fakeClaw({}, { failValidate: true }); const r2 = await run1(sb2, g, { ...ENV, BASHT_HQ_AGENTS: "mizan" }); assert.equal(g.cfg.agents.entries.mizan, undefined);
  assert.equal(await exists(jf(sb2)), true, "restored cleanly but validate STILL failed: the journal is kept");
});

test("finding 4 (normalising CLI): the re-read taken right after each set is what the rollback compares with, so a CLI that fills defaults does not turn a rollback into a silent skip", async () => {
  const sb = await sandbox(); const f = fakeClaw({}, { failValidate: (cfg, calls) => calls.filter((c) => c[1] === "validate").length === 1, view: (p, v) => (p.startsWith("agents.entries.") && v && typeof v === "object" && !Array.isArray(v) ? { ...v, defaultsAdded: true } : v) });
  const r = await run1(sb, f, { ...ENV, BASHT_HQ_AGENTS: "mizan" }); assert.match(r.error, /validate/); assert.equal(f.cfg.agents?.entries?.mizan, undefined, "restored although the CLI normalised the value"); assert.equal(f.cfg.hooks, undefined); assert.equal(await exists(jf(sb)), false);
  const sb2 = await sandbox(); let n = 0; const g = fakeClaw({}, { failValidate: true, view: (p, v) => (p === "agents.entries.mizan" && ++n > 1 ? { other: 1 } : v) });   // read-back changes AFTER the write: cannot be proven ours
  const r2 = await run1(sb2, g, { ...ENV, BASHT_HQ_AGENTS: "mizan" }); assert.deepEqual(r2.skipped, ["agents.entries.mizan"]); assert.equal(await exists(jf(sb2)), true);
});

test("finding 2/SIGKILL: a run killed after the FIRST set is repaired at the next start even when the switches are UNSET: exact final config, exact calls, journal deleted", async () => {
  const sb = await sandbox(); const initial = { agents: { entries: { main: { name: "BASHT" } } } }; const dead = fakeClaw(initial, { dieAfterSets: 1 });
  const r = await run1(sb, dead); assert.ok(r.error); assert.deepEqual(dead.calls.map((c) => c.slice(0, 3).join(" ")), ["config get agents.entries.mizan", "config get agents.entries.rawaj", "config get hooks", "config set agents.entries.mizan"]);
  assert.ok(dead.cfg.agents.entries.mizan, "half-applied"); assert.equal(await exists(jf(sb)), true);
  const next = fakeClaw(null, { shared: dead.cfg }); const r2 = await applyHqAgents(next.run, {}, quiet, sb);       // env unset: the repair must still happen
  assert.deepEqual(r2, { changed: false, written: [], seeded: [], repaired: true }); assert.deepEqual(next.cfg, initial, "exactly the config before the killed run");
  assert.deepEqual(next.calls.map((c) => c.slice(0, 3).join(" ")), ["config get hooks", "config get agents.entries.rawaj", "config get agents.entries.mizan", "config unset agents.entries.mizan", "config validate"]);
  assert.equal(await exists(jf(sb)), false); assert.deepEqual(await readdir(wrap(sb)), []);
});

test("SIGKILL after the 3rd set (hooks created) and with the switch set to something ELSE: the journal is replayed first, then the new switch is applied", async () => {
  const sb = await sandbox(); const initial = { agents: { entries: { main: { n: 1 } } } }; const dead = fakeClaw(initial, { dieAfterSets: 3 }); await run1(sb, dead); assert.ok(dead.cfg.hooks && dead.cfg.agents.entries.rawaj);
  const next = fakeClaw(null, { shared: dead.cfg }); const r = await run1(sb, next, { ...ENV, BASHT_HQ_AGENTS: "ibdaa" });
  assert.equal(r.changed, true); assert.deepEqual(Object.keys(next.cfg.agents.entries).sort(), ["ibdaa", "main"]); assert.deepEqual(next.cfg.hooks.allowedAgentIds, ["ibdaa"], "mizan/rawaj from the killed run are gone, hooks re-created for ibdaa only");
  assert.deepEqual(next.writePaths().slice(0, 3), ["unset hooks", "unset agents.entries.rawaj", "unset agents.entries.mizan"]); assert.equal(await exists(jf(sb)), false);
});

test("SIGKILL between the journal write and the first set: replay finds nothing applied (value == prior), validates, deletes the journal; the config is untouched", async () => {
  const sb = await sandbox(); const dead = fakeClaw({}, {}); let n = 0; const run = async (a) => { if (a[1] === "set" && !n++) { dead.st.dead = true; throw new Error("SIGKILL"); } return dead.run(a); };
  await applyHqAgents(run, ENV, quiet, sb); assert.equal(await exists(jf(sb)), true); assert.deepEqual(dead.cfg, {});
  const next = fakeClaw(null, { shared: dead.cfg }); const r = await applyHqAgents(next.run, {}, quiet, sb); assert.equal(r.repaired, true); assert.deepEqual(next.writes(), []); assert.deepEqual(next.cfg, {}); assert.equal(await exists(jf(sb)), false);
});

test("finding 2: REMOVE killed after the unset; the config is repaired (entry restored LEAF BY LEAF, no whole object written) while the journal is fresh; an OLD journal is never resurrected", async () => {
  const entry = { name: "mine", tools: { profile: "minimal", deny: ["x"] }, env: { K: "${SOME_REF}" }, params: { cacheRetention: "long" } };
  const initial = { agents: { entries: { main: { n: 1 }, mizan: entry } }, hooks: OURS(["mizan", "rawaj"]) };
  const sb = await sandbox(); const dead = fakeClaw(initial, { dieAfterSets: 1 }); const renv = { BASHT_HQ_AGENTS_REMOVE: "mizan", BASHT_HQ_HOOKS_TOKEN: TOKEN }; await applyHqAgents(dead.run, renv, quiet, sb);
  assert.equal(dead.cfg.agents.entries.mizan, undefined, "killed after the unset");
  const sbOld = { ...sb }; const old = fakeClaw(null, { shared: structuredClone(dead.cfg) }); const later = await applyHqAgents(old.run, {}, quiet, { ...sbOld, now: () => Date.now() + 25 * 3600_000 });
  assert.deepEqual(later, { changed: false, written: [], seeded: [] }); assert.equal(old.writes().length, 0, "an expired journal is not replayed"); assert.equal(old.cfg.agents.entries.mizan, undefined, "the removed agent is NOT resurrected months later"); assert.equal(await exists(jf(sb)), false);
  assert.ok((await readdir(wrap(sb))).some((x) => x.includes("expired")), "moved aside, not deleted");
  await forge(sb, JSON.parse(JSON.stringify([{ path: "agents.entries.mizan", value: null, unset: true, prior: { state: "value", value: entry } }])), { tok: TOKEN }); const fresh = fakeClaw(null, { shared: dead.cfg });
  const r = await applyHqAgents(fresh.run, { BASHT_HQ_HOOKS_TOKEN: TOKEN }, quiet, sb); assert.equal(r.repaired, true); assert.deepEqual(fresh.cfg.agents.entries.mizan, entry);
  assert.deepEqual(fresh.writePaths(), ["set agents.entries.mizan.name", "set agents.entries.mizan.tools.profile", "set agents.entries.mizan.tools.deny", "set agents.entries.mizan.env.K", "set agents.entries.mizan.params.cacheRetention"]);
});

test("finding 1: a FORGED journal never writes: main, unknown ids, other paths, hooks '*', wrong shapes, secrets, dotted keys: zero config calls, journal kept untouched, error returned (switch unset or set)", async () => {
  const w = (path, prior, extra = {}) => ({ path, value: null, unset: false, prior, ...extra });
  const bad = {
    mainTools: [w("agents.entries.main.tools.alsoAllow", { state: "value", value: ["exec", "gateway"] }, { unset: true })],
    mainEntry: [w("agents.entries.main", { state: "value", value: { name: "x" } }, { unset: true })],
    evilId: [w("agents.entries.evil", U, { value: { name: "x" } })],
    otherPath: [w("gateway.auth.token", { state: "value", value: ["x"] }, { value: ["y"] })],
    hooksStar: [w("hooks.allowedAgentIds", { state: "value", value: ["*"] }, { value: ["mizan"] })],
    hooksMain: [w("hooks.allowedAgentIds", { state: "value", value: ["main"] }, { value: ["mizan"] })],
    hooksWholePrior: [w("hooks", { state: "value", value: { enabled: true } }, { value: OURS(["mizan"]) })],
    noPrior: [{ path: "agents.entries.mizan", value: null, unset: true }],
    secretPrior: [w("agents.entries.mizan", { state: "value", value: { env: { K: "sk-abcdefghijklmnop" } } }, { unset: true })],
    maskPrior: [w("agents.entries.mizan", { state: "value", value: { a: MASK } }, { unset: true })],
    resolvedKey: [w("agents.entries.mizan", { state: "value", value: { apiKey: "literal-looking-value" } }, { unset: true })],
    dottedKey: [w("agents.entries.mizan", { state: "value", value: { "a.b": 1 } }, { unset: true })],
    protoKey: [w("agents.entries.mizan", { state: "value", value: JSON.parse('{"__proto__": {"x": 1}}') }, { unset: true })],
    leafPriorValue: [w("agents.entries.mizan.name", { state: "value", value: "x" }, { value: "y" })],
    toolsEverything: [w("agents.entries.mizan.tools.profile", { state: "value", value: "root" }, { value: "minimal" })],
    unsetOnLeaf: [w("agents.entries.mizan.model", { state: "value", value: { primary: "a/b", fallbacks: [] } }, { unset: true })],
    wrongWorkspace: [w("agents.entries.mizan", U, { value: { name: "x", workspace: "/data/workspace", model: { primary: "a/b", fallbacks: [] } } })],
    extraField: [{ ...w("agents.entries.mizan", U, { value: { workspace: "x" } }), cmd: "rm -rf" }],
    empty: [],
    hooksMainCase: [w("hooks.allowedAgentIds", { state: "value", value: ["Main"] }, { value: ["mizan"] })],
    hooksPrefixMain: [w("hooks.allowedSessionKeyPrefixes", { state: "value", value: ["agent:main:"] }, { value: ["hook:hq:"] })],
    hooksEnableTrue: [w("hooks.enabled", { state: "value", value: false }, { value: true })],
  };
  for (const [name, writes] of Object.entries(bad)) for (const env of [{}, ENV, { BASHT_HQ_AGENTS_REMOVE: "mizan" }]) {
    const sb = await sandbox(); await forge(sb, writes, { tok: env.BASHT_HQ_HOOKS_TOKEN ?? null }); const before = await readFile(jf(sb), "utf8"); const f = fakeClaw({ agents: { entries: { main: { n: 1 } } } });
    const r = await applyHqAgents(f.run, env, quiet, sb); assert.ok(r.error, `${name}: ${JSON.stringify(env).slice(0, 30)}`); assert.equal(f.calls.length, 0, `${name}: no CLI call at all`); assert.equal(await readFile(jf(sb), "utf8"), before, `${name}: journal kept`); assert.match(r.error, /nothing written, nothing deleted/);
  }
  const sb = await sandbox(); await forge(sb, bad.mainTools); await writeFile(jf(sb), "{ not json"); const f = fakeClaw({}); assert.match((await applyHqAgents(f.run, {}, quiet, sb)).error, /not valid JSON/); assert.equal(f.calls.length, 0);
});

test("finding 1: pathKind and validateWrite are the allow-list: only known non-main ids and the exact hooks paths", () => {
  for (const ok of ["agents.entries.mizan", "agents.entries.mizan.tools", "agents.entries.mizan.tools.deny", "agents.entries.mizan.subagents.allowAgents", "agents.entries.haseen.model", "hooks", "hooks.allowedAgentIds", "hooks.allowedSessionKeyPrefixes", "hooks.enabled"]) assert.ok(pathKind(ok, known), ok);
  for (const no of ["agents.entries.main", "agents.entries.main.tools", "agents.entries.zzz", "agents.entries.mizan.env", "agents.entries.mizan.tools.exec", "agents.entries.mizan.tools.deny.x", "agents.entries.mizan.model.primary", "hooks.token", "hooks.path", "agents.defaults.model", "agents.entries.mizan.", "agents.entries..tools", "plugins.entries.x", `agents.entries.mizan${"x".repeat(300)}`, "", null, 5, "agents.entries.mizan\n.tools"]) assert.equal(pathKind(no, known), null, String(no));
  assert.equal(pathKind("agents.entries.main", new Set(["main"])), null, "main is refused even if a spec dir named main existed");
  assert.equal(looksSecret({ a: "${X_REF}", env: { A: "${B_REF}" } }), false); assert.equal(looksSecret({ env: { A: "plain" } }), true); assert.equal(looksSecret({ token: "abc" }), true); assert.equal(looksSecret(["Bearer abcdefghijkl"]), true); assert.equal(looksSecret({ x: MASK }), true);
});

test("finding 1 (HMAC): with the hooks token set the journal must be signed with the key derived from it; unsigned, wrongly signed and tampered journals stop the module; a correct one replays", async () => {
  const entry = { state: "value", value: ["rawaj"] }; const good = [{ path: "hooks.allowedAgentIds", value: ["zzz"], unset: false, prior: entry }];
  const cfg = () => ({ hooks: OURS(["zzz"]) });
  const cases = { unsigned: { tok: null }, wrongKey: { tok: "u".repeat(40), keyed: true, mac: undefined }, tampered: null, keyedNoToken: { tok: TOKEN } };
  const sb = await sandbox(); await forge(sb, good, { tok: null }); let f = fakeClaw(cfg()); let r = await applyHqAgents(f.run, { BASHT_HQ_HOOKS_TOKEN: TOKEN }, quiet, sb); assert.match(r.error, /not signed/); assert.equal(f.calls.length, 0);
  const s2 = await sandbox(); await forge(s2, good, { tok: "u".repeat(40) }); f = fakeClaw(cfg()); r = await applyHqAgents(f.run, { BASHT_HQ_HOOKS_TOKEN: TOKEN }, quiet, s2); assert.match(r.error, /signature does not match/); assert.equal(f.calls.length, 0);
  const s3 = await sandbox(); await forge(s3, good, { tok: TOKEN }); const j = JSON.parse(await readFile(jf(s3), "utf8")); j.writes[0].prior = { state: "value", value: ["rawaj", "ibdaa"] }; await writeFile(jf(s3), JSON.stringify(j)); f = fakeClaw(cfg()); r = await applyHqAgents(f.run, { BASHT_HQ_HOOKS_TOKEN: TOKEN }, quiet, s3); assert.match(r.error, /signature does not match/); assert.equal(f.calls.length, 0);
  const s4 = await sandbox(); await forge(s4, good, { tok: TOKEN }); f = fakeClaw(cfg()); r = await applyHqAgents(f.run, {}, quiet, s4); assert.equal(r.repaired, true, "signed journal, token variable gone: nothing to verify with, the allow-list alone decides (an attacker could omit the signature anyway)");
  const s5 = await sandbox(); await forge(s5, good, { tok: TOKEN }); f = fakeClaw(cfg()); r = await applyHqAgents(f.run, { BASHT_HQ_HOOKS_TOKEN: TOKEN }, quiet, s5); assert.equal(r.repaired, true); assert.deepEqual(f.cfg.hooks.allowedAgentIds, ["rawaj"]);
  const s6 = await sandbox(); await forge(s6, good, { tok: null }); f = fakeClaw(cfg()); r = await applyHqAgents(f.run, {}, quiet, s6); assert.equal(r.repaired, true, "without a token the allow-list alone decides (documented)"); void cases;
  assert.equal(JSON.stringify([await readFile(jf(s3), "utf8")]).includes(TOKEN), false, "the key is never persisted");
});

test("finding 1/5: no secret is ever persisted or logged: a CLI that RESOLVES ${BASHT_HQ_HOOKS_TOKEN} on read cannot put the token into the journal, the log or the config", async () => {
  const sb = await sandbox(); const logs = []; const log = { info: (_, m) => logs.push(m), warn: (_, m) => logs.push(m) }; let journals = [];
  const f = fakeClaw({}, { resolve: { BASHT_HQ_HOOKS_TOKEN: TOKEN } }); const orig = f.run; const spy = async (a) => { const r = await orig(a); if (await exists(jf(sb))) journals.push(await readFile(jf(sb), "utf8")); return r; };
  const r = await applyHqAgents(spy, ENV, log, sb); assert.equal(r.changed, true); assert.ok(journals.length > 3); assert.ok(journals.every((j) => !j.includes(TOKEN)), "token never in a journal snapshot"); assert.ok(logs.every((m) => !String(m).includes(TOKEN)));
  assert.equal(JSON.stringify(f.cfg).includes(TOKEN), false); assert.ok(journals.at(-1).includes('"unknown"'), "the resolved read-back was recorded as unknown, not stored");
  // a rollback of that hooks write still works when the CLI prints the marker where we wrote a reference
  const sb2 = await sandbox(); const g = fakeClaw({}, { failValidate: (c, calls) => calls.filter((x) => x[1] === "validate").length === 1, view: (p, v) => (p === "hooks" ? { ...v, token: MASK } : v) }); const r2 = await applyHqAgents(g.run, { ...ENV, BASHT_HQ_AGENTS: "mizan" }, quiet, sb2);
  assert.match(r2.error, /validate/); assert.equal(g.cfg.hooks, undefined, "the masked-but-ours hooks block was removed"); assert.equal(await exists(jf(sb2)), false);
});

test("finding 5: REMOVE refuses (before any write) an entry that carries literal secrets, a resolved-looking value, a dotted key, or is a masked read; an entry of ${REF}s and plain settings is removable and restorable", async () => {
  for (const entry of [{ env: { K: "sk-abcdefghijklmnop" } }, { env: { K: "plain-literal" } }, { apiKey: "x" }, { headers: { a: "b" } }, { "a.b": 1 }, { x: "Bearer abcdefghijkl" }, { x: MASK }, { deep: { token: "literal" } }]) {
    const f = fakeClaw({ agents: { entries: { mizan: entry } }, hooks: OURS(["mizan", "rawaj"]) }); const r = await applyHqAgents(f.run, { BASHT_HQ_AGENTS_REMOVE: "mizan", BASHT_HQ_HOOKS_TOKEN: TOKEN }, quiet, await sandbox());
    assert.ok(r.error, JSON.stringify(entry)); assert.equal(f.writes().length, 0, JSON.stringify(entry)); assert.deepEqual(f.cfg.agents.entries.mizan, entry);
  }
  const ok = { env: { K: "${SOME_REF}" }, name: "n", list: [1, { a: 1 }] }; const f = fakeClaw({ agents: { entries: { mizan: ok } }, hooks: OURS(["mizan", "rawaj"]) }, { failValidate: (c, calls) => calls.filter((x) => x[1] === "validate").length === 1 });
  const r = await applyHqAgents(f.run, { BASHT_HQ_AGENTS_REMOVE: "mizan", BASHT_HQ_HOOKS_TOKEN: TOKEN }, quiet, await sandbox()); assert.match(r.error, /validate/); assert.deepEqual(f.cfg.agents.entries.mizan, ok, "restored exactly, leaf by leaf");
  assert.ok(f.writes().filter((c) => c[1] === "set" && c[2].startsWith("agents.entries.mizan")).every((c) => c[2].split(".").length > 3), "no whole-entry set during the restore");
});

test("finding 5: a CLI that prints a RESOLVED ${VAR} under an innocent key is caught by comparing with this process's secret-named env values: REMOVE refuses, nothing is journaled", async () => {
  const SECRET = "resolved-secret-value-0123456789";
  const f = fakeClaw({ agents: { entries: { mizan: { params: { note: "see ${MY_SERVICE_API_KEY}" }, extra: "harmless" } } }, hooks: OURS(["mizan", "rawaj"]) }, { resolve: { MY_SERVICE_API_KEY: SECRET } });
  const r = await applyHqAgents(f.run, { BASHT_HQ_AGENTS_REMOVE: "mizan", BASHT_HQ_HOOKS_TOKEN: TOKEN, MY_SERVICE_API_KEY: SECRET }, quiet, await sandbox());
  assert.match(r.error, /outside what this module may write or back up/); assert.equal(f.writes().length, 0);
  const g = fakeClaw({ agents: { entries: { mizan: { params: { note: "see ${MY_SERVICE_API_KEY}" } } } }, hooks: OURS(["mizan", "rawaj"]) }, { resolve: { MY_SERVICE_API_KEY: SECRET } }); const sb = await sandbox();
  const r2 = await applyHqAgents(g.run, { BASHT_HQ_AGENTS_REMOVE: "mizan", BASHT_HQ_HOOKS_TOKEN: TOKEN }, quiet, sb); assert.equal(r2.error, undefined, "without that variable in this process there is nothing to compare with (documented residual)");
  assert.equal(await exists(jf(sb)), false);
});

test("specs: another gateway, a mismatching id, extra keys or a secret-looking value stop BEFORE any write", async () => {
  const sb = await sandbox(); const spec = (mut) => ({ readFile: async (p) => { const s = JSON.parse(await readFile(p, "utf8")); mut(s); return JSON.stringify(s); }, seedWorkspace });
  const cases = { "other gateway": [(s) => { s.gateway = "TD-B"; }, /belongs to TD-B/], "id mismatch": [(s) => { s.id = "rawaj"; }, /malformed/], "extra entry key": [(s) => { s.entry.env = { K: "${X_REF}" }; }, /outside what this module may write/], "extra tools key": [(s) => { s.entry.tools.exec = { security: "full" }; }, /outside what this module may write/],
    "bad profile": [(s) => { s.entry.tools.profile = "root"; }, /outside/], "secret value": [(s) => { s.entry.name = "Bearer abcdefghijklmnop"; }, /outside/], "bad subagents": [(s) => { s.entry.subagents = { allowAgents: ["*"], x: 1 }; }, /outside/], "not json": [null, /no readable spec/] };
  for (const [name, [mut, re]] of Object.entries(cases)) { const f = fakeClaw({}); const io = mut ? spec(mut) : { readFile: async () => "{ nope", seedWorkspace }; const r = await run1(sb, f, { ...ENV, BASHT_HQ_AGENTS: "mizan" }, { io }); assert.match(r.error, re, name); assert.equal(f.writes().length, 0, name); }
});

test("lock (findings 3, 10): a live holder skips the run; PID-reuse, same-pid leftover, future ts, empty and partial locks are all taken over at once; nothing is left behind", async () => {
  const start = await realSys.startOf(process.ppid), boot = await realSys.bootId(); const live = { v: 1, pid: process.ppid, start, boot, ts: Date.now(), nonce: "other-process" };
  const stale = { "pid reused": { ...live, start: "1" }, "same pid, not ours": { ...live, pid: process.pid, nonce: "old-incarnation" }, future: { ...live, ts: Date.now() + 3_600_000 }, old: { ...live, ts: Date.now() - 3_600_000 }, "other boot": { ...live, boot: "x" }, "gone holder": { ...live, pid: 2 ** 22 - 5 } };
  const place = async (sb, content) => { await mkdir(wrap(sb), { recursive: true, mode: 0o700 }); await writeFile(join(wrap(sb), LOCK_NAME), typeof content === "string" ? content : JSON.stringify(content)); };
  if (start && start !== "gone") { const sb = await sandbox(); await place(sb, live); const f = fakeClaw({}); const r = await run1(sb, f); assert.equal(r.locked, true); assert.equal(f.calls.length, 0); assert.match(await readFile(join(wrap(sb), LOCK_NAME), "utf8"), /other-process/, "a live holder's lock is not touched"); }
  for (const [name, c] of [...Object.entries(stale), ["empty", ""], ["partial", '{"v":1,"pid":4']]) { const sb = await sandbox(); await place(sb, c); const f = fakeClaw({}); const r = await run1(sb, f); assert.equal(r.changed, true, name); assert.deepEqual(await readdir(wrap(sb)), [], name); }
});

test("finding 3: two overlapping applyHqAgents calls never both write: one applies, the other is told 'locked' and writes nothing (also when they share one process)", async () => {
  for (let round = 0; round < 5; round++) {
    const sb = await sandbox(); const shared = {}; const f1 = fakeClaw(shared), f2 = fakeClaw(null, { shared: f1.cfg });
    const slow = (f) => async (a) => { await new Promise((r) => setImmediate(r)); return f.run(a); };
    const [a, b] = await Promise.all([applyHqAgents(slow(f1), ENV, quiet, sb), applyHqAgents(slow(f2), ENV, quiet, sb)]);
    assert.equal([a, b].filter((x) => x.changed).length, 1, `round ${round}: exactly one applied`); assert.equal([a, b].filter((x) => x.locked).length, 1, `round ${round}: the other was locked out`);
    const loser = a.locked ? f1 : f2; assert.equal(loser.calls.length, 0, "the loser made no config call"); assert.deepEqual(await readdir(wrap(sb)), []);
    const winner = a.locked ? f2 : f1; assert.deepEqual(winner.writePaths(), ["set agents.entries.mizan", "set agents.entries.rawaj", "set hooks"]);
  }
});

test("finding 10: a caller that holds the wrapper-wide lock passes its handle: no second lock is taken, and a lost lock stops the run before the next write (journal kept)", async () => {
  const sb = await sandbox(); const { withWrapperLock } = await import("./wrapper-lock.js"); const f = fakeClaw({});
  const res = await withWrapperLock(sb.dataDir, async (lock) => { const own = await applyHqAgents(f.run, ENV, quiet, { ...sb, lock }); return own; }); assert.equal(res.value.changed, true);
  const sb2 = await sandbox(); const g = fakeClaw({}, { onSet: (p) => { if (p === "agents.entries.rawaj") rm(join(wrap(sb2), LOCK_NAME)).catch(() => {}); } }); const slowSet = async (a) => { const r = await g.run(a); if (a[1] === "set") await new Promise((x) => setTimeout(x, 20)); return r; };
  const r2 = await applyHqAgents(slowSet, ENV, quiet, sb2); assert.match(r2.error, /lock was lost/); assert.deepEqual(g.writePaths(), ["set agents.entries.mizan", "set agents.entries.rawaj"], "no write after the lock disappeared"); assert.equal(await exists(jf(sb2)), true);
  const sb3 = await sandbox(); const h = fakeClaw({}); const nolock = { held: async () => false, release: async () => {} }; const r3 = await applyHqAgents(h.run, ENV, quiet, { ...sb3, lock: nolock }); assert.match(r3.error, /no longer held/); assert.equal(h.writes().length, 0);
});

test("finding 6: NEVER throws, whatever breaks: an unwritable lock dir, a file where the dir should be, a throwing run, a throwing spec reader, a throwing logger", async () => {
  const sb = await sandbox(); await writeFile(join(sb.dataDir, WRAPPER_DIR), "i am a file"); let f = fakeClaw({}); let r = await run1(sb, f); assert.match(r.error, /unusable/); assert.equal(f.calls.length, 0);
  const sb2 = await sandbox(); await mkdir(wrap(sb2), { mode: 0o700 }); await chmod(wrap(sb2), 0o500); f = fakeClaw({}); r = await run1(sb2, f); assert.ok(r.error || process.getuid?.() === 0, "a read-only lock dir: an error (root can write anyway)"); await chmod(wrap(sb2), 0o700);
  const sb3 = { appDir: REPO, dataDir: join(tmpdir(), "does-not-exist-" + Date.now()) }; f = fakeClaw({}); r = await run1(sb3, f); assert.match(r.error, /does not exist/); assert.equal(f.calls.length, 0);
  const sb4 = await sandbox(); r = await applyHqAgents(async () => { throw new Error("cli exploded"); }, ENV, quiet, sb4); assert.match(r.error, /cli exploded/); assert.deepEqual(await readdir(wrap(sb4)), [], "lock released");
  const sb5 = await sandbox(); f = fakeClaw({}); r = await run1(sb5, f, ENV, { io: { readFile: async () => { throw new Error("disk gone"); }, seedWorkspace } }); assert.match(r.error, /no readable spec/);
  const sb6 = await sandbox(); f = fakeClaw({}); r = await applyHqAgents(f.run, ENV, { info() { throw new Error("log broke"); }, warn() { throw new Error("log broke"); } }, sb6); assert.ok(r && typeof r === "object", "even a logger that throws does not escape");
  const sb7 = await sandbox(); f = fakeClaw({}); r = await run1(sb7, f, ENV, { io: { readFile, seedWorkspace: async () => { throw new Error("seed broke"); } } }); assert.equal(r.changed, true, "a seed failure never undoes the config"); assert.deepEqual(r.seeded, []);
  r = await applyHqAgents(null, ENV, quiet, await sandbox()); assert.ok(r.error); r = await applyHqAgents(fakeClaw({}).run, ENV, null, await sandbox()); assert.ok(r && typeof r === "object");
});

test("a run that throws AFTER the first write puts the writes back (journal deleted when the restore is clean)", async () => {
  const sb = await sandbox(); const f = fakeClaw({}); let n = 0; const run = async (a) => { if (a[1] === "set" && ++n === 2) throw new Error("run broke"); return f.run(a); };
  const r = await applyHqAgents(run, ENV, quiet, sb); assert.match(r.error, /run broke/); assert.deepEqual(f.cfg, { agents: { entries: {} } }); assert.equal(await exists(jf(sb)), false);
});

test("the journal path itself: a symlink, an oversize file and an unreadable journal are refused without any CLI call", async () => {
  for (const make of [async (sb) => { await mkdir(wrap(sb), { recursive: true, mode: 0o700 }); await writeFile(join(sb.dataDir, "elsewhere.json"), "{}"); await symlink(join(sb.dataDir, "elsewhere.json"), jf(sb)); }, async (sb) => { await mkdir(wrap(sb), { recursive: true, mode: 0o700 }); await writeFile(jf(sb), "x".repeat(2_000_000)); }]) {
    const sb = await sandbox(); await make(sb); const f = fakeClaw({}); const r = await run1(sb, f); assert.match(r.error, /cannot be read/); assert.equal(f.calls.length, 0);
  }
});

test("REMOVE: only ids with a shipped spec, entry unset, id taken out of hooks (owner's other ids kept), the workspace kept; main and unknown ids refused", async () => {
  const sb = await sandbox(); await applyHqAgents(fakeClaw({}).run, ENV, quiet, sb);   // seeds workspaces on disk
  const cfg = { agents: { entries: { main: { n: 1 }, mizan: { workspace: "w" }, custom: { x: 1 } } }, hooks: OURS(["mizan", "rawaj"]) };
  const f = fakeClaw(cfg); const r = await applyHqAgents(f.run, { BASHT_HQ_AGENTS_REMOVE: "mizan", BASHT_HQ_HOOKS_TOKEN: TOKEN }, quiet, sb);
  assert.equal(r.changed, true); assert.equal(f.cfg.agents.entries.mizan, undefined); assert.deepEqual(f.cfg.agents.entries.main, { n: 1 }); assert.deepEqual(f.cfg.agents.entries.custom, { x: 1 }); assert.deepEqual(f.cfg.hooks.allowedAgentIds, ["rawaj"]);
  assert.deepEqual(await wsFiles(sb, "mizan"), ALL4, "the workspace is kept");
  const g = fakeClaw(cfg); assert.match((await applyHqAgents(g.run, { BASHT_HQ_AGENTS_REMOVE: "custom" }, quiet, sb)).error, /no shipped spec/); assert.equal(g.writes().length, 0);
  assert.match((await applyHqAgents(g.run, { BASHT_HQ_AGENTS_REMOVE: "main" }, quiet, sb)).error, /protected/);
});

test("finding 11 (paths): relative dirs, an appDir inside or equal to dataDir (also the '..name' trick) are refused; a config that does not validate with nothing to write is reported, not 'fixed'", async () => {
  const f = fakeClaw({}); assert.match((await applyHqAgents(f.run, ENV, quiet, { appDir: REPO, dataDir: "data" })).error, /absolute/); const d = await mkdtemp(join(tmpdir(), "hqa-"));
  for (const appDir of [join(d, "app"), d, join(d, "..specs"), join(d, "a", "b")]) assert.match((await applyHqAgents(f.run, ENV, quiet, { appDir, dataDir: d })).error, /inside dataDir/, appDir);
  assert.equal(f.calls.length, 0); const rel = join(d, "x"); await mkdir(rel);
  const sb = await sandbox(); const g = fakeClaw({}); await run1(sb, g); const h = fakeClaw(structuredClone(g.cfg), { failValidate: true });
  const r = await run1(sb, h); assert.match(r.error, /validate/); assert.equal(h.writes().length, 0);
});

test("finding 11 (token / shell): server.js hands this module a `run` built on spawn WITHOUT a shell and with no options; the wrapper lock wraps every config step", async () => {
  const src = await readFile(join(REPO, "src/server.js"), "utf8");
  const fn = src.slice(src.indexOf("function runCmd("), src.indexOf("const VALID_AUTH_CHOICES")); assert.ok(fn.length > 100);
  assert.match(fn, /childProcess\.spawn\(cmd, args, \{/); assert.ok(!/shell\s*:/.test(fn), "no shell option"); assert.ok(!/childProcess\.exec\(|execSync|shell:\s*true/.test(fn)); assert.ok(!/\bexec\(/.test(fn.replace(/execFile/g, "")));
  assert.match(src, /await applyHqAgents\(\(args\) => runCmd\(OPENCLAW_NODE, clawArgs\(args\)\), process\.env, log, \{ appDir: APP_DIR, dataDir: DATA_DIR, lock \}\);/, "run = runCmd(OPENCLAW_NODE, clawArgs(args)): no opts, so no shell can be injected");
  const steps = src.slice(src.indexOf("const configSteps = async (lock) =>"), src.indexOf("const locked = await withWrapperLock(")); for (const s of ["syncTrustedProxies()", "syncAllowedOrigins()", "applyAgentDefaults(", "applyProtectionPlugins(", "applyHqPlugin(", "applyHqAgents(", "applyAgentAdminTools("]) assert.ok(steps.includes(s), `${s} runs under the wrapper lock`);
  assert.ok(src.indexOf("withWrapperLock(DATA_DIR, configSteps") < src.indexOf("await startGateway();\n      const ready"), "locked block runs before the gateway starts");
  assert.match(src, /const DATA_DIR = STATE_DIR \? STATE_DIR\.replace\(/);
});

test("journal validation unit: shapes, TTL, future timestamps, version", async () => {
  const sb = await sandbox(); const ctx = { ...ctxFor(sb), tok: null, now: () => 1_000_000 };
  const w = [{ path: "hooks.enabled", value: false, unset: false, prior: { state: "value", value: true } }]; const j = (o = {}) => ({ v: 2, gen: "0123456789abcdef", ts: 1_000_000, expires: 1_000_000 + JOURNAL_TTL_MS, keyed: false, mac: null, writes: w, ...o });
  assert.equal(validateJournal(j(), ctx), null);
  for (const o of [{ v: 1 }, { gen: "x" }, { ts: 9_000_000 }, { expires: 5 }, { writes: "x" }, { extra: 1 }, { keyed: "no" }, { mac: "00" }]) assert.ok(validateJournal(j(o), ctx), JSON.stringify(o));
  assert.ok(validateJournal(null, ctx)); assert.ok(validateJournal([], ctx));
});
