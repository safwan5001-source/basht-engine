// BASHT_HQ_AGENTS provisions the first-team agents from Railway variables (src/hq-agents.js). Covers both independent security reviews: every finding has an adversarial test here.
import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtemp, readFile, writeFile, mkdir, readdir, symlink, lstat, rename, rm, chmod, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { spawn } from "node:child_process";
import { applyHqAgents, parseAgentsEnv, planAgent, planHooks, tighterOrEqual, toolVerdict, extraVerdict, dirOf, validateWrite, validateJournal, validateEnvelope, pathKind, looksSecret, journalMac, journalKid, deriveJournalKey, loadFileKey, seedWorkspace, MASK, JOURNAL_FILE, JOURNAL_TTL_MS } from "./hq-agents.js";
import { WRAPPER_DIR, LOCK_NAME, realSys, acquireLock, ensureWrapperDir } from "./wrapper-lock.js";
import { fileClaw } from "./hq-agents.fakecli.mjs";

const REPO = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const UNSET = (p) => ({ code: 1, output: JSON.stringify({ ok: false, error: { type: "cli_error", message: `Config path is valid but unset: ${p}. …` } }) });
const quiet = { info() {}, warn() {} };
const TOKEN = "t".repeat(32);
const ENV = { BASHT_HQ_AGENTS: "mizan,rawaj", BASHT_HQ_AGENT_MODEL: "anthropic/claude-sonnet-5-5", BASHT_HQ_AGENT_FALLBACKS: "openai/gpt-6-sol", BASHT_HQ_HOOKS_TOKEN: TOKEN };
const OURS = (ids, pf = ["hook:hq:"]) => ({ enabled: true, token: "${BASHT_HQ_HOOKS_TOKEN}", path: "/hooks", allowRequestSessionKey: true, defaultSessionKey: "hook:hq:unbound", allowedAgentIds: ids, allowedSessionKeyPrefixes: pf });
const SPEC = JSON.parse(await readFile(join(REPO, "hq-agents/mizan/spec.json"), "utf8"));
const SPECS = Object.fromEntries(await Promise.all(["mizan", "rawaj", "ibdaa", "mimar", "miyar", "haseen"].map(async (id) => [id, JSON.parse(await readFile(join(REPO, `hq-agents/${id}/spec.json`), "utf8"))])));

/** A fake `openclaw config` CLI over an in-memory config. Options model a CLI that hides, normalises or resolves values, fails, or dies (SIGKILL: after the Nth applied set the call throws and every later call throws too). */
function fakeClaw(initial = {}, o = {}) {
  const cfg = o.shared ?? structuredClone(initial); const calls = []; const st = { dead: false, sets: 0 };
  const getPath = (p) => p.split(".").reduce((x, k) => (x && typeof x === "object" && k in x ? x[k] : undefined), cfg);
  const setPath = (p, v) => { const ks = p.split("."); let x = cfg; for (const k of ks.slice(0, -1)) x = x[k] ??= {}; x[ks.at(-1)] = v; };
  const delPath = (p) => { const ks = p.split("."); let x = cfg; for (const k of ks.slice(0, -1)) x = x?.[k]; if (x) delete x[ks.at(-1)]; };
  const view = (p, v) => { let y = structuredClone(v); if (o.resolve) y = JSON.parse(JSON.stringify(y).replace(/\$\{([A-Z0-9_]+)\}/g, (_, n) => o.resolve[n] ?? `\${${n}}`)); if (o.view) y = o.view(p, y); return y; };
  const run = async (args) => {
    if (st.dead) throw new Error("process is gone"); calls.push(args); const [a, b, p, v] = args;
    if (a === "agents" && b === "list") { const ents = cfg.agents?.entries ?? {}; const model = (e) => e?.model?.primary ?? cfg.agents?.defaults?.model?.primary ?? "default/model"; const rows = [{ id: "main", model: model(ents.main), isDefault: true }, ...Object.entries(ents).filter(([k]) => k !== "main").map(([k, e]) => ({ id: k, model: model(e), isDefault: false }))]; return { code: 0, output: JSON.stringify(o.list ? o.list(rows, cfg) : rows, null, 2) }; }
    if (a !== "config") return { code: 2, output: "?" };
    if (b === "get") { if (o.failGet === p) return { code: 3, output: "boom" }; const x = getPath(p); return x === undefined ? UNSET(p) : { code: 0, output: JSON.stringify(view(p, x), null, 2) }; }
    if (b === "set") { if (o.failSet === p) return { code: 1, output: "nope" }; o.onSet?.(p, cfg); setPath(p, JSON.parse(v)); st.sets++;
      if (o.normalize && /^agents\.entries\.(?!main)[a-z]/.test(p) && !cfg.agents.ownership) { cfg.agents.defaults = { ...cfg.agents.defaults, systemAgent: { agentId: "main" } }; cfg.agents.ownership = "explicit"; cfg.agents.entries.main = { ...cfg.agents.entries.main, workspace: "/pinned/main/workspace" }; }   /* what the real OpenClaw CLI does */ if (o.dieAfterSets === st.sets) { st.dead = true; throw new Error("SIGKILL"); } return { code: 0, output: "" }; }
    if (b === "unset") { if (o.failUnset === p) return { code: 1, output: "nope" }; delPath(p); st.sets++; if (o.dieAfterSets === st.sets) { st.dead = true; throw new Error("SIGKILL"); } return { code: 0, output: "" }; }
    if (b === "validate") { st.validates = (st.validates ?? 0) + 1; o.beforeValidate?.(cfg, calls); if (o.dieAtValidate === st.validates) { st.dead = true; throw new Error("SIGKILL"); } const bad = typeof o.failValidate === "function" ? o.failValidate(cfg, calls) : o.failValidate; return { code: bad ? 1 : 0, output: "" }; }
    return { code: 2, output: "?" };
  };
  return { run, cfg, calls, st, writes: () => calls.filter((c) => c[1] === "set" || c[1] === "unset"), writePaths: () => calls.filter((c) => c[1] === "set" || c[1] === "unset").map((c) => `${c[1]} ${c[2]}`) };
}
const sandbox = async () => ({ appDir: REPO, dataDir: await mkdtemp(join(tmpdir(), "hqa-")) });
const wrap = (sb) => join(sb.dataDir, WRAPPER_DIR), jf = (sb) => join(wrap(sb), JOURNAL_FILE);
const leftover = async (sb) => (await readdir(wrap(sb))).filter((x) => x !== "hq-agents.journal.key" && !x.startsWith("hq-agents.seeded.")).sort();   // the key and the seed markers are meant to stay
const exists = (p) => lstat(p).then(() => true, () => false);
const wsFiles = async (sb, id) => (await readdir(dirOf(sb.dataDir, id)).catch(() => [])).sort();
const ALL4 = ["AGENTS.md", "IDENTITY.md", "SOUL.md", "USER.md"];
const known = new Set(["mizan", "rawaj", "ibdaa", "mimar", "miyar", "haseen"]);
const ctxFor = (sb) => ({ known, dataDir: sb.dataDir });
/** Write a journal the way a holder of the key would (tok: the hooks token that was mixed into the key); mac/key overrides forge a wrong signature. */
async function forge(sb, writes, { ts = Date.now(), tok = null, mac, key, committed = false } = {}) {
  await mkdir(wrap(sb), { recursive: true, mode: 0o700 });
  const fileKey = await loadFileKey(wrap(sb), true); const k = key ?? deriveJournalKey(fileKey);
  const body = { v: 3, gen: "0123456789abcdef", ts, expires: ts + JOURNAL_TTL_MS, kid: journalKid(k), baseline: 0, committed, writes };
  await writeFile(jf(sb), JSON.stringify({ ...body, mac: mac !== undefined ? mac : journalMac(body, k) }), { mode: 0o600 });
}
const U = { state: "unset" };
const nValidate = (calls) => calls.filter((c) => c[1] === "validate").length;
const afterBaseline = (cfg, calls) => nValidate(calls) > 1;                 // the config is valid before the run writes, invalid after
const onlyFinal = (cfg, calls) => nValidate(calls) === 2;                   // invalid only at the run's own final validate
const ENTRYOF = (id) => ({ name: "mine", tools: SPECS[id].entry.tools, subagents: SPECS[id].entry.subagents });
const ENTRY = (x = {}) => ({ name: "mine", tools: SPEC.entry.tools, subagents: SPEC.entry.subagents, ...x });   // an entry as a shipped agent carries it (removable and restorable)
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
  assert.deepEqual(f.writePaths(), ["set agents.entries.mizan", "set agents.entries.rawaj", "set hooks"]); { const kinds = f.calls.map((c) => c[1]); assert.ok(kinds.lastIndexOf("validate") > kinds.lastIndexOf("set"), "the last validate comes after the last write"); assert.ok(f.calls.findIndex((c) => c[0] === "agents") < f.calls.findIndex((c) => c[1] === "set"), "main is checked before the first write"); assert.deepEqual(f.calls.slice(-2).map((c) => c.slice(0, 3).join(" ")), ["agents list --json", "config get agents.entries.main"], "and once more after the writes, before the commit"); }
  assert.equal(JSON.stringify(f.calls).includes(TOKEN), false, "the token value never reaches an argv: only the ${BASHT_HQ_HOOKS_TOKEN} reference does"); assert.ok(f.calls.some((c) => c[3]?.includes("${BASHT_HQ_HOOKS_TOKEN}")));
  assert.deepEqual(f.calls.filter((c) => c[1] === "validate").length, 2, "baseline validate before the first write, one after the last");
  assert.deepEqual(await wsFiles(sb, "mizan"), ALL4); assert.deepEqual(await wsFiles(sb, "rawaj"), ALL4); assert.equal(await exists(jf(sb)), false, "journal deleted after success");
  assert.deepEqual(await leftover(sb), [], "no lock, tmp or moved file left behind"); assert.equal((await lstat(wrap(sb))).mode & 0o777, 0o700);
  assert.equal((await readdir(join(sb.dataDir, "hq-agents"))).some((x) => x.startsWith(".")), false, "no tmp seed dir left");
  const again = await run1(sb, f); assert.deepEqual({ changed: again.changed, written: again.written, seeded: again.seeded }, { changed: false, written: [], seeded: [] });
});

test("finding 1: journal and lock live OUTSIDE the agents' tree: in the 0700 wrapper dir at every write, nothing of them in <dataDir>/hq-agents", async () => {
  const sb = await sandbox(); const f = fakeClaw({}); const seen = []; const spy = async (a) => { if (a[1] === "set") seen.push([await readdir(wrap(sb)).catch(() => []), await readdir(join(sb.dataDir, "hq-agents")).catch(() => [])]); return f.run(a); };
  await applyHqAgents(spy, ENV, quiet, sb); assert.equal(seen.length, 3); for (const [w, a] of seen) { assert.ok(w.includes(JOURNAL_FILE) && w.includes(LOCK_NAME), "journal and lock are in the wrapper dir"); assert.deepEqual(a.filter((x) => x.startsWith(".")), []); }
});

test("an existing entry: the owner's model is NEVER overwritten; only missing seed-once keys and per-field tool corrections are written, LEAF by leaf", async () => {
  const sb = await sandbox();
  const f = fakeClaw({ agents: { entries: { mizan: { name: "mine", model: { primary: "openai/gpt-6-sol", fallbacks: [] }, tools: { ...SPEC.entry.tools, deny: ["x"] } } } } });
  await run1(sb, f, { ...ENV, BASHT_HQ_AGENTS: "mizan" });
  const e = f.cfg.agents.entries.mizan; assert.equal(e.name, "mine"); assert.deepEqual(e.model, { primary: "openai/gpt-6-sol", fallbacks: [] });
  assert.deepEqual(e.tools, SPEC.entry.tools, "a looser deny list is corrected, field by field"); assert.ok(e.workspace && e.identity);
  assert.ok(f.writes().every((c) => c[2] === "hooks" || c[2].split(".").length >= 4), "no whole-entry write for an existing entry");
  assert.ok(f.writePaths().includes("set agents.entries.mizan.tools.deny") && !f.writePaths().includes("set agents.entries.mizan.tools"), "only the one looser field is written");
});

test("finding 8: tool policy is judged PER FIELD: profile (own value or minimal only), allow, alsoAllow, deny, objects WITHOUT extra keys, TOOL_KEYS the spec lacks, unknown keys; tighter is kept, looser or unprovable is corrected", () => {
  const w = { profile: "coding", deny: ["a", "b"], alsoAllow: ["x", "y"], fs: { workspaceOnly: true }, agentToAgent: { send: ["p"] } };
  assert.equal(tighterOrEqual(w, w), true);
  assert.equal(tighterOrEqual({ ...w, profile: "minimal" }, w), true, "minimal is tighter than anything");
  for (const profile of ["full", "messaging", "bogus", undefined]) assert.equal(tighterOrEqual({ ...w, profile }, w), false, String(profile));
  assert.equal(toolVerdict("profile", "messaging", "coding"), false, "profiles are not assumed to nest");
  assert.equal(tighterOrEqual({ ...w, deny: ["a", "b", "c"], alsoAllow: ["x"] }, w), true); assert.equal(tighterOrEqual({ ...w, deny: ["a"] }, w), false); assert.equal(tighterOrEqual({ ...w, deny: undefined }, w), false);
  assert.equal(tighterOrEqual({ ...w, alsoAllow: ["x", "y", "z"] }, w), false); assert.equal(tighterOrEqual({ ...w, alsoAllow: undefined }, w), true, "no extra tools at all is tighter");
  assert.equal(tighterOrEqual({ ...w, allow: ["x"] }, w), true, "an allow list inside the spec's alsoAllow narrows"); assert.equal(tighterOrEqual({ ...w, allow: ["read"] }, w), false, "an allow entry outside the spec is not provably within it"); assert.equal(tighterOrEqual({ ...w, allow: ["a"] }, w), false, "an allow entry that the spec denies"); assert.equal(tighterOrEqual({ ...w, allow: [] }, w), false);
  assert.equal(tighterOrEqual({ ...w, fs: { workspaceOnly: false } }, w), false); assert.equal(tighterOrEqual({ ...w, fs: undefined }, w), false);
  assert.equal(tighterOrEqual({ ...w, fs: { workspaceOnly: true, extraPaths: ["/data"] } }, w), false, "an extra key inside an object field is looser");
  assert.equal(tighterOrEqual({ ...w, agentToAgent: { send: ["p", "q"] } }, w), false); assert.equal(tighterOrEqual({ ...w, agentToAgent: { send: [] } }, w), true); assert.equal(tighterOrEqual({ ...w, agentToAgent: { send: [], allowAll: true } }, w), false);
  assert.equal(tighterOrEqual({ ...w, elevated: { enabled: true } }, w), false, "a TOOL_KEYS member the spec lacks"); assert.equal(tighterOrEqual({ ...w, exec: { security: "full" } }, w), false, "an unknown key");
  assert.equal(extraVerdict("deny", ["z"], w), true); assert.equal(extraVerdict("alsoAllow", [], w), true); assert.equal(extraVerdict("alsoAllow", ["z"], w), false); assert.equal(extraVerdict("profile", "minimal", w), true); assert.equal(extraVerdict("profile", "full", w), false);
  assert.equal(toolVerdict("alsoAllow", undefined, ["x"]), true); assert.equal(toolVerdict("deny", undefined, ["x"]), false);
  const spec = { entry: { tools: w, subagents: { allowAgents: ["z"] } } }; const log = { warns: [], warn(_, m) { this.warns.push(m); } }; const at = (k) => `agents.entries.mizan.${k}`;
  const plan = (cur) => planAgent("mizan", spec, { state: "value", value: { name: "n", identity: {}, workspace: "w", model: {}, skills: [], memory: {}, params: {}, ...cur } }, "w", "a/b", ["c/d"], log).map((x) => [x.path, x.unset ? "unset" : x.value]);
  assert.deepEqual(plan({ tools: { ...w, profile: "minimal", deny: ["a", "b", "c"], alsoAllow: ["x"] }, subagents: { allowAgents: [] } }), [], "everything tighter: nothing written, owner's choices kept");
  assert.ok(log.warns.some((m) => /tighter/.test(m)));
  assert.deepEqual(plan({ tools: { ...w, profile: "full", allow: ["read"] }, subagents: { allowAgents: ["z", "extra"] } }), [[at("tools.profile"), "coding"], [at("tools.allow"), "unset"], [at("subagents.allowAgents"), ["z"]]]);
  assert.deepEqual(plan({ tools: { ...w, fs: { workspaceOnly: true, extraPaths: ["/data"] }, elevated: { enabled: true } }, subagents: {} }), [[at("tools.fs"), { workspaceOnly: true }], [at("tools.elevated"), "unset"], [at("subagents.allowAgents"), ["z"]]], "extra keys in an object field and a key the spec lacks are corrected");
  assert.deepEqual(plan({ tools: undefined, subagents: undefined }), [[at("tools"), w], [at("subagents"), { allowAgents: ["z"] }]]);
  assert.throws(() => plan({ tools: { ...w, exec: { security: "full" } } }), /not part of the shipped tool policy/, "an unknown tools key stops the run: nothing is guessed");
  assert.throws(() => plan({ tools: "x" }), /not an object/);
  assert.throws(() => plan({ workspace: "/data/workspace" }), /not this agent's own directory/, "a workspace that is somebody else's directory stops the run");
});

test("hooks: not ours (disabled, other token/path, no agent list, '*', main in the list, other default session key, mappings/presets, a prefix outside hook:hq:) STOPS; ours is only extended; REMOVE takes only the named ids out", async () => {
  const ours = OURS(["rawaj"], []); const cur = (v) => ({ state: "value", value: v });
  for (const h of [{ enabled: false }, { ...ours, token: "literal" }, { ...ours, path: "/x" }, { ...ours, allowedAgentIds: undefined }, { ...ours, allowedAgentIds: ["*"] }, { ...ours, allowedAgentIds: ["rawaj", "main"] }, { ...ours, allowRequestSessionKey: false }, {},
    { ...ours, defaultSessionKey: "agent:main:main" }, { ...ours, defaultSessionKey: undefined }, { ...ours, mappings: [{ match: {} }] }, { ...ours, presets: ["x"] }, { ...ours, transformsDir: "/tmp" }, { ...ours, allowedSessionKeyPrefixes: ["hook:"] }, { ...ours, allowedSessionKeyPrefixes: ["hook:hq:", "agent:"] }]) assert.ok(planHooks(cur(h), ["mizan"]).stop, JSON.stringify(h));
  const p = planHooks(cur(ours), ["mizan"]); assert.deepEqual(p.writes.map((w) => [w.path, w.value]), [["hooks.allowedAgentIds", ["rawaj", "mizan"]], ["hooks.allowedSessionKeyPrefixes", ["hook:hq:"]]]);
  assert.deepEqual(planHooks(cur(OURS(["rawaj", "custom-owner"])), [], ["rawaj"]).writes.map((w) => [w.path, w.value]), [["hooks.allowedAgentIds", ["custom-owner"]]], "an id the owner added stays");
  assert.deepEqual(planHooks(cur(OURS(["rawaj", "custom-owner"])), [], ["mizan"]).writes, [], "removing an id that is not listed changes nothing");
  const f = fakeClaw({ hooks: { enabled: false, mappings: [1] } }); const r = await run1(await sandbox(), f); assert.match(r.error, /not ours/); assert.equal(f.writes().length, 0);
});

const INTERNAL = { entries: { "session-memory": { enabled: true } } };   // what a stock OpenClaw keeps in `hooks` (its own internal hook handlers)
test("hooks.internal (OpenClaw's own settings): preserved byte-for-byte whenever hooks is created or extended; never judged as ours; only a plain object is accepted", async () => {
  const cur = (v) => ({ state: "value", value: v });
  const p = planHooks(cur({ internal: INTERNAL }), ["mizan", "rawaj"]);
  assert.equal(p.writes.length, 1); assert.equal(p.writes[0].path, "hooks"); assert.deepEqual(p.writes[0].prior, cur({ internal: INTERNAL }), "the prior is the whole object: a restore puts exactly that back");
  assert.deepEqual(p.writes[0].value, { ...OURS(["mizan", "rawaj"]), internal: INTERNAL }); assert.notEqual(p.writes[0].value.internal, INTERNAL, "a copy, never the same object");
  assert.deepEqual(planHooks(cur({ internal: INTERNAL }), []).writes, [], "no ids: nothing to create");
  const q = planHooks(cur({ ...OURS(["rawaj"], []), internal: INTERNAL }), ["mizan"]);
  assert.deepEqual(q.writes.map((w) => w.path), ["hooks.allowedAgentIds", "hooks.allowedSessionKeyPrefixes"], "an existing ours-plus-internal is extended by LEAF writes only: internal is never rewritten");
  for (const bad of ["x", 1, null, [1], true]) assert.ok(planHooks(cur({ internal: bad }), ["mizan"]).stop, `internal=${JSON.stringify(bad)} stops`);
  for (const h of [{ internal: INTERNAL, enabled: false }, { internal: INTERNAL, token: "literal", enabled: true, path: "/hooks", allowRequestSessionKey: true }, { ...OURS(["rawaj"], []), internal: INTERNAL, mappings: [1] }, { ...OURS(["rawaj", "main"], []), internal: INTERNAL }]) assert.ok(planHooks(cur(h), ["mizan"]).stop, "internal does not launder a foreign hooks: " + JSON.stringify(h));
  const ctx = { known, dataDir: "/d", secrets: [] }, w = p.writes[0];
  assert.equal(validateWrite(w, ctx), null, "the planner's own output passes the allow-list");
  const withPrior = (value, prior) => ({ ...w, value, prior });
  assert.match(validateWrite(withPrior({ ...w.value, internal: { entries: { x: 1 } } }, w.prior), ctx), /not the one this module creates/, "internal changed");
  { const v = { ...w.value }; delete v.internal; assert.match(validateWrite(withPrior(v, w.prior), ctx), /not the one/, "internal dropped (it would erase OpenClaw's own settings)"); }
  assert.match(validateWrite(withPrior(w.value, { state: "unset" }), ctx), /not the one/, "internal invented over an unset prior");
  assert.match(validateWrite(withPrior(w.value, cur({ internal: INTERNAL, mappings: [1] })), ctx), /not the one/, "a prior with other keys is not ours to wrap");
  assert.match(validateWrite(withPrior(w.value, cur({ internal: "x" })), ctx), /not the one/);
  assert.match(validateWrite(withPrior({ ...w.value, extra: 1 }, w.prior), ctx), /not the one/, "an extra key next to internal");
  { const sec = { entries: { x: { token: "abcdefghijklmnop" } } }; assert.match(validateWrite(withPrior({ ...w.value, internal: sec }, cur({ internal: sec })), ctx), /not the one/, "a secret-looking internal is never copied"); }
  assert.equal(validateWrite({ ...w, value: { ...w.value, allowedAgentIds: ["main"] } }, ctx) !== null, true, "main in the list is still refused");
});

test("hooks.internal end to end: agents are provisioned, internal survives byte-for-byte, a second run is a no-op, the hooks write is the only one touching it", async () => {
  const sb = await sandbox(); const f = fakeClaw({ agents: { entries: { main: { name: "BASHT" } } }, hooks: { internal: INTERNAL } }); const warns = [];
  const r = await applyHqAgents(f.run, ENV, { info() {}, warn: (_, m) => warns.push(m) }, sb);
  assert.equal(r.error, undefined, JSON.stringify(r)); assert.equal(r.changed, true); assert.deepEqual(r.written, ["agents.entries.mizan", "agents.entries.rawaj", "hooks"]); assert.deepEqual(warns, []);
  assert.deepEqual(f.cfg.hooks.internal, INTERNAL); assert.equal(f.cfg.hooks.token, "${BASHT_HQ_HOOKS_TOKEN}"); assert.deepEqual(f.cfg.hooks.allowedAgentIds, ["mizan", "rawaj"]); assert.equal(f.cfg.hooks.enabled, true);
  assert.deepEqual(f.cfg.agents.entries.main, { name: "BASHT" }); assert.equal(JSON.stringify(f.cfg).includes(TOKEN), false); assert.equal(await exists(jf(sb)), false);
  assert.deepEqual(f.writePaths(), ["set agents.entries.mizan", "set agents.entries.rawaj", "set hooks"]);
  const again = await run1(sb, f); assert.deepEqual({ changed: again.changed, written: again.written }, { changed: false, written: [] }, "idempotent: ours-plus-internal is accepted as ours");
  const f2 = fakeClaw(f.cfg); const third = await run1(sb, f2, { ...ENV, BASHT_HQ_AGENTS: "mizan,rawaj,ibdaa" });
  assert.equal(third.error, undefined, JSON.stringify(third)); assert.deepEqual(f2.writePaths().filter((x) => x.includes("hooks")), ["set hooks.allowedAgentIds"], "adding an id later rewrites only the list");
  assert.deepEqual(f2.cfg.hooks.internal, INTERNAL);
});

test("hooks.internal: a failed write after hooks was set puts hooks back to EXACTLY {internal}; a failed validate does the same; REMOVE of every id disables ours and leaves internal", async () => {
  const sb = await sandbox(); const f = fakeClaw({ agents: { entries: { main: { n: 1 } } }, hooks: { internal: INTERNAL } }, { failValidate: (cfg, calls) => nValidate(calls) === 2 });
  const r = await applyHqAgents(f.run, { ...ENV, BASHT_HQ_AGENTS: "mizan" }, quiet, sb);
  assert.match(r.error, /validate/); assert.deepEqual(f.cfg.hooks, { internal: INTERNAL }, "restored whole, internal intact"); assert.equal(await exists(jf(sb)), false);
  const sb2 = await sandbox(); const g = fakeClaw({ agents: { entries: { main: { n: 1 } } }, hooks: { internal: INTERNAL } });
  await applyHqAgents(g.run, { ...ENV, BASHT_HQ_AGENTS: "mizan" }, quiet, sb2);
  const rm1 = await applyHqAgents(g.run, { BASHT_HQ_AGENTS_REMOVE: "mizan", BASHT_HQ_HOOKS_TOKEN: TOKEN }, quiet, sb2);
  assert.equal(rm1.error, undefined, JSON.stringify(rm1)); assert.equal(g.cfg.hooks.enabled, false); assert.deepEqual(g.cfg.hooks.internal, INTERNAL); assert.equal(g.cfg.agents.entries.mizan, undefined);
});

test("hooks.internal: a forged journal cannot use the `internal` carve-out: wrong prior shape, changed or dropped internal, invented internal, main in the list: zero config calls", async () => {
  const sb = await sandbox(); const f = fakeClaw({ hooks: { internal: INTERNAL } });
  const good = { path: "hooks", value: { ...OURS(["mizan"]), internal: INTERNAL }, prior: { state: "value", value: { internal: INTERNAL } } };
  for (const w of [{ ...good, value: { ...good.value, internal: {} } }, { ...good, prior: { state: "unset" } }, { ...good, prior: { state: "value", value: { internal: INTERNAL, other: 1 } } }, { ...good, value: { ...good.value, allowedAgentIds: ["main"] } }, { ...good, value: { ...good.value, token: "literal" } }]) {
    await forge(sb, [w]); const r = await applyHqAgents(f.run, {}, quiet, sb); assert.ok(r.error, JSON.stringify(w)); assert.equal(f.writes().length, 0, "zero writes for a forged journal"); await rm(jf(sb), { force: true });
  }
});

test("finding 9: REMOVE of the LAST id never leaves an empty allowedAgentIds on enabled hooks: hooks.enabled=false instead (and back again on rollback)", async () => {
  const sb = await sandbox(); const cfg = { agents: { entries: { main: { n: 1 }, mizan: ENTRY() } }, hooks: OURS(["mizan"]) };
  const renv = { BASHT_HQ_AGENTS_REMOVE: "mizan", BASHT_HQ_HOOKS_TOKEN: TOKEN };
  const warns = []; const f = fakeClaw(cfg); const r = await applyHqAgents(f.run, renv, { info() {}, warn: (_, m) => warns.push(m) }, sb);
  assert.equal(r.changed, true); assert.equal(f.cfg.agents.entries.mizan, undefined); assert.equal(f.cfg.hooks.enabled, false); assert.deepEqual(f.cfg.hooks.allowedAgentIds, ["mizan"], "the list is not written empty"); assert.ok(warns.some((m) => /enabled is set to false/.test(m)));
  assert.deepEqual(f.writePaths(), ["set hooks.enabled", "unset agents.entries.mizan"], "hooks are narrowed BEFORE the entry goes: an enabled hook never names an agent without an entry");
  const g = fakeClaw(cfg, { failValidate: onlyFinal }); const x = await applyHqAgents(g.run, renv, quiet, await sandbox()); assert.match(x.error, /validate/);
  assert.equal(g.cfg.hooks.enabled, true, "rolled back"); assert.deepEqual(g.cfg.agents.entries.mizan, ENTRY());
  const again = await applyHqAgents(f.run, renv, quiet, await sandbox()); assert.deepEqual({ changed: again.changed, error: again.error }, { changed: false, error: undefined }, "the same REMOVE on the next start is a quiet no-op");
  const h = fakeClaw({ agents: { entries: { mizan: ENTRY() } }, hooks: OURS([]) }); await applyHqAgents(h.run, renv, quiet, await sandbox()); assert.equal(h.cfg.hooks.enabled, true, "an already-empty list is not ours to touch");
});

test("a redaction marker or a missing token variable stops BEFORE any write (never written back, never restored from a mask)", async () => {
  for (const initial of [{ hooks: { ...OURS(["rawaj"]), allowedAgentIds: [MASK] } }, { hooks: { ...OURS(["rawaj"]), path: MASK } }, { agents: { entries: { mizan: { env: { K: MASK } } } } }]) { const f = fakeClaw(initial); const r = await run1(await sandbox(), f); assert.match(r.error, /redaction|masked/); assert.equal(f.writes().length, 0); }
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

test("finding 7 (TOCTOU): the <id> directory swapped for a symlink to main's workspace AFTER the check is not followed; a workspace swapped between mkdir and open is refused; an empty workspace dir that appears first is never replaced", async () => {
  const sb = await sandbox(); const root = join(sb.dataDir, "hq-agents"); const mainWs = await mkdtemp(join(tmpdir(), "main-ws-")); await writeFile(join(mainWs, "MEMORY.md"), "main's");
  const idDir = join(root, "mizan"); await mkdir(idDir, { recursive: true }); const src = join(REPO, "hq-agents/mizan/workspace");
  const swap = async () => { await rename(idDir, `${idDir}.moved`); await symlink(mainWs, idDir); };
  const made = await seedWorkspace(src, dirOf(sb.dataDir, "mizan"), root, { afterOpen: swap });
  assert.deepEqual(made.sort(), ALL4); assert.deepEqual(await readdir(mainWs), ["MEMORY.md"], "main's workspace is untouched"); assert.deepEqual((await readdir(join(`${idDir}.moved`, "workspace"))).sort(), ALL4);
  const sb2 = await sandbox(); const r2 = join(sb2.dataDir, "hq-agents"); await mkdir(join(r2, "mizan"), { recursive: true }); const ws2 = dirOf(sb2.dataDir, "mizan");
  await assert.rejects(seedWorkspace(src, ws2, r2, { afterMkdir: async () => { await rename(ws2, `${ws2}.moved`); await symlink(mainWs, ws2); } }), /ELOOP|symbolic|NOFOLLOW|ENOTDIR/);
  assert.deepEqual(await readdir(mainWs), ["MEMORY.md"], "still untouched"); assert.deepEqual(await readdir(`${ws2}.moved`), [], "nothing was copied through the link");
  const sb3 = await sandbox(); const r3 = join(sb3.dataDir, "hq-agents"); await mkdir(join(r3, "mizan"), { recursive: true }); const ws3 = dirOf(sb3.dataDir, "mizan"); let ino;
  const out = await seedWorkspace(src, ws3, r3, { beforeCreate: async () => { await mkdir(ws3); ino = (await stat(ws3)).ino; } });
  assert.deepEqual(out, [], "somebody else created the workspace first: nothing is done"); assert.equal((await stat(ws3)).ino, ino, "the existing empty directory was not replaced"); assert.deepEqual(await readdir(ws3), []);
  await assert.rejects(seedWorkspace(src, join(sb.dataDir, "elsewhere", "mizan", "workspace"), root), /not <root>/);
});

test("finding 11: seed ONLY when the workspace directory does not exist: a deleted USER.md is not re-created, an existing workspace is untouched; an entry whose workspace is somebody else's directory STOPS the run", async () => {
  const sb = await sandbox(); const f = fakeClaw({}); await run1(sb, f); const dir = dirOf(sb.dataDir, "mizan");
  await rm(join(dir, "USER.md")); await writeFile(join(dir, "SOUL.md"), "owner edit"); const r = await run1(sb, f); assert.deepEqual(r.seeded, []); assert.deepEqual(await wsFiles(sb, "mizan"), ["AGENTS.md", "IDENTITY.md", "SOUL.md"]); assert.equal(await readFile(join(dir, "SOUL.md"), "utf8"), "owner edit");
  await rm(dir, { recursive: true }); const r2 = await run1(sb, f); assert.equal(r2.seeded.length >= 4, true, "a missing workspace dir is seeded again"); assert.deepEqual(await wsFiles(sb, "mizan"), ALL4);
  for (const ws of ["/elsewhere/ws", "/data/workspace"]) { const sb3 = await sandbox(); const g = fakeClaw({ agents: { entries: { mizan: { workspace: ws } } } }); const r3 = await applyHqAgents(g.run, { ...ENV, BASHT_HQ_AGENTS: "mizan" }, quiet, sb3);
    assert.match(r3.error, /not this agent's own directory/); assert.equal(g.writes().length, 0, "nothing written"); assert.equal(await exists(dirOf(sb3.dataDir, "mizan")), false); }
});

test("a failed write puts back what the run wrote, validates again, removes the journal, seeds nothing; a tool-policy CORRECTION is never un-done to a looser value", async () => {
  const sb = await sandbox(); const before = { agents: { entries: { main: { n: 1 }, mizan: { name: "mine", tools: { ...SPEC.entry.tools, deny: ["x"] } } } } }; const warns = [];
  const f = fakeClaw(before, { failSet: "hooks" }); const r = await applyHqAgents(f.run, { ...ENV, BASHT_HQ_AGENTS: "mizan" }, { info() {}, warn: (_, m) => warns.push(m) }, sb);
  assert.match(r.error, /hooks exit/); assert.equal(f.cfg.hooks, undefined); assert.equal(await exists(jf(sb)), false); assert.deepEqual(await wsFiles(sb, "mizan"), []);
  assert.deepEqual(f.cfg.agents.entries.main, { n: 1 }); assert.deepEqual(f.cfg.agents.entries.mizan, { name: "mine", tools: SPEC.entry.tools, subagents: SPEC.entry.subagents, workspace: dirOf(sb.dataDir, "mizan") }, "every other seed leaf is gone again; tools.deny (corrected), the newly created subagents and the workspace stay: a restore never brings back a looser policy and never un-sets a workspace");
  assert.ok(warns.some((m) => /agents\.entries\.mizan\.tools\.deny: the value written by this run is kept/.test(m)));
  assert.deepEqual(f.calls.slice(-2).map((c) => c[1]), ["unset", "validate"], "validate runs after the restore"); assert.deepEqual(r.failed ?? [], []);
  assert.deepEqual(f.writePaths().filter((x) => x.startsWith("unset ")).sort(), ["identity", "memory", "model", "params", "skills"].map((k) => `unset agents.entries.mizan.${k}`), "one unset per seeded leaf, none for the kept policy fields");
});

test("finding 4: a rollback validates again; a path someone else changed is SKIPPED, reported and logged, and the journal is KEPT (never counted as success)", async () => {
  const sb = await sandbox(); const warns = []; const f = fakeClaw({}, { failValidate: afterBaseline, beforeValidate: (cfg, calls) => { if (nValidate(calls) === 2) cfg.agents.entries.mizan = { name: "owner" }; } });
  const r = await applyHqAgents(f.run, { ...ENV, BASHT_HQ_AGENTS: "mizan" }, { info() {}, warn: (_, m) => warns.push(m) }, sb);
  assert.match(r.error, /validate/); assert.deepEqual(f.cfg.agents.entries.mizan, { name: "owner" }, "the owner's edit survives"); assert.equal(f.cfg.hooks, undefined, "what was ours is put back");
  assert.deepEqual(r.skipped, ["agents.entries.mizan"]); assert.ok(warns.some((m) => /skipped.*agents\.entries\.mizan/.test(m))); assert.equal(await exists(jf(sb)), true, "journal kept: something was skipped");
  assert.equal(nValidate(f.calls), 3, "baseline, the run's own, and one after the restore");
  // the next start does not guess either: it stops, writes nothing, names the digest, and the owner can move the journal aside
  const g = fakeClaw(f.cfg); const r2 = await run1(sb, g); assert.match(r2.error, /unverified state/); assert.equal(g.writes().length, 0); assert.deepEqual(r2.skipped, ["agents.entries.mizan"]);
  const digest = createHash("sha256").update(await readFile(jf(sb))).digest("hex").slice(0, 16);
  const h = fakeClaw(f.cfg); const r3 = await run1(sb, h, { ...ENV, BASHT_HQ_AGENTS: "mizan", BASHT_HQ_AGENTS_DISCARD_JOURNAL: digest });
  assert.equal(await exists(jf(sb)), false); assert.ok((await readdir(wrap(sb))).some((x) => x.includes("discarded")), "moved aside, not deleted"); assert.equal(r3.error, undefined); assert.equal(r3.changed, true, "and the run then proceeds normally");
});

test("finding 4: rollback failure (an unset that fails) keeps the journal and returns the failed path; a validate that still fails after a clean restore keeps it too", async () => {
  const sb = await sandbox(); const f = fakeClaw({}, { failValidate: afterBaseline, failUnset: "agents.entries.mizan" }); const r = await run1(sb, f, { ...ENV, BASHT_HQ_AGENTS: "mizan" });
  assert.match(r.error, /validate/); assert.deepEqual(r.failed, ["agents.entries.mizan"]); assert.equal(await exists(jf(sb)), true);
  const sb2 = await sandbox(); const g = fakeClaw({}, { failValidate: afterBaseline }); const r2 = await run1(sb2, g, { ...ENV, BASHT_HQ_AGENTS: "mizan" }); assert.equal(g.cfg.agents.entries.mizan, undefined); assert.equal(g.cfg.hooks, undefined);
  assert.equal(await exists(jf(sb2)), true, "restored cleanly but validate STILL failed: the journal is kept"); assert.ok(r2.error);
});

test("finding 4 (normalising CLI): the re-read taken right after each set is what the rollback compares with, so a CLI that fills defaults does not turn a rollback into a silent skip", async () => {
  const sb = await sandbox(); const f = fakeClaw({}, { failValidate: onlyFinal, view: (p, v) => (p.startsWith("agents.entries.") && v && typeof v === "object" && !Array.isArray(v) ? { ...v, defaultsAdded: true } : v) });
  const r = await run1(sb, f, { ...ENV, BASHT_HQ_AGENTS: "mizan" }); assert.match(r.error, /validate/); assert.equal(f.cfg.agents?.entries?.mizan, undefined, "restored although the CLI normalised the value"); assert.equal(f.cfg.hooks, undefined); assert.equal(await exists(jf(sb)), false);
  const sb2 = await sandbox(); let n = 0; const g = fakeClaw({}, { failValidate: afterBaseline, view: (p, v) => (p === "agents.entries.mizan" && ++n > 1 ? { other: 1 } : v) });   // read-back changes AFTER the write: cannot be proven ours
  const r2 = await run1(sb2, g, { ...ENV, BASHT_HQ_AGENTS: "mizan" }); assert.deepEqual(r2.skipped, ["agents.entries.mizan"]); assert.equal(await exists(jf(sb2)), true);
});

test("finding 2/SIGKILL: a run killed after the FIRST set is repaired at the next start even when the switches are UNSET: exact final config, exact calls, journal deleted", async () => {
  const sb = await sandbox(); const initial = { agents: { entries: { main: { name: "BASHT" } } } }; const dead = fakeClaw(initial, { dieAfterSets: 1 });
  const r = await run1(sb, dead); assert.ok(r.error); assert.deepEqual(dead.calls.map((c) => c.slice(0, 3).join(" ")), ["config get hooks", "config get agents.entries.mizan", "config get agents.entries.rawaj", "agents list --json", "config get agents.entries.main", "config validate", "config set agents.entries.mizan"]);
  assert.ok(dead.cfg.agents.entries.mizan, "half-applied"); assert.equal(await exists(jf(sb)), true);
  const next = fakeClaw(null, { shared: dead.cfg }); const r2 = await applyHqAgents(next.run, {}, quiet, sb);       // env unset: the repair must still happen
  assert.deepEqual(r2, { changed: false, written: [], seeded: [], repaired: true }); assert.deepEqual(next.cfg, initial, "exactly the config before the killed run");
  assert.deepEqual(next.calls.map((c) => c.slice(0, 3).join(" ")), ["config get hooks", "config get agents.entries.rawaj", "config get agents.entries.mizan", "config unset agents.entries.mizan", "config validate"]);
  assert.equal(await exists(jf(sb)), false); assert.deepEqual(await leftover(sb), []);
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

test("finding 2: REMOVE killed after the unset; the entry is put back by ONE `config set` of the validated value while the journal is fresh; an OLD journal is never resurrected", async () => {
  const entry = ENTRY({ params: { cacheRetention: "long" }, model: { primary: "openai/gpt-6-sol", fallbacks: [] } });
  const initial = { agents: { entries: { main: { n: 1 }, mizan: entry, rawaj: ENTRYOF("rawaj") } }, hooks: OURS(["mizan", "rawaj"]) };
  const sb = await sandbox(); const dead = fakeClaw(initial, { dieAfterSets: 2 }); const renv = { BASHT_HQ_AGENTS_REMOVE: "mizan", BASHT_HQ_HOOKS_TOKEN: TOKEN }; await applyHqAgents(dead.run, renv, quiet, sb);
  assert.equal(dead.cfg.agents.entries.mizan, undefined, "killed after the unset");
  const old = fakeClaw(null, { shared: structuredClone(dead.cfg) }); const later = await applyHqAgents(old.run, {}, quiet, { ...sb, now: () => Date.now() + 25 * 3600_000 });
  assert.deepEqual(later, { changed: false, written: [], seeded: [] }); assert.equal(old.writes().length, 0, "an expired journal is not replayed"); assert.equal(old.cfg.agents.entries.mizan, undefined, "the removed agent is NOT resurrected months later"); assert.equal(await exists(jf(sb)), false);
  assert.ok((await readdir(wrap(sb))).some((x) => x.includes("expired")), "moved aside, not deleted");
  const sb2 = await sandbox(); const dead2 = fakeClaw(initial, { dieAfterSets: 2 }); await applyHqAgents(dead2.run, renv, quiet, sb2);
  const fresh = fakeClaw(null, { shared: dead2.cfg }); const r = await applyHqAgents(fresh.run, { BASHT_HQ_HOOKS_TOKEN: TOKEN }, quiet, sb2); assert.equal(r.repaired, true); assert.deepEqual(fresh.cfg.agents.entries.mizan, entry);
  assert.deepEqual(fresh.writePaths(), ["set agents.entries.mizan", "set hooks.allowedAgentIds"], "one call, one validated value per path (the entry first, then the hooks list again: reverse of the run): no partial state to recover from"); assert.deepEqual(fresh.cfg.hooks.allowedAgentIds, ["mizan", "rawaj"]);
});

test("finding 1: a FORGED journal never writes: main, unknown ids, other paths, hooks '*'/main/broad prefixes, wrong shapes, secrets, looser or foreign entry priors: zero config calls, journal kept untouched, error returned (switch unset or set)", async () => {
  const w = (path, prior, extra = {}) => ({ path, value: null, unset: false, prior, ...extra });
  const rm = (entry) => [w("agents.entries.mizan", { state: "value", value: entry }, { unset: true })];
  const bad = {
    mainTools: [w("agents.entries.main.tools.alsoAllow", { state: "value", value: ["exec", "gateway"] }, { unset: true })],
    mainEntry: [w("agents.entries.main", { state: "value", value: ENTRY() }, { unset: true })],
    evilId: [w("agents.entries.evil", U, { value: { name: "x" } })],
    otherPath: [w("gateway.auth.token", { state: "value", value: ["x"] }, { value: ["y"] })],
    hooksStar: [w("hooks.allowedAgentIds", { state: "value", value: ["*"] }, { value: ["mizan"] })],
    hooksMain: [w("hooks.allowedAgentIds", { state: "value", value: ["main"] }, { value: ["mizan"] })],
    hooksMainCase: [w("hooks.allowedAgentIds", { state: "value", value: ["Main"] }, { value: ["mizan"] })],
    hooksPrefixMain: [w("hooks.allowedSessionKeyPrefixes", { state: "value", value: ["agent:main:"] }, { value: ["hook:hq:"] })],
    hooksPrefixBroad: [w("hooks.allowedSessionKeyPrefixes", { state: "value", value: ["hook:"] }, { value: ["hook:hq:"] })],
    hooksWholePrior: [w("hooks", { state: "value", value: { enabled: true } }, { value: OURS(["mizan"]) })],
    hooksEnableTrue: [w("hooks.enabled", { state: "value", value: false }, { value: true })],
    noPrior: [{ path: "agents.entries.mizan", value: null, unset: true }],
    secretPrior: rm(ENTRY({ params: { k: "sk-abcdefghijklmnop" } })),
    maskPrior: rm(ENTRY({ params: { a: MASK } })),
    literalUnderKey: rm(ENTRY({ params: { apiKey: "literal-looking-value" } })),
    foreignKey: rm(ENTRY({ agentDir: "/data/.openclaw/agents/main/agent" })),
    mainWorkspace: rm(ENTRY({ workspace: "/data/workspace" })),
    toolsMissing: rm({ name: "x", subagents: SPEC.entry.subagents }),
    toolsLooserDeny: rm(ENTRY({ tools: { ...SPEC.entry.tools, deny: [] } })),
    toolsFull: rm(ENTRY({ tools: { ...SPEC.entry.tools, profile: "full" } })),
    toolsExtraKey: rm(ENTRY({ tools: { ...SPEC.entry.tools, exec: { security: "full" } } })),
    toolsFsExtra: rm(ENTRY({ tools: { ...SPEC.entry.tools, fs: { workspaceOnly: true, extraPaths: ["/data"] } } })),
    subagentsMain: rm(ENTRY({ subagents: { allowAgents: ["main"] } })),
    subagentsMissing: rm({ name: "x", tools: SPEC.entry.tools }),
    subaPriorMain: [w("agents.entries.mizan.subagents.allowAgents", { state: "value", value: ["main", "*"] }, { value: [] })],
    leafPriorValue: [w("agents.entries.mizan.name", { state: "value", value: "x" }, { value: "y" })],
    toolsEverything: [w("agents.entries.mizan.tools.profile", { state: "value", value: "root" }, { value: "minimal" })],
    unsetOnLeaf: [w("agents.entries.mizan.model", { state: "value", value: { primary: "a/b", fallbacks: [] } }, { unset: true })],
    wrongWorkspace: [w("agents.entries.mizan", U, { value: { name: "x", workspace: "/data/workspace", model: { primary: "a/b", fallbacks: [] } } })],
    extraField: [{ ...w("agents.entries.mizan", U, { value: { workspace: "x" } }), cmd: "rm -rf" }],
    empty: [],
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

test("finding 1 (HMAC): every journal is signed with the random key file in the wrapper dir (no unsigned journal is ever replayed, token or no token); unsigned, wrong-key, tampered-after-signing and missing-key journals stop the module with the way out named; a correct one replays", async () => {
  const good = [{ path: "hooks.allowedAgentIds", value: ["zzz"], unset: false, prior: { state: "value", value: ["rawaj"] } }]; const cfg = () => ({ hooks: OURS(["zzz"]) });
  const attempt = async (setup, env = {}) => { const sb = await sandbox(); await forge(sb, good, setup); const f = fakeClaw(cfg()); const r = await applyHqAgents(f.run, env, quiet, sb); return { f, r, sb }; };
  let x = await attempt({ mac: null }); assert.match(x.r.error, /not signed/); assert.equal(x.f.calls.length, 0);
  x = await attempt({ mac: null }, { BASHT_HQ_HOOKS_TOKEN: TOKEN }); assert.match(x.r.error, /not signed/, "a token in the env changes nothing");
  x = await attempt({ key: Buffer.alloc(32, 7) }); assert.match(x.r.error, /another key/); assert.equal(x.f.calls.length, 0); assert.match(x.r.error, /BASHT_HQ_AGENTS_DISCARD_JOURNAL=[0-9a-f]{16}/, "the way out is named");
  x = await attempt({ mac: "0".repeat(64) }); assert.match(x.r.error, /signature does not match/); assert.equal(x.f.calls.length, 0);
  { const sb = await sandbox(); await forge(sb, good); const j = JSON.parse(await readFile(jf(sb), "utf8")); j.writes[0].prior = { state: "value", value: ["rawaj", "ibdaa"] }; await writeFile(jf(sb), JSON.stringify(j)); const f = fakeClaw(cfg()); const r = await applyHqAgents(f.run, {}, quiet, sb); assert.match(r.error, /signature does not match/); assert.equal(f.calls.length, 0); }
  { const sb = await sandbox(); await forge(sb, good); const j = JSON.parse(await readFile(jf(sb), "utf8")); j.committed = true; await writeFile(jf(sb), JSON.stringify(j)); const f = fakeClaw(cfg()); const r = await applyHqAgents(f.run, {}, quiet, sb); assert.match(r.error, /signature does not match/, "the committed flag is covered by the signature"); }
  { const sb = await sandbox(); await forge(sb, good); await rm(join(wrap(sb), "hq-agents.journal.key")); const f = fakeClaw(cfg()); const r = await applyHqAgents(f.run, {}, quiet, sb); assert.match(r.error, /key is missing/); assert.equal(f.calls.length, 0); }
  x = await attempt({}); assert.equal(x.r.repaired, true); assert.deepEqual(x.f.cfg.hooks.allowedAgentIds, ["rawaj"]);
  x = await attempt({}, { BASHT_HQ_HOOKS_TOKEN: "another-token-".repeat(3) }); assert.equal(x.r.repaired, true, "rotating or removing the hooks token never strands a journal");
  assert.equal((await readFile(join(wrap(x.sb), "hq-agents.journal.key"), "utf8")).length, 64, "a 32-byte key, kept in the 0700 dir"); assert.equal((await lstat(join(wrap(x.sb), "hq-agents.journal.key"))).mode & 0o777, 0o600);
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

test("finding 5: REMOVE refuses (before any write) an entry that carries literal secrets, a resolved-looking value, keys a shipped agent does not carry, a foreign workspace, or a looser tool policy; an entry of ${REF}s and plain settings is removable and restorable by ONE set", async () => {
  const refuse = [ENTRY({ params: { k: "sk-abcdefghijklmnop" } }), ENTRY({ params: { env: { K: "plain-literal" } } }), ENTRY({ params: { apiKey: "x" } }), ENTRY({ params: { headers: { a: "b" } } }), ENTRY({ name: "Bearer abcdefghijkl" }), ENTRY({ name: MASK }), ENTRY({ params: { deep: { token: "literal" } } }),
    ENTRY({ env: { K: "${SOME_REF}" } }), ENTRY({ agentDir: "/x" }), ENTRY({ workspace: "/data/workspace" }), ENTRY({ tools: { ...SPEC.entry.tools, deny: [] } }), ENTRY({ tools: undefined }), ENTRY({ tools: { ...SPEC.entry.tools, exec: { security: "full" } } }), ENTRY({ subagents: { allowAgents: ["rawaj"] } }), ENTRY({ model: 5 })];
  for (const entry of refuse) {
    const f = fakeClaw({ agents: { entries: { mizan: entry, rawaj: ENTRYOF("rawaj") } }, hooks: OURS(["mizan", "rawaj"]) }); const r = await applyHqAgents(f.run, { BASHT_HQ_AGENTS_REMOVE: "mizan", BASHT_HQ_HOOKS_TOKEN: TOKEN }, quiet, await sandbox());
    assert.ok(r.error, JSON.stringify(entry)); assert.equal(f.writes().length, 0, JSON.stringify(entry)); assert.deepEqual(f.cfg.agents.entries.mizan, entry);
  }
  const ok = ENTRY({ params: { ref: "${SOME_REF}", list: [1, { a: 1 }] }, workspace: "ignored" }); delete ok.workspace; const f = fakeClaw({ agents: { entries: { mizan: ok, rawaj: ENTRYOF("rawaj") } }, hooks: OURS(["mizan", "rawaj"]) }, { failValidate: onlyFinal });
  const r = await applyHqAgents(f.run, { BASHT_HQ_AGENTS_REMOVE: "mizan", BASHT_HQ_HOOKS_TOKEN: TOKEN }, quiet, await sandbox()); assert.match(r.error, /validate/); assert.deepEqual(f.cfg.agents.entries.mizan, ok, "restored exactly");
  assert.equal(f.writePaths().filter((c) => c === "set agents.entries.mizan").length, 1, "one whole-value set: atomic, no partial state");
});

test("finding 5: a CLI that prints a RESOLVED ${VAR} under an innocent key is caught by comparing with this process's secret-named env values: REMOVE refuses, nothing is journaled", async () => {
  const SECRET = "resolved-secret-value-0123456789";
  const cfg = () => ({ agents: { entries: { mizan: ENTRY({ params: { note: "see ${MY_SERVICE_API_KEY}" } }), rawaj: ENTRYOF("rawaj") } }, hooks: OURS(["mizan", "rawaj"]) });
  const f = fakeClaw(cfg(), { resolve: { MY_SERVICE_API_KEY: SECRET } });
  const r = await applyHqAgents(f.run, { BASHT_HQ_AGENTS_REMOVE: "mizan", BASHT_HQ_HOOKS_TOKEN: TOKEN, MY_SERVICE_API_KEY: SECRET }, quiet, await sandbox());
  assert.match(r.error, /outside what this module may write or back up/); assert.equal(f.writes().length, 0); assert.equal(r.error.includes(SECRET), false);
  const g = fakeClaw(cfg(), { resolve: { MY_SERVICE_API_KEY: SECRET } }); const sb = await sandbox();
  const r2 = await applyHqAgents(g.run, { BASHT_HQ_AGENTS_REMOVE: "mizan", BASHT_HQ_HOOKS_TOKEN: TOKEN }, quiet, sb); assert.equal(r2.error, undefined, "without that variable in this process there is nothing to compare with (documented residual)");
  assert.equal(await exists(jf(sb)), false);
});

test("specs: another gateway, a mismatching id, extra keys or a secret-looking value stop BEFORE any write", async () => {
  const sb = await sandbox(); const spec = (mut) => ({ readFile: async (p) => { const s = JSON.parse(await readFile(p, "utf8")); mut(s); return JSON.stringify(s); }, seedWorkspace });
  const cases = { "other gateway": [(s) => { s.gateway = "TD-B"; }, /belongs to TD-B/], "id mismatch": [(s) => { s.id = "rawaj"; }, /no readable spec/], "extra entry key": [(s) => { s.entry.env = { K: "${X_REF}" }; }, /outside what this module may write/], "extra tools key": [(s) => { s.entry.tools.exec = { security: "full" }; }, /outside what this module may write/],
    "bad profile": [(s) => { s.entry.tools.profile = "root"; }, /outside/], "secret value": [(s) => { s.entry.name = "Bearer abcdefghijklmnop"; }, /outside/], "subagents with * (alone)": [(s) => { s.entry.subagents = { allowAgents: ["*"] }; }, /outside/], "subagents with main (alone)": [(s) => { s.entry.subagents = { allowAgents: ["main"] }; }, /outside/], "subagents extra key": [(s) => { s.entry.subagents = { allowAgents: [], x: 1 }; }, /outside/], "not json": [null, /no readable spec/] };
  for (const [name, [mut, re]] of Object.entries(cases)) { const f = fakeClaw({}); const io = mut ? spec(mut) : { readFile: async () => "{ nope", seedWorkspace }; const r = await run1(sb, f, { ...ENV, BASHT_HQ_AGENTS: "mizan" }, { io }); assert.match(r.error, re, name); assert.equal(f.writes().length, 0, name); }
});

test("lock (findings 3, 10): a live holder skips the run (even one whose lock is HOURS old: a slow run is not a dead one); PID-reuse, same-pid leftover, future ts, other boot, gone holder, empty and partial locks are taken over at once; nothing is left behind", async () => {
  const start = await realSys.startOf(process.ppid), boot = await realSys.bootId(); const live = { v: 1, pid: process.ppid, start, boot, ts: Date.now(), nonce: "other-process" };
  const stale = { "pid reused": { ...live, start: "1" }, "same pid, not ours": { ...live, pid: process.pid, nonce: "old-incarnation" }, future: { ...live, ts: Date.now() + 3_600_000 }, "other boot": { ...live, boot: "x" }, "gone holder": { ...live, pid: 2 ** 22 - 5 } };
  const place = async (sb, content) => { await mkdir(wrap(sb), { recursive: true, mode: 0o700 }); await writeFile(join(wrap(sb), LOCK_NAME), typeof content === "string" ? content : JSON.stringify(content)); };
  if (start && start !== "gone") for (const ts of [Date.now(), Date.now() - 3_600_000]) { const sb = await sandbox(); await place(sb, { ...live, ts }); const f = fakeClaw({}); const r = await run1(sb, f); assert.equal(r.locked, true, `ts ${Date.now() - ts} ms old`); assert.equal(f.calls.length, 0); assert.match(await readFile(join(wrap(sb), LOCK_NAME), "utf8"), /other-process/, "a live holder's lock is not touched"); }
  for (const [name, c] of [...Object.entries(stale), ["empty", ""], ["partial", '{"v":1,"pid":4']]) { const sb = await sandbox(); await place(sb, c); const f = fakeClaw({}); const r = await run1(sb, f); assert.equal(r.changed, true, name); assert.deepEqual(await leftover(sb), [], name); }
});

test("finding 3: two overlapping applyHqAgents calls never both write: one applies, the other is told 'locked' and writes nothing (also when they share one process)", async () => {
  for (let round = 0; round < 5; round++) {
    const sb = await sandbox(); const shared = {}; const f1 = fakeClaw(shared), f2 = fakeClaw(null, { shared: f1.cfg });
    const slow = (f) => async (a) => { await new Promise((r) => setImmediate(r)); return f.run(a); };
    const [a, b] = await Promise.all([applyHqAgents(slow(f1), ENV, quiet, sb), applyHqAgents(slow(f2), ENV, quiet, sb)]);
    assert.equal([a, b].filter((x) => x.changed).length, 1, `round ${round}: exactly one applied`); assert.equal([a, b].filter((x) => x.locked).length, 1, `round ${round}: the other was locked out`);
    const loser = a.locked ? f1 : f2; assert.equal(loser.calls.length, 0, "the loser made no config call"); assert.deepEqual(await leftover(sb), []);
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
  const sb2 = await sandbox(); await symlink(join(sb2.dataDir, "nowhere"), wrap(sb2)); f = fakeClaw({}); r = await run1(sb2, f); assert.match(r.error, /unusable/); assert.equal(f.calls.length, 0);   // a dangling link where the private dir should be (also fails as root)
  const sb3 = { appDir: REPO, dataDir: join(tmpdir(), "does-not-exist-" + Date.now()) }; f = fakeClaw({}); r = await run1(sb3, f); assert.match(r.error, /does not exist/); assert.equal(f.calls.length, 0);
  const sb4 = await sandbox(); r = await applyHqAgents(async () => { throw new Error("cli exploded"); }, ENV, quiet, sb4); assert.match(r.error, /cli exploded/); assert.deepEqual(await leftover(sb4), [], "lock released");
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
  const cfg = { agents: { entries: { main: { n: 1 }, mizan: ENTRY({ workspace: dirOf(sb.dataDir, "mizan") }), custom: { x: 1 }, rawaj: ENTRYOF("rawaj") } }, hooks: OURS(["mizan", "rawaj"]) };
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

test("journal envelope validation unit: shapes, TTL, future timestamps, version, baseline, committed flag, key id", async () => {
  const sb = await sandbox(); const key = deriveJournalKey(Buffer.alloc(32, 1)); const ctx = { ...ctxFor(sb), key, now: () => 1_000_000 };
  const w = [{ path: "hooks.enabled", value: false, unset: false, prior: { state: "value", value: true } }]; const j = (o = {}) => { const b = { v: 3, gen: "0123456789abcdef", ts: 1_000_000, expires: 1_000_000 + JOURNAL_TTL_MS, kid: journalKid(key), baseline: 0, committed: false, writes: w, ...o }; return { ...b, mac: journalMac(b, key) }; };
  assert.equal(validateJournal(j(), ctx), null);
  for (const o of [{ v: 2 }, { gen: "x" }, { ts: 9_000_000 }, { expires: 5 }, { writes: "x" }, { extra: 1 }, { baseline: 1 }, { baseline: undefined }, { committed: "yes" }, { kid: "abcdef01" }, { kid: null }]) assert.ok(validateJournal(j(o), ctx), JSON.stringify(o));
  assert.ok(validateJournal({ ...j(), mac: "00" }, ctx)); assert.ok(validateJournal(null, ctx)); assert.ok(validateJournal([], ctx)); assert.match(validateEnvelope(j(), { ...ctx, key: null }), /key is missing/);
});

/** Run a failing run (killed at mutating op K, or to completion with K=0), then the next start. */
async function killMatrix(name, initial, env, o, check, final = null) {
  const dry = fakeClaw(initial, o); const r0 = await applyHqAgents(dry.run, env, quiet, await sandbox()); assert.ok(r0.error, `${name}: the dry run must fail and roll back`); const total = dry.st.sets; assert.ok(total >= 3, `${name}: ${total} mutating ops`);
  for (let k = 1; k <= total; k++) {
    const sb = await sandbox(); const dead = fakeClaw(initial, { ...o, dieAfterSets: k }); await applyHqAgents(dead.run, env, quiet, sb);
    check(dead.cfg, `${name}: right after the kill at op ${k}/${total}`);                                   // the invariant holds at EVERY observable moment
    const next = fakeClaw(null, { shared: dead.cfg }); const r = await applyHqAgents(next.run, { BASHT_HQ_HOOKS_TOKEN: TOKEN }, quiet, sb);
    assert.equal(r.error, undefined, `${name}: the next start completes the repair (kill at ${k}): ${r.error}`); if (final) final(next.cfg, `${name}: after the repair (kill at ${k})`); else assert.deepEqual(next.cfg, dry.cfg, `${name}: converges to the state of an uninterrupted rollback (kill at ${k})`);
    assert.equal(await exists(jf(sb)), false, `${name}: journal gone (kill at ${k})`); check(next.cfg, `${name}: after the repair`);
  }
}
const sameJsonT = isDeepStrictEqual;
const hqNever = (id) => (cfg, msg) => { const e = cfg.agents?.entries?.[id]; if (e) assert.ok(e.tools && tighterOrEqual(e.tools, SPECS[id].entry.tools) && e.subagents, `${msg}: ${id} must never exist without a tool policy`); };

test("finding 1 (pass 3, HIGH): a kill at EVERY mutating op of a failed run's forward writes AND of its rollback, followed by the next start: the tool policy is always present and the repair always completes (provision, REMOVE, policy correction)", async () => {
  const none = { agents: { entries: { main: { name: "BASHT" } } } };
  await killMatrix("provision", none, ENV, { failValidate: onlyFinal }, (cfg, m) => { hqNever("mizan")(cfg, m); hqNever("rawaj")(cfg, m); });
  await killMatrix("remove", { agents: { entries: { main: { n: 1 }, mizan: ENTRYOF("mizan"), rawaj: ENTRYOF("rawaj") } }, hooks: OURS(["mizan", "rawaj", "owner"]) }, { BASHT_HQ_AGENTS_REMOVE: "mizan,rawaj", BASHT_HQ_HOOKS_TOKEN: TOKEN }, { failValidate: onlyFinal },
    (cfg, m) => { for (const id of ["mizan", "rawaj"]) if (cfg.agents.entries[id]) assert.deepEqual(cfg.agents.entries[id], ENTRYOF(id), `${m}: an entry is either absent or exactly whole`); });
  const loose = { agents: { entries: { main: { n: 1 }, mizan: { name: "mine", tools: { ...SPEC.entry.tools, deny: ["x"], elevated: { enabled: true } } } } } };
  await killMatrix("correct", loose, { ...ENV, BASHT_HQ_AGENTS: "mizan" }, { failValidate: onlyFinal }, (cfg, m) => { const e = cfg.agents.entries.mizan; assert.ok(e.tools && e.tools.deny && e.tools.profile === "minimal", `${m}: still has a deny list and a profile`); },
    (cfg, m) => { const e = cfg.agents.entries.mizan; assert.deepEqual(Object.keys(e).sort().filter((k) => !["name", "tools", "subagents", "workspace"].includes(k)), [], `${m}: every seeded leaf except the workspace (never un-set) is gone`); for (const k of Object.keys(e.tools)) assert.ok(sameJsonT(e.tools[k], loose.agents.entries.mizan.tools[k]) || sameJsonT(e.tools[k], SPEC.entry.tools[k]), `${m}: tools.${k} is either the owner's original or the corrected value, never anything else`); assert.equal(cfg.hooks, undefined); });
});

test("finding 4 (pass 3): the run COMMITS before it deletes the journal: a kill after the commit (switch cleared meanwhile) removes the journal and undoes NOTHING; the same state without a commit is undone as an unfinished run", async () => {
  const initial = { agents: { entries: { main: { n: 1 }, mizan: ENTRY(), rawaj: ENTRYOF("rawaj") } }, hooks: OURS(["mizan", "rawaj"]) }; const renv = { BASHT_HQ_AGENTS_REMOVE: "mizan", BASHT_HQ_HOOKS_TOKEN: TOKEN };
  const sb = await sandbox(); const f = fakeClaw(initial); const r = await applyHqAgents(f.run, renv, quiet, { ...sb, test: { afterCommit: async () => { throw new Error("SIGKILL between the commit and the unlink"); } } });
  assert.match(r.error, /SIGKILL/); assert.equal(f.cfg.agents.entries.mizan, undefined, "the run's work stands"); const j = JSON.parse(await readFile(jf(sb), "utf8")); assert.equal(j.committed, true);
  const next = fakeClaw(null, { shared: f.cfg }); const r2 = await applyHqAgents(next.run, {}, quiet, sb); assert.deepEqual(r2, { changed: false, written: [], seeded: [] }); assert.equal(next.calls.length, 0, "a committed journal costs no CLI call");
  assert.equal(next.cfg.agents.entries.mizan, undefined, "the finished REMOVE is NOT undone"); assert.equal(await exists(jf(sb)), false);
  const sb2 = await sandbox(); const g = fakeClaw(initial, { dieAtValidate: 2 }); await applyHqAgents(g.run, renv, quiet, sb2); assert.equal(JSON.parse(await readFile(jf(sb2), "utf8")).committed, false);
  const n2 = fakeClaw(null, { shared: g.cfg }); const r3 = await applyHqAgents(n2.run, {}, quiet, sb2); assert.equal(r3.repaired, true); assert.deepEqual(n2.cfg, initial, "killed before the commit: the unfinished run is undone");
});

test("finding 3 (pass 3): validate runs BEFORE the first write: an already-invalid config means nothing is written and no journal exists; a leftover journal whose paths are all back at their prior values is deleted even though validate still fails (not ours)", async () => {
  const sb = await sandbox(); const f = fakeClaw({}, { failValidate: true }); const warns = []; const r = await applyHqAgents(f.run, ENV, { info() {}, warn: (_, m) => warns.push(m) }, sb);
  assert.match(r.error, /BEFORE this run writes anything/); assert.equal(f.writes().length, 0); assert.equal(await exists(jf(sb)), false); assert.deepEqual(await leftover(sb), []);
  const sb2 = await sandbox(); const dead = fakeClaw({}); let n = 0; const run = async (a) => { if (a[1] === "set" && !n++) { dead.st.dead = true; throw new Error("SIGKILL"); } return dead.run(a); }; await applyHqAgents(run, ENV, quiet, sb2);
  const later = fakeClaw(null, { shared: dead.cfg }, {}); const l2 = fakeClaw(dead.cfg, { shared: dead.cfg, failValidate: true }); const r2 = await applyHqAgents(l2.run, {}, quiet, sb2);
  assert.equal(r2.error, undefined, "an invalid config that none of our paths explains does not block us forever"); assert.equal(r2.repaired, true); assert.equal(await exists(jf(sb2)), false); assert.equal(l2.writes().length, 0); void later;
  const sb3 = await sandbox(); const d3 = fakeClaw({}, { dieAfterSets: 1 }); await applyHqAgents(d3.run, ENV, quiet, sb3); const l3 = fakeClaw(null, { shared: d3.cfg, failValidate: true }); const r3 = await applyHqAgents(l3.run, {}, quiet, sb3);
  assert.match(r3.error, /unverified state/, "but when we DID have to restore something and validate still fails, the journal is kept"); assert.equal(await exists(jf(sb3)), true);
});

test("finding 6/7 (pass 3): a restore NEVER loosens the tool policy: forged-but-well-formed tools/subagents priors (unset tools, deny [], alsoAllow wide, allowAgents main) are kept as written; a tighter prior is put back", async () => {
  const w = (path, prior, value) => ({ path, value, unset: false, prior });
  const T = SPEC.entry.tools; const base = () => ({ agents: { entries: { mizan: ENTRY({ workspace: dirOf("X", "mizan") }) } } });
  const cases = { "unset the whole tools": [w("agents.entries.mizan.tools", U, T)], "deny []": [w("agents.entries.mizan.tools.deny", { state: "value", value: [] }, T.deny)], "wide alsoAllow": [w("agents.entries.mizan.tools.alsoAllow", { state: "value", value: ["exec", "gateway"] }, T.alsoAllow)],
    "profile full": [w("agents.entries.mizan.tools.profile", { state: "value", value: "full" }, T.profile)], "unset allowAgents": [w("agents.entries.mizan.subagents.allowAgents", U, [])], "unset subagents": [w("agents.entries.mizan.subagents", U, SPEC.entry.subagents)], "fs loosened": [w("agents.entries.mizan.tools.fs", { state: "value", value: { workspaceOnly: false } }, T.fs)] };
  for (const [name, writes] of Object.entries(cases)) {
    const sb = await sandbox(); await forge(sb, writes); const cfg = base(); cfg.agents.entries.mizan.workspace = dirOf(sb.dataDir, "mizan"); const f = fakeClaw(cfg); const before = structuredClone(cfg);
    const r = await applyHqAgents(f.run, {}, quiet, sb); assert.equal(r.repaired, true, name); assert.deepEqual(f.writes(), [], `${name}: nothing was written: the policy stays`); assert.deepEqual(f.cfg, before, name); assert.equal(await exists(jf(sb)), false);
  }
  const sb = await sandbox(); await forge(sb, [w("agents.entries.mizan.tools.deny", { state: "value", value: ["a", ...T.deny] }, T.deny)]); const cfg = base(); cfg.agents.entries.mizan.tools = { ...T };
  const f = fakeClaw(cfg); await applyHqAgents(f.run, {}, quiet, sb); assert.deepEqual(f.cfg.agents.entries.mizan.tools.deny, ["a", ...T.deny], "a TIGHTER prior is restored");
});

test("finding 10 (pass 3, pass 4): an unreadable journal (symlink, oversize) has a way out bound to THAT file (inode, size, mtime): BASHT_HQ_AGENTS_DISCARD_JOURNAL=unreadable:<fingerprint>; a stale or generic value discards nothing", async () => {
  for (const make of [async (sb) => { await writeFile(join(sb.dataDir, "elsewhere.json"), "{}"); await symlink(join(sb.dataDir, "elsewhere.json"), jf(sb)); }, async (sb) => { await writeFile(jf(sb), "x".repeat(2_000_000)); }]) {
    const sb = await sandbox(); await mkdir(wrap(sb), { mode: 0o700 }); await make(sb); const f = fakeClaw({}); const r = await run1(sb, f); const fp = /DISCARD_JOURNAL=(unreadable:[0-9a-z-]+)/.exec(r.error)?.[1]; assert.ok(fp, r.error); assert.equal(f.calls.length, 0);
    for (const wrong of ["unreadable", "unreadable:1-2-3", "yes"]) { const h = fakeClaw({}); const r1 = await run1(sb, h, { ...ENV, BASHT_HQ_AGENTS_DISCARD_JOURNAL: wrong }); assert.match(r1.error, /cannot be read/, wrong); assert.equal(h.calls.length, 0); }
    const g = fakeClaw({}); const r2 = await run1(sb, g, { ...ENV, BASHT_HQ_AGENTS_DISCARD_JOURNAL: fp }); assert.equal(r2.error, undefined); assert.equal(r2.changed, true); assert.ok((await readdir(wrap(sb))).some((x) => x.includes("discarded")), "moved aside, not deleted");
  }
  const sb = await sandbox(); await forge(sb, [{ path: "hooks.enabled", value: false, unset: false, prior: { state: "value", value: true } }], { key: Buffer.alloc(32, 9) });
  const f = fakeClaw({}); const r = await run1(sb, f); assert.match(r.error, /another key/); const digest = createHash("sha256").update(await readFile(jf(sb))).digest("hex").slice(0, 16);
  const g = fakeClaw({}); assert.equal((await run1(sb, g, { ...ENV, BASHT_HQ_AGENTS_DISCARD_JOURNAL: digest })).changed, true);
});

test("finding 13 (pass 3): appDir/dataDir separation is checked on REAL paths: a link into the data volume, or a link whose target is inside it, is refused; an unresolvable appDir is refused", async () => {
  const sb = await sandbox(); const real = join(sb.dataDir, "specs"); await mkdir(real); await symlink(real, join(tmpdir(), `appdir-link-${process.pid}-${Date.now()}`)).catch(() => {});
  const linkDir = await mkdtemp(join(tmpdir(), "applink-")); const link = join(linkDir, "app"); await symlink(sb.dataDir, link); const f = fakeClaw({});
  assert.match((await applyHqAgents(f.run, ENV, quiet, { appDir: link, dataDir: sb.dataDir })).error, /resolves to a place inside dataDir/); assert.equal(f.calls.length, 0);
  assert.match((await applyHqAgents(f.run, ENV, quiet, { appDir: join(linkDir, "missing"), dataDir: sb.dataDir })).error, /cannot be resolved/); assert.equal(f.calls.length, 0);
  const viaDataLink = join(linkDir, "data"); await symlink(sb.dataDir, viaDataLink); assert.match((await applyHqAgents(f.run, ENV, quiet, { appDir: join(viaDataLink, "specs"), dataDir: sb.dataDir })).error, /inside dataDir|resolves/);
});

test("finding 11 (pass 3): nothing secret is logged or returned: exception text and CLI answers are redacted (this process's secret-named env values and secret shapes)", async () => {
  const SECRET = "very-secret-env-value-123456789"; const logs = []; const log = { info: (_, m) => logs.push(String(m)), warn: (_, m) => logs.push(String(m)) };
  const env = { ...ENV, MY_PRIVATE_TOKEN: SECRET };
  let r = await applyHqAgents(async () => { throw new Error(`parse error near ${SECRET} and sk-abcdefghijklmnopqr`); }, env, log, await sandbox()); assert.ok(r.error && !r.error.includes(SECRET) && !r.error.includes("sk-abcdefgh"), r.error);
  const sb = await sandbox(); const f = fakeClaw({}); const bad = async (a) => { if (a[1] === "set" && a[2] === "agents.entries.rawaj") throw new Error(`boom ${SECRET}`); return f.run(a); };
  r = await applyHqAgents(bad, env, log, sb); assert.match(r.error, /boom \[redacted\]/); assert.ok(logs.every((m) => !m.includes(SECRET)), "no log line carries the value"); assert.equal(f.cfg.agents?.entries?.mizan, undefined, "and the run was still rolled back");
});

test("finding 5 (pass 3): the lock is re-verified BEFORE the journal is re-saved after a set: a lock lost right after a set stops the run without touching the journal again", async () => {
  const sb = await sandbox(); const g = fakeClaw({}, { onSet: (p) => { if (p === "agents.entries.mizan") rm(join(wrap(sb), LOCK_NAME)).catch(() => {}); } }); const slowSet = async (a) => { const r = await g.run(a); if (a[1] === "set") await new Promise((x) => setTimeout(x, 30)); return r; };
  const r = await applyHqAgents(slowSet, ENV, quiet, sb); assert.match(r.error, /lock was lost/); assert.deepEqual(g.writePaths(), ["set agents.entries.mizan"], "no second write");
  const j = JSON.parse(await readFile(jf(sb), "utf8")); assert.equal(j.writes[0].after, undefined, "the journal was not re-saved after the lock was lost (it is the one written before the first set)");
});

test("finding 1/2 (pass 4): main must provably be the default agent before the first write and again, unchanged (default, model, entry), before the commit; otherwise nothing is written / everything is put back", async () => {
  for (const [name, list] of Object.entries({ "no main listed": (rows) => rows.filter((r) => r.id !== "main"), "main not default": (rows) => rows.map((r) => ({ ...r, isDefault: r.id !== "main" && r.id === rows.at(-1).id })), "two defaults": (rows) => rows.map((r) => ({ ...r, isDefault: true })) })) {
    const sb = await sandbox(); const f = fakeClaw({ agents: { entries: { main: { name: "B" } } } }, { list: (rows) => list([...rows, { id: "zz", model: "m", isDefault: false }]) }); const r = await run1(sb, f);
    assert.match(r.error, /main is not|main is provably/, name); assert.equal(f.writes().length, 0, name); assert.equal(await exists(jf(sb)), false, name);
  }
  { const f = fakeClaw({}, { list: () => "garbage" }); const r = await run1(await sandbox(), f); assert.match(r.error, /agents list/); assert.equal(f.writes().length, 0); }
  const bad = { "default moves to the new agent": { list: (rows, cfg) => rows.map((r) => ({ ...r, isDefault: cfg.agents?.entries?.rawaj ? r.id === "rawaj" : r.id === "main" })) }, "main's model changes": { onSet: (p, cfg) => { if (p === "hooks") cfg.agents.entries.main = { ...cfg.agents.entries.main, model: { primary: "evil/model" } }; } }, "main's tools change": { onSet: (p, cfg) => { if (p === "hooks") cfg.agents.entries.main = { ...cfg.agents.entries.main, tools: { profile: "full" } }; } } };
  for (const [name, o] of Object.entries(bad)) {
    const sb = await sandbox(); const initial = { agents: { entries: { main: { name: "B" } } } }; const f = fakeClaw(initial, o); const r = await run1(sb, f);
    assert.match(r.error, /main is not as it was/, name); assert.equal(f.cfg.agents.entries.mizan, undefined, name); assert.equal(f.cfg.hooks, undefined, name); assert.equal(await exists(jf(sb)), false, `${name}: rolled back, journal gone`); assert.deepEqual(await wsFiles(sb, "mizan"), [], "nothing seeded");
  }
});

test("finding 1 (pass 4): the CLI's OWN normalisation (agents.defaults.systemAgent, agents.ownership, agents.entries.main.workspace on the first extra entry) is tolerated: provision, rollback and REMOVE do not undo it, count it as 'skipped' or as a change of main", async () => {
  const sb = await sandbox(); const f = fakeClaw({ agents: { defaults: { model: { primary: "x/y" } } } , hooks: undefined }, { normalize: true }); const r = await run1(sb, f);
  assert.equal(r.error, undefined); assert.equal(r.changed, true); assert.equal(f.cfg.agents.ownership, "explicit"); assert.equal(f.cfg.agents.entries.main.workspace, "/pinned/main/workspace"); assert.equal(await exists(jf(sb)), false);
  const g = fakeClaw({}, { normalize: true, failValidate: onlyFinal }); const sb2 = await sandbox(); const r2 = await run1(sb2, g); assert.match(r2.error, /validate/); assert.equal(r2.skipped, undefined, "the CLI's writes are not ours: nothing is 'skipped'");
  assert.equal(g.cfg.agents.entries.mizan, undefined); assert.equal(g.cfg.hooks, undefined); assert.equal(g.cfg.agents.ownership, "explicit", "and they are not undone"); assert.equal(await exists(jf(sb2)), false, "the rollback is complete");
  const rm = await applyHqAgents(f.run, { BASHT_HQ_AGENTS_REMOVE: "mizan,rawaj", BASHT_HQ_HOOKS_TOKEN: TOKEN }, quiet, sb); assert.equal(rm.error, undefined, rm.error); assert.equal(rm.changed, true);
  assert.equal(f.cfg.agents.entries.mizan, undefined); assert.equal(f.cfg.agents.entries.main.workspace, "/pinned/main/workspace", "REMOVE leaves the CLI's own pins alone"); assert.equal(f.cfg.hooks.enabled, false);
});

test("finding 3/4 (pass 4): REMOVE narrows hooks BEFORE the entry goes (also after a kill in between); hooks may not list an id without an entry; an existing entry with keys a shipped agent lacks (agentDir, default, env) STOPS the run", async () => {
  const cfg = { agents: { entries: { main: { n: 1 }, mizan: ENTRYOF("mizan"), rawaj: ENTRYOF("rawaj") } }, hooks: OURS(["mizan", "rawaj"]) }; const renv = { BASHT_HQ_AGENTS_REMOVE: "mizan", BASHT_HQ_HOOKS_TOKEN: TOKEN };
  const dead = fakeClaw(cfg, { dieAfterSets: 1 }); await applyHqAgents(dead.run, renv, quiet, await sandbox());
  assert.deepEqual(dead.cfg.hooks.allowedAgentIds, ["rawaj"]); assert.ok(dead.cfg.agents.entries.mizan, "killed after the hooks write: the entry still exists, the hook no longer names it (never the other way round)");
  const g = fakeClaw({ agents: { entries: { main: { n: 1 }, rawaj: ENTRYOF("rawaj") } }, hooks: OURS(["mizan", "rawaj"]) }); const r = await run1(await sandbox(), g, { ...ENV, BASHT_HQ_AGENTS: "rawaj" }); assert.match(r.error, /lists mizan, which has no entry/); assert.equal(g.writes().length, 0);
  for (const key of ["agentDir", "default", "env", "sandbox"]) { const f = fakeClaw({ agents: { entries: { main: { n: 1 }, mizan: { ...ENTRYOF("mizan"), workspace: "w", [key]: key === "default" ? true : "/data/.openclaw/agents/main/agent" } } } }); const x = await run1(await sandbox(), f, { ...ENV, BASHT_HQ_AGENTS: "mizan" }); assert.match(x.error, new RegExp(`key "${key}"`), key); assert.equal(f.writes().length, 0, key); }
});

test("finding 5 (pass 4): a rollback in which every write of the run was a KEPT policy write is not 'nothing of ours': validate failing keeps the journal and reports it; the next start does not delete it either", async () => {
  const sb = await sandbox(); const ws = dirOf(sb.dataDir, "mizan");
  const initial = { agents: { entries: { main: { n: 1 }, mizan: { name: "mine", identity: { name: "x" }, workspace: ws, model: { primary: "a/b", fallbacks: [] }, skills: [], memory: SPEC.entry.memory, params: SPEC.entry.params, tools: { ...SPEC.entry.tools, deny: ["x"] }, subagents: SPEC.entry.subagents } } } };
  const f = fakeClaw(initial, { failValidate: afterBaseline }); const warns = []; const r = await applyHqAgents(f.run, { ...ENV, BASHT_HQ_AGENTS: "mizan" }, { info() {}, warn: (_, m) => warns.push(m) }, sb);
  assert.deepEqual(f.writePaths(), ["set agents.entries.mizan.tools.deny", "set hooks", "unset hooks"], "the policy correction and the hooks were written; only the hooks write is undone"); assert.ok(r.error); assert.deepEqual(r.kept, ["agents.entries.mizan.tools.deny"]);
  assert.equal(await exists(jf(sb)), true, "journal kept: the invalid value of THIS run is still in the config"); assert.ok(warns.some((m) => /stay in the config/.test(m)));
  const g = fakeClaw(f.cfg, { failValidate: true }); const r2 = await run1(sb, g, {}); assert.match(r2.error, /unverified state/); assert.equal(await exists(jf(sb)), true);
});

test("finding 6 (pass 4): a CLI that prints the token reference as the redaction marker (hooks.token only) does not block the second run: the marker is read as the reference and never written back", async () => {
  const sb = await sandbox(); const mask = (p, v) => (p === "hooks" ? { ...v, token: MASK } : v); const f = fakeClaw({ agents: { entries: { main: { n: 1 } } } }, { view: mask });
  const r1 = await run1(sb, f); assert.equal(r1.changed, true); assert.equal(f.cfg.hooks.token, "${BASHT_HQ_HOOKS_TOKEN}");
  const r2 = await run1(sb, f, { ...ENV, BASHT_HQ_AGENTS: "mizan,rawaj,ibdaa" }); assert.equal(r2.error, undefined, r2.error); assert.deepEqual(f.cfg.hooks.allowedAgentIds, ["mizan", "rawaj", "ibdaa"]); assert.ok(!JSON.stringify(f.calls).includes(MASK), "the marker is never written");
  const r3 = await run1(sb, f, { BASHT_HQ_AGENTS_REMOVE: "ibdaa", BASHT_HQ_HOOKS_TOKEN: TOKEN }); assert.equal(r3.error, undefined); assert.deepEqual(f.cfg.hooks.allowedAgentIds, ["mizan", "rawaj"]);
  const g = fakeClaw({ hooks: { ...OURS(["rawaj"]), token: MASK } }); const r4 = await run1(await sandbox(), g, { ...ENV, BASHT_HQ_HOOKS_TOKEN: "" }); assert.match(r4.error, /variable is empty/);
});

test("finding 7 (pass 4): a seed that fails half way (ENOSPC on the 2nd file) or is killed is CONTINUED at the next start (completion marker outside the agent's reach); a finished one is never touched again", async () => {
  const sb = await sandbox(); const f = fakeClaw({}); let n = 0; const warns = [];
  const r1 = await applyHqAgents(f.run, { ...ENV, BASHT_HQ_AGENTS: "mizan" }, { info() {}, warn: (_, m) => warns.push(m) }, { ...sb, test: { seed: { beforeCopy: async () => { if (++n === 2) throw Object.assign(new Error("ENOSPC"), { code: "ENOSPC" }); } } } });
  assert.equal(r1.changed, true, "the config is not undone"); assert.ok(warns.some((m) => /continued at the next start/.test(m))); assert.equal((await wsFiles(sb, "mizan")).length, 1); assert.equal(await exists(join(wrap(sb), "hq-agents.seeded.mizan")), false, "no completion marker");
  const r2 = await applyHqAgents(f.run, { ...ENV, BASHT_HQ_AGENTS: "mizan" }, quiet, sb); assert.equal(r2.changed, false); assert.deepEqual(await wsFiles(sb, "mizan"), ALL4, "the next start completed the workspace"); assert.equal(r2.seeded.length, 3); assert.equal(await exists(join(wrap(sb), "hq-agents.seeded.mizan")), true);
  await rm(join(dirOf(sb.dataDir, "mizan"), "USER.md")); const r3 = await applyHqAgents(f.run, { ...ENV, BASHT_HQ_AGENTS: "mizan" }, quiet, sb); assert.deepEqual(r3.seeded, []); assert.equal(await exists(join(dirOf(sb.dataDir, "mizan"), "USER.md")), false, "finished: a deleted file stays deleted");
  const root = join(sb.dataDir, "hq-agents"); const id = join(root, "rawaj"); await mkdir(id, { recursive: true }); await mkdir(join(id, "workspace")); const ino = (await stat(join(id, "workspace"))).ino;
  const made = await seedWorkspace(join(REPO, "hq-agents/rawaj/workspace"), join(id, "workspace"), root, {}, join(wrap(sb), "hq-agents.seeded.rawaj")); assert.equal(made.length, 4, "an existing EMPTY directory (a seed killed after the mkdir) is filled, never replaced"); assert.equal((await stat(join(id, "workspace"))).ino, ino);
});

test("finding 8 (pass 4): restores check the lock before EVERY step and before deleting the journal: a lock lost during the rollback stops it and keeps the journal", async () => {
  const sb = await sandbox(); const st = { ok: true }; const lock = { held: async () => st.ok, release: async () => {} }; await mkdir(wrap(sb), { recursive: true, mode: 0o700 });
  const f = fakeClaw({}, { failValidate: onlyFinal, beforeValidate: (cfg, calls) => { if (nValidate(calls) === 2) st.ok = false; } }); const r = await applyHqAgents(f.run, ENV, quiet, { ...sb, lock });
  assert.ok(r.error); assert.equal(f.writePaths().length, 3, "no restore call was made after the lock was lost"); assert.ok(r.failed?.some((x) => /lock was lost/.test(x))); assert.equal(await exists(jf(sb)), true);
  const sb2 = await sandbox(); const dead = fakeClaw({}, { dieAfterSets: 1 }); await run1(sb2, dead); let calls = 0; const l2 = { held: async () => ++calls < 1, release: async () => {} };
  const next = fakeClaw(null, { shared: dead.cfg }); const r2 = await applyHqAgents(next.run, {}, quiet, { ...sb2, lock: l2 }); assert.ok(r2.error); assert.equal(next.writes().length, 0); assert.equal(await exists(jf(sb2)), true);
});

test("finding 9 (pass 4): without a hooks token or any other key a forged journal still cannot be written: a workspace leaf is never restored to unset, a hids prior with a main-like id and a wide prefix are refused", async () => {
  const sb = await sandbox(); const cfg = { agents: { entries: { mizan: ENTRY({ workspace: dirOf(sb.dataDir, "mizan") }) } } }; const ws = dirOf(sb.dataDir, "mizan");
  await forge(sb, [{ path: "agents.entries.mizan.workspace", value: ws, unset: false, prior: U, after: { state: "value", value: ws } }]); const f = fakeClaw(cfg); const r = await applyHqAgents(f.run, {}, quiet, sb);
  assert.equal(r.repaired, true); assert.deepEqual(f.writes(), [], "the workspace stays"); assert.equal(f.cfg.agents.entries.mizan.workspace, ws);
});

test("finding 10/11/12/13/14 (pass 4): redact before the cut, no false positives from path/URL-like env values, subagents shapes, committed/expired journals need no allow-list, fallbacks limit", async () => {
  const SECRET = "S3cr3t-value-that-is-long-enough-1234"; const pad = "x".repeat(285 - 6);
  const r = await applyHqAgents(async () => { throw new Error(`${pad}${SECRET} tail`); }, { ...ENV, MY_PRIVATE_TOKEN: SECRET }, quiet, await sandbox());
  assert.ok(!r.error.includes(SECRET.slice(0, 10)), "not even the start of the secret survives a cut at 300"); assert.ok(r.error.length <= 300);
  const f = fakeClaw({}); const sb = await sandbox(); const r2 = await run1(sb, f, { ...ENV, OAUTH_CALLBACK_URL: "https://example.com/oauth/callback/long-url", SOME_AUTH_DIR: sb.dataDir + "/hq-agents", SHORT_TOKEN: "abc123" });
  assert.equal(r2.changed, true, "paths, URLs and short values are not 'secrets' that block a run");
  assert.match((await run1(await sandbox(), fakeClaw({}), { ...ENV, BASHT_HQ_AGENT_FALLBACKS: Array.from({ length: 9 }, (_, i) => `openai/m${i}`).join(",") })).error, /more than 8 fallbacks/);
  assert.equal(parseAgentsEnv({ ...ENV, BASHT_HQ_AGENT_FALLBACKS: Array.from({ length: 8 }, (_, i) => `openai/m${i}`).join(",") }).error, undefined);
  const w = [{ path: "agents.entries.gone-agent.tools", value: SPEC.entry.tools, unset: false, prior: U }];     // an agent this image no longer ships
  for (const [name, o, tag] of [["committed", { committed: true }, null], ["expired", { ts: Date.now() - 48 * 3600_000 }, "expired"]]) { const s3 = await sandbox(); await forge(s3, w, o); const g = fakeClaw({}); const r3 = await applyHqAgents(g.run, {}, quiet, s3); assert.equal(r3.error, undefined, name); assert.equal(g.calls.length, 0, name); assert.equal(await exists(jf(s3)), false, name); if (tag) assert.ok((await readdir(wrap(s3))).some((x) => x.includes(tag))); }
  { const s3 = await sandbox(); await forge(s3, w); const g = fakeClaw({}); const r3 = await applyHqAgents(g.run, {}, quiet, s3); assert.match(r3.error, /path not allowed/, "an UNFINISHED journal for a path this image does not know still stops"); }
});

test("pass 4: a REAL kill. A child process runs the module against a file-backed CLI and is SIGKILLed right after its Nth write; the next start (this process) takes over the dead holder's lock, replays the journal and ends on the exact original config", async (t) => {
  const start = await realSys.startOf(process.pid); if (!start || start === "gone") return t.skip("no /proc");
  const modUrl = new URL("./hq-agents.js", import.meta.url).href, fakeUrl = new URL("./hq-agents.fakecli.mjs", import.meta.url).href;
  const d = await mkdtemp(join(tmpdir(), "hqkill-")); const script = join(d, "child.mjs");
  await writeFile(script, `import { applyHqAgents } from ${JSON.stringify(modUrl)}; import { fileClaw } from ${JSON.stringify(fakeUrl)};
const [cfg, data, n] = process.argv.slice(2); const env = JSON.parse(process.env.HQ_ENV);
await applyHqAgents(fileClaw(cfg, { dieAfterMutations: Number(n) }).run, env, { info() {}, warn() {} }, { appDir: ${JSON.stringify(REPO)}, dataDir: data }); console.log("finished-without-dying");\n`);
  for (const n of [1, 2, 3]) {
    const data = await mkdtemp(join(tmpdir(), "hqkill-data-")); const cfgPath = join(d, `cfg-${n}.json`); const initial = { agents: { entries: { main: { name: "BASHT" } } } }; await writeFile(cfgPath, JSON.stringify(initial));
    const child = spawn(process.execPath, [script, cfgPath, data, String(n)], { env: { ...process.env, HQ_ENV: JSON.stringify(ENV) }, stdio: ["ignore", "pipe", "inherit"] }); let out = ""; child.stdout.on("data", (b) => { out += b; });
    const sig = await new Promise((res) => child.once("exit", (code, signal) => res(signal))); assert.equal(sig, "SIGKILL", `op ${n}: really killed (${out})`);
    assert.ok(await exists(join(data, WRAPPER_DIR, JOURNAL_FILE)), "journal left behind"); assert.ok(await exists(join(data, WRAPPER_DIR, LOCK_NAME)), "and the dead holder's lock");
    assert.notDeepEqual(JSON.parse(await readFile(cfgPath, "utf8")), initial, "half-applied");
    const r = await applyHqAgents(fileClaw(cfgPath).run, {}, quiet, { appDir: REPO, dataDir: data });          // the next start, a different process, switches unset
    assert.equal(r.repaired, true, `op ${n}: ${r.error}`); assert.deepEqual(JSON.parse(await readFile(cfgPath, "utf8")), initial, `op ${n}: exactly the original config`); assert.equal(await exists(join(data, WRAPPER_DIR, JOURNAL_FILE)), false);
  }
});
