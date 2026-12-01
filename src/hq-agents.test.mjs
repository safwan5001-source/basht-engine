// BASHT_HQ_AGENTS provisions the first-team agents from Railway variables (src/hq-agents.js). Covers the findings of the independent Opus review.
import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtemp, readFile, writeFile, mkdir, readdir, symlink, lstat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { applyHqAgents, parseAgentsEnv, planHooks, tighterOrEqual, dirOf, MASK } from "./hq-agents.js";

const REPO = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const UNSET = (p) => ({ code: 1, output: JSON.stringify({ ok: false, error: { type: "cli_error", message: `Config path is valid but unset: ${p}. …` } }) });
const quiet = { info() {}, warn() {} };
const TOKEN = "t".repeat(32);
const ENV = { BASHT_HQ_AGENTS: "mizan,rawaj", BASHT_HQ_AGENT_MODEL: "anthropic/claude-sonnet-5-5", BASHT_HQ_AGENT_FALLBACKS: "openai/gpt-6-sol", BASHT_HQ_HOOKS_TOKEN: TOKEN };
function fakeClaw(initial = {}, { failSet = null, failValidate = false, failGet = null, beforeValidate = null } = {}) {
  const cfg = structuredClone(initial); const calls = [];
  const getPath = (p) => p.split(".").reduce((o, k) => (o && typeof o === "object" && k in o ? o[k] : undefined), cfg);
  const setPath = (p, v) => { const ks = p.split("."); let o = cfg; for (const k of ks.slice(0, -1)) o = o[k] ??= {}; o[ks.at(-1)] = v; };
  const delPath = (p) => { const ks = p.split("."); let o = cfg; for (const k of ks.slice(0, -1)) o = o?.[k]; if (o) delete o[ks.at(-1)]; };
  const run = async (args) => { calls.push(args); const [a, b, p, v] = args; if (a !== "config") return { code: 2, output: "?" };
    if (b === "get") { if (failGet === p) return { code: 3, output: "boom" }; const x = getPath(p); return x === undefined ? UNSET(p) : { code: 0, output: JSON.stringify(x, null, 2) }; }
    if (b === "set") { if (failSet === p) return { code: 1, output: "nope" }; setPath(p, JSON.parse(v)); return { code: 0, output: "" }; }
    if (b === "unset") { delPath(p); return { code: 0, output: "" }; }
    if (b === "validate") { if (beforeValidate) beforeValidate(cfg); return { code: failValidate ? 1 : 0, output: "" }; } return { code: 2, output: "?" }; };
  return { run, cfg, calls, writes: () => calls.filter((c) => c[1] === "set" || c[1] === "unset") };
}
const sandbox = async () => ({ appDir: REPO, dataDir: await mkdtemp(join(tmpdir(), "hqa-")) });
const wsFiles = async (sb, id) => (await readdir(dirOf(sb.dataDir, id)).catch(() => [])).sort();

test("the shipped specs are valid: 4 TD-A + 2 TD-B, no mock/lab paths, tools deny/allow present, explicit workspace files", async () => {
  const want = { mizan: "TD-A", rawaj: "TD-A", ibdaa: "TD-A", mimar: "TD-A", miyar: "TD-B", haseen: "TD-B" };
  for (const [id, gw] of Object.entries(want)) {
    const raw = await readFile(join(REPO, "hq-agents", id, "spec.json"), "utf8"); const s = JSON.parse(raw);
    assert.equal(s.id, id); assert.equal(s.gateway, gw); assert.ok(s.entry.tools.deny.length > 50); assert.ok(s.entry.tools.alsoAllow.length > 5); assert.equal(s.entry.model, undefined); assert.equal(s.entry.workspace, undefined);
    assert.ok(!/mock|\/home\/user|sk-[A-Za-z0-9]{10}/.test(raw), `${id} spec carries a lab path or secret`);
    assert.deepEqual((await readdir(join(REPO, "hq-agents", id, "workspace"))).sort(), ["AGENTS.md", "IDENTITY.md", "SOUL.md", "USER.md"]);
  }
});

test("every parse-level rejection makes ZERO calls and ZERO writes; main is protected; weak token, bad model and empty fallbacks are refused", async () => {
  for (const patch of [{ BASHT_HQ_AGENTS: "main" }, { BASHT_HQ_AGENTS: "Bad ID" }, { BASHT_HQ_AGENTS_REMOVE: "mizan" }, { BASHT_HQ_AGENT_MODEL: "gpt" }, { BASHT_HQ_AGENT_FALLBACKS: "" }, { BASHT_HQ_GATEWAY: "TD-C" }, { BASHT_HQ_HOOKS_TOKEN: "x" }, { BASHT_HQ_AGENTS: "", BASHT_HQ_AGENTS_REMOVE: "main" }]) {
    const f = fakeClaw({}); const r = await applyHqAgents(f.run, { ...ENV, ...patch }, quiet, await sandbox()); assert.ok(r.error, JSON.stringify(patch)); assert.equal(f.calls.length, 0, JSON.stringify(patch));
  }
  const f = fakeClaw({}); assert.deepEqual(await applyHqAgents(f.run, {}, quiet), { changed: false, written: [], seeded: [] }); assert.equal(f.calls.length, 0);
});

test("on: creates exactly the entries and hooks (token by REF), validates THEN seeds the workspaces; main untouched; journal gone; token value never in the config", async () => {
  const sb = await sandbox(); const f = fakeClaw({ agents: { entries: { main: { name: "BASHT" } } } });
  const r = await applyHqAgents(f.run, ENV, quiet, sb);
  assert.equal(r.changed, true); assert.deepEqual(r.written, ["agents.entries.mizan", "agents.entries.rawaj", "hooks"]);
  assert.deepEqual(f.cfg.agents.entries.main, { name: "BASHT" });
  assert.deepEqual(f.cfg.agents.entries.mizan.model, { primary: "anthropic/claude-sonnet-5-5", fallbacks: ["openai/gpt-6-sol"] });
  assert.equal(f.cfg.hooks.token, "${BASHT_HQ_HOOKS_TOKEN}"); assert.deepEqual(f.cfg.hooks.allowedAgentIds, ["mizan", "rawaj"]);
  assert.equal(JSON.stringify(f.cfg).includes(TOKEN), false);
  assert.deepEqual(await wsFiles(sb, "mizan"), ["AGENTS.md", "IDENTITY.md", "SOUL.md", "USER.md"]);
  assert.deepEqual(f.calls.at(-1), ["config", "validate"]); await assert.rejects(lstat(join(sb.dataDir, "hq-agents", ".journal.json")));
  const again = await applyHqAgents(f.run, ENV, quiet, sb); assert.deepEqual({ changed: again.changed, written: again.written }, { changed: false, written: [] });
});

test("an existing entry: the owner's model is NEVER overwritten; only missing seed-once keys and the enforced tool policy are written, LEAF by leaf", async () => {
  const sb = await sandbox(); const spec = JSON.parse(await readFile(join(REPO, "hq-agents/mizan/spec.json"), "utf8"));
  const f = fakeClaw({ agents: { entries: { mizan: { name: "mine", model: { primary: "openai/gpt-6-sol", fallbacks: [] }, tools: { ...spec.entry.tools, deny: ["x"] }, secretish: "keep" } } } });
  await applyHqAgents(f.run, { ...ENV, BASHT_HQ_AGENTS: "mizan" }, quiet, sb);
  const e = f.cfg.agents.entries.mizan; assert.equal(e.name, "mine"); assert.deepEqual(e.model, { primary: "openai/gpt-6-sol", fallbacks: [] }); assert.equal(e.secretish, "keep");
  assert.deepEqual(e.tools, spec.entry.tools, "a looser policy is corrected to the spec"); assert.ok(e.workspace && e.identity);
  assert.ok(f.writes().every((c) => c[2] === "hooks" || c[2].split(".").length >= 4), "no whole-entry write for an existing entry");
});

test("tighterOrEqual: the owner's tightening is kept (more denies, fewer allows), a looser policy is not", () => {
  const w = { profile: "minimal", deny: ["a", "b"], alsoAllow: ["x", "y"] };
  assert.equal(tighterOrEqual({ ...w, deny: ["a", "b", "c"], alsoAllow: ["x"] }, w), true); assert.equal(tighterOrEqual({ ...w }, w), true);
  assert.equal(tighterOrEqual({ ...w, deny: ["a"] }, w), false); assert.equal(tighterOrEqual({ ...w, alsoAllow: ["x", "y", "z"] }, w), false); assert.equal(tighterOrEqual({ ...w, profile: "full" }, w), false);
});

test("hooks: not ours (disabled, other token/path, no agent list, '*') STOPS before any write; ours is only extended; REMOVE takes the id out", async () => {
  const ours = { enabled: true, token: "${BASHT_HQ_HOOKS_TOKEN}", path: "/hooks", allowRequestSessionKey: true, allowedAgentIds: ["rawaj"], allowedSessionKeyPrefixes: ["hook:"] }; const cur = (v) => ({ state: "value", value: v });
  for (const h of [{ enabled: false }, { ...ours, token: "literal" }, { ...ours, path: "/x" }, { ...ours, allowedAgentIds: undefined }, { ...ours, allowedAgentIds: ["*"] }, { ...ours, allowRequestSessionKey: false }, {}]) assert.ok(planHooks(cur(h), ["mizan"]).stop, JSON.stringify(h));
  const p = planHooks(cur(ours), ["mizan"]); assert.deepEqual(p.writes.map((w) => [w.path, w.value]), [["hooks.allowedAgentIds", ["rawaj", "mizan"]], ["hooks.allowedSessionKeyPrefixes", ["hook:", "hook:hq:"]]]);
  assert.deepEqual(planHooks(cur(ours), [], ["rawaj"]).writes.map((w) => [w.path, w.value]), [["hooks.allowedAgentIds", []]]);
  const f = fakeClaw({ hooks: { enabled: false, mappings: [1] } }); const r = await applyHqAgents(f.run, ENV, quiet, await sandbox()); assert.match(r.error, /not ours/); assert.equal(f.writes().length, 0);
});

test("a redaction marker or a missing token variable stops BEFORE any write (never written back, never restored from a mask)", async () => {
  for (const initial of [{ hooks: { token: MASK, enabled: true } }, { agents: { entries: { mizan: { env: { K: MASK } } } } }]) { const f = fakeClaw(initial); const r = await applyHqAgents(f.run, ENV, quiet, await sandbox()); assert.match(r.error, /redaction|masked/); assert.equal(f.writes().length, 0); }
  const f = fakeClaw({ hooks: { token: "${BASHT_HQ_HOOKS_TOKEN}" } }); const r = await applyHqAgents(f.run, { ...ENV, BASHT_HQ_HOOKS_TOKEN: "" }, quiet, await sandbox()); assert.match(r.error, /variable is empty/); assert.equal(f.writes().length, 0);
});

test("symlinks: a dangling link in the workspace is never written through; a workspace replaced by a link to main's directory is refused; other agents still get theirs", async () => {
  const sb = await sandbox(); const outside = await mkdtemp(join(tmpdir(), "main-ws-")); const dir = dirOf(sb.dataDir, "mizan"); await mkdir(dir, { recursive: true });
  await symlink(join(outside, "USER.md"), join(dir, "SOUL.md"));                                   // dangling: the target does not exist
  const rdir = dirOf(sb.dataDir, "rawaj"); await mkdir(join(sb.dataDir, "hq-agents", "rawaj"), { recursive: true }); await symlink(outside, rdir);   // whole workspace is a link
  const f = fakeClaw({}); const r = await applyHqAgents(f.run, ENV, quiet, sb);
  assert.equal(r.changed, true, "the config still applied"); assert.deepEqual(await readdir(outside), [], "nothing was written outside");
  assert.deepEqual(await wsFiles(sb, "mizan"), ["AGENTS.md", "IDENTITY.md", "SOUL.md", "USER.md"]); assert.equal((await lstat(join(dir, "SOUL.md"))).isSymbolicLink(), true, "the link was left alone");
  assert.ok(!r.seeded.some((x) => x.startsWith("rawaj/")));
});

test("a failed write restores the prior VALUE of an existing entry (deep-equal), and removes the journal", async () => {
  const sb = await sandbox(); const spec = JSON.parse(await readFile(join(REPO, "hq-agents/mizan/spec.json"), "utf8"));
  const before = { agents: { entries: { main: { n: 1 }, mizan: { name: "mine", tools: { ...spec.entry.tools, deny: ["x"] } } } } };
  const f = fakeClaw(before, { failSet: "hooks" }); const r = await applyHqAgents(f.run, { ...ENV, BASHT_HQ_AGENTS: "mizan" }, quiet, sb);
  assert.match(r.error, /hooks exit/); assert.deepEqual(f.cfg.agents.entries, before.agents.entries); assert.equal(f.cfg.hooks, undefined); await assert.rejects(lstat(join(sb.dataDir, "hq-agents", ".journal.json")));
  assert.deepEqual(await wsFiles(sb, "mizan"), [], "no workspace was seeded for a failed run");
});

test("restore never overwrites a later change by someone else (owner edit during the run survives an invalid-config rollback)", async () => {
  const sb = await sandbox(); const f = fakeClaw({}, { failValidate: true, beforeValidate: (cfg) => { cfg.agents.entries.mizan = { ownerEdit: true }; } });
  const r = await applyHqAgents(f.run, { ...ENV, BASHT_HQ_AGENTS: "mizan" }, quiet, sb);
  assert.match(r.error, /validate/); assert.deepEqual(f.cfg.agents.entries.mizan, { ownerEdit: true }); assert.equal(f.cfg.hooks, undefined);
});

test("a SIGKILLed run is repaired at the next start: the journal is replayed (only what is still ours), validated, deleted; then the normal apply runs", async () => {
  const sb = await sandbox(); const root = join(sb.dataDir, "hq-agents"); await mkdir(root, { recursive: true });
  const half = { name: "half-written" }; await writeFile(join(root, ".journal.json"), JSON.stringify({ v: 1, ts: Date.now(), writes: [{ path: "agents.entries.mizan", value: half, unset: false, prior: { state: "unset" } }, { path: "hooks.allowedAgentIds", value: ["zzz"], unset: false, prior: { state: "value", value: ["rawaj"] } }] }));
  const f = fakeClaw({ agents: { entries: { mizan: half } }, hooks: { enabled: true, token: "${BASHT_HQ_HOOKS_TOKEN}", path: "/hooks", allowRequestSessionKey: true, allowedAgentIds: ["zzz"], allowedSessionKeyPrefixes: ["hook:hq:"] } }); const seen = [];
  const r = await applyHqAgents(f.run, { ...ENV, BASHT_HQ_AGENTS: "ibdaa", BASHT_HQ_HOOKS_TOKEN: TOKEN }, { ...quiet, warn: (a, m) => seen.push(m) }, sb);
  assert.ok(seen.some((m) => /previous run did not finish/.test(m))); assert.equal(f.cfg.agents.entries.mizan, undefined, "the half-written entry was removed"); assert.ok(f.cfg.agents.entries.ibdaa); assert.deepEqual(f.cfg.hooks.allowedAgentIds, ["rawaj", "ibdaa"], "the journaled change was undone, then the normal apply added ibdaa");
  await assert.rejects(lstat(join(root, ".journal.json"))); assert.ok(r.changed || r.error);
});

test("lock: a fresh lock skips the run (nothing written); a stale lock is replaced", async () => {
  const sb = await sandbox(); const root = join(sb.dataDir, "hq-agents"); await mkdir(root, { recursive: true });
  await writeFile(join(root, ".lock"), JSON.stringify({ pid: process.pid, ts: Date.now() }));
  const f = fakeClaw({}); const r = await applyHqAgents(f.run, ENV, quiet, sb); assert.equal(r.locked, true); assert.equal(f.calls.length, 0);
  await writeFile(join(root, ".lock"), JSON.stringify({ pid: 999999, ts: Date.now() - 3_600_000 })); const g = fakeClaw({}); const x = await applyHqAgents(g.run, ENV, quiet, sb); assert.equal(x.changed, true);
});

test("REMOVE: only ids with a shipped spec, entry unset and id taken out of hooks, the workspace kept; main and unknown ids refused", async () => {
  const sb = await sandbox(); await applyHqAgents(fakeClaw({}).run, ENV, quiet, sb);   // seeds workspaces on disk
  const cfg = { agents: { entries: { main: { n: 1 }, mizan: { workspace: "w" }, custom: { x: 1 } } }, hooks: { enabled: true, token: "${BASHT_HQ_HOOKS_TOKEN}", path: "/hooks", allowRequestSessionKey: true, allowedAgentIds: ["mizan", "rawaj"], allowedSessionKeyPrefixes: ["hook:hq:"] } };
  const f = fakeClaw(cfg); const r = await applyHqAgents(f.run, { BASHT_HQ_AGENTS_REMOVE: "mizan", BASHT_HQ_HOOKS_TOKEN: TOKEN }, quiet, sb);
  assert.equal(r.changed, true); assert.equal(f.cfg.agents.entries.mizan, undefined); assert.deepEqual(f.cfg.agents.entries.main, { n: 1 }); assert.deepEqual(f.cfg.agents.entries.custom, { x: 1 }); assert.deepEqual(f.cfg.hooks.allowedAgentIds, ["rawaj"]);
  assert.deepEqual(await wsFiles(sb, "mizan"), ["AGENTS.md", "IDENTITY.md", "SOUL.md", "USER.md"], "the workspace is kept");
  const g = fakeClaw(cfg); assert.match((await applyHqAgents(g.run, { BASHT_HQ_AGENTS_REMOVE: "custom" }, quiet, sb)).error, /no shipped spec/); assert.equal(g.writes().length, 0);
  assert.match((await applyHqAgents(g.run, { BASHT_HQ_AGENTS_REMOVE: "main" }, quiet, sb)).error, /protected/);
});

test("paths: relative dirs and an appDir inside dataDir are refused; a config that does not validate with nothing to write is reported, not 'fixed'", async () => {
  const f = fakeClaw({}); assert.match((await applyHqAgents(f.run, ENV, quiet, { appDir: REPO, dataDir: "data" })).error, /absolute/); const d = await mkdtemp(join(tmpdir(), "hqa-"));
  assert.match((await applyHqAgents(f.run, ENV, quiet, { appDir: join(d, "app"), dataDir: d })).error, /inside dataDir/); assert.equal(f.calls.length, 0);
  const sb = await sandbox(); const g = fakeClaw({}); await applyHqAgents(g.run, ENV, quiet, sb); const h = fakeClaw(structuredClone(g.cfg), { failValidate: true });
  const r = await applyHqAgents(h.run, ENV, quiet, sb); assert.match(r.error, /validate/); assert.equal(h.writes().length, 0);
});
