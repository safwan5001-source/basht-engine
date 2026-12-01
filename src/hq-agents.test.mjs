// BASHT_HQ_AGENTS provisions the first-team agents from Railway variables (src/hq-agents.js).
import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtemp, readFile, writeFile, mkdir, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { applyHqAgents, parseAgentsEnv, planHooks, dirOf } from "./hq-agents.js";

const REPO = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const UNSET = (p) => ({ code: 1, output: JSON.stringify({ ok: false, error: { type: "cli_error", message: `Config path is valid but unset: ${p}. …` } }) });
const quiet = { info() {}, warn() {} };
function fakeClaw(initial = {}, { failSet = null, failValidate = false, failGet = null } = {}) {
  const cfg = structuredClone(initial); const calls = [];
  const getPath = (p) => p.split(".").reduce((o, k) => (o && typeof o === "object" && k in o ? o[k] : undefined), cfg);
  const setPath = (p, v) => { const ks = p.split("."); let o = cfg; for (const k of ks.slice(0, -1)) o = o[k] ??= {}; o[ks.at(-1)] = v; };
  const delPath = (p) => { const ks = p.split("."); let o = cfg; for (const k of ks.slice(0, -1)) o = o?.[k]; if (o) delete o[ks.at(-1)]; };
  const run = async (args) => { calls.push(args); const [a, b, p, v] = args; if (a !== "config") return { code: 2, output: "?" };
    if (b === "get") { if (failGet === p) return { code: 3, output: "boom" }; const x = getPath(p); return x === undefined ? UNSET(p) : { code: 0, output: JSON.stringify(x, null, 2) }; }
    if (b === "set") { if (failSet === p) return { code: 1, output: "nope" }; setPath(p, JSON.parse(v)); return { code: 0, output: "" }; }
    if (b === "unset") { delPath(p); return { code: 0, output: "" }; }
    if (b === "validate") return { code: failValidate ? 1 : 0, output: "" }; return { code: 2, output: "?" }; };
  return { run, cfg, calls, writes: () => calls.filter((c) => c[1] === "set" || c[1] === "unset") };
}
const ENV = { BASHT_HQ_AGENTS: "mizan,rawaj", BASHT_HQ_AGENT_MODEL: "anthropic/claude-sonnet-5-5", BASHT_HQ_AGENT_FALLBACKS: "openai/gpt-6-sol", BASHT_HQ_HOOKS_TOKEN: "x" };
async function sandbox() { const d = await mkdtemp(join(tmpdir(), "hqa-")); return { appDir: REPO, dataDir: d }; }

test("the shipped specs are valid: 4 TD-A + 2 TD-B, no mock/lab paths, tools deny/allow present, explicit workspace files", async () => {
  const want = { mizan: "TD-A", rawaj: "TD-A", ibdaa: "TD-A", mimar: "TD-A", miyar: "TD-B", haseen: "TD-B" };
  for (const [id, gw] of Object.entries(want)) {
    const raw = await readFile(join(REPO, "hq-agents", id, "spec.json"), "utf8"); const s = JSON.parse(raw);
    assert.equal(s.id, id); assert.equal(s.gateway, gw); assert.ok(s.entry.tools.deny.length > 50); assert.ok(s.entry.tools.alsoAllow.length > 5); assert.equal(s.entry.model, undefined); assert.equal(s.entry.workspace, undefined);
    assert.ok(!/mock|\/home\/user|sk-[A-Za-z0-9]{10}/.test(raw), `${id} spec carries a lab path or secret`);
    assert.deepEqual((await readdir(join(REPO, "hq-agents", id, "workspace"))).sort(), ["AGENTS.md", "IDENTITY.md", "SOUL.md", "USER.md"]);
  }
});

test("unset = nothing runs; bad ids, main, both-lists, model and fallbacks are rejected before any read", async () => {
  const f = fakeClaw({}); assert.deepEqual(await applyHqAgents(f.run, {}, quiet), { changed: false, written: [], seeded: [] }); assert.equal(f.calls.length, 0);
  const bad = (patch, re) => assert.match(parseAgentsEnv({ ...ENV, ...patch }).error ?? "", re, JSON.stringify(patch));
  bad({ BASHT_HQ_AGENTS: "main" }, /protected/); bad({ BASHT_HQ_AGENTS: "mizan,Bad ID" }, /bad agent id/); bad({ BASHT_HQ_AGENTS_REMOVE: "mizan" }, /both/);
  bad({ BASHT_HQ_AGENT_MODEL: "gpt" }, /provider\/model/); bad({ BASHT_HQ_AGENT_FALLBACKS: "" }, /explicit/); bad({ BASHT_HQ_GATEWAY: "TD-C" }, /TD-A or TD-B/);
  assert.equal(parseAgentsEnv({ BASHT_HQ_AGENTS_REMOVE: "main" }).error.includes("protected"), true);
});

test("on: creates exactly the entries (explicit fallbacks), seeds the workspaces once, sets hooks by token REF, validates; main is untouched", async () => {
  const sb = await sandbox(); const f = fakeClaw({ agents: { entries: { main: { name: "BASHT" } } } });
  const r = await applyHqAgents(f.run, ENV, quiet, sb);
  assert.equal(r.changed, true); assert.deepEqual(r.written, ["agents.entries.mizan", "agents.entries.rawaj", "hooks"]);
  assert.deepEqual(f.cfg.agents.entries.main, { name: "BASHT" });
  const m = f.cfg.agents.entries.mizan; assert.equal(m.workspace, dirOf(sb.dataDir, "mizan")); assert.deepEqual(m.model, { primary: "anthropic/claude-sonnet-5-5", fallbacks: ["openai/gpt-6-sol"] }); assert.ok(m.tools.deny.length > 50);
  assert.equal(f.cfg.hooks.token, "${BASHT_HQ_HOOKS_TOKEN}"); assert.deepEqual(f.cfg.hooks.allowedAgentIds, ["mizan", "rawaj"]); assert.deepEqual(f.cfg.hooks.allowedSessionKeyPrefixes, ["hook:hq:"]);
  assert.equal(JSON.stringify(f.cfg).includes('"x"'), false, "the token value never reaches the config");
  assert.deepEqual((await readdir(dirOf(sb.dataDir, "mizan"))).sort(), ["AGENTS.md", "IDENTITY.md", "SOUL.md", "USER.md"]);
  assert.deepEqual(f.calls.at(-1), ["config", "validate"]);
});

test("a workspace file that exists is never overwritten; a second apply is a no-op", async () => {
  const sb = await sandbox(); const dir = dirOf(sb.dataDir, "mizan"); await mkdir(dir, { recursive: true }); await writeFile(join(dir, "AGENTS.md"), "OWNER EDITED");
  const f = fakeClaw({}); await applyHqAgents(f.run, ENV, quiet, sb);
  assert.equal(await readFile(join(dir, "AGENTS.md"), "utf8"), "OWNER EDITED");
  const again = await applyHqAgents(f.run, ENV, quiet, sb); assert.deepEqual({ ...again, seeded: undefined }, { changed: false, written: [], seeded: undefined });
});

test("existing entry fields are kept; a different gateway spec, a missing spec or an unreadable value stop BEFORE any write", async () => {
  const sb = await sandbox(); const f = fakeClaw({ agents: { entries: { mizan: { custom: 1, name: "old" } } } });
  await applyHqAgents(f.run, { ...ENV, BASHT_HQ_AGENTS: "mizan" }, quiet, sb); assert.equal(f.cfg.agents.entries.mizan.custom, 1); assert.notEqual(f.cfg.agents.entries.mizan.name, "old");
  for (const [env, opts, re] of [[{ BASHT_HQ_AGENTS: "miyar" }, {}, /TD-B/], [{ BASHT_HQ_AGENTS: "nobody" }, {}, /no readable spec/], [{}, { failGet: "agents.entries.mizan" }, /could not be read/], [{}, { initial: { agents: { entries: { mizan: 5 } } } }, /JSON object/]]) {
    const g = fakeClaw(opts.initial ?? {}, opts); const x = await applyHqAgents(g.run, { ...ENV, ...env }, quiet, await sandbox()); assert.match(x.error, re); assert.equal(g.writes().length, 0);
  }
});

test("hooks: another token or path stops (nothing written); compatible lists are merged, never narrowed", async () => {
  const cur = (v) => ({ state: "value", value: v });
  assert.match(planHooks(cur({ token: "literal" }), ["mizan"]).stop, /another token/); assert.match(planHooks(cur({ path: "/x" }), ["mizan"]).stop, /another path/);
  const p = planHooks(cur({ token: "${BASHT_HQ_HOOKS_TOKEN}", path: "/hooks", allowedAgentIds: ["rawaj"], allowedSessionKeyPrefixes: ["hook:"] }), ["mizan"]);
  assert.deepEqual(p.value.allowedAgentIds, ["rawaj", "mizan"]); assert.deepEqual(p.value.allowedSessionKeyPrefixes, ["hook:", "hook:hq:"]);
  const f = fakeClaw({ hooks: { token: "literal" } }); const x = await applyHqAgents(f.run, ENV, quiet, await sandbox()); assert.match(x.error, /another token/); assert.equal(f.writes().length, 0);
});

test("a failed write or an invalid config puts back exactly what this run changed", async () => {
  const init = { agents: { entries: { main: { name: "B" } } }, hooks: undefined };
  const f = fakeClaw(init, { failSet: "hooks" }); const r = await applyHqAgents(f.run, ENV, quiet, await sandbox());
  assert.match(r.error, /hooks exit/); assert.equal(f.cfg.agents.entries.mizan, undefined); assert.equal(f.cfg.agents.entries.rawaj, undefined);
  const g = fakeClaw(init, { failValidate: true }); const x = await applyHqAgents(g.run, ENV, quiet, await sandbox());
  assert.match(x.error, /validate/); assert.equal(g.cfg.agents.entries.mizan, undefined); assert.equal(g.cfg.hooks, undefined); assert.deepEqual(g.cfg.agents.entries.main, { name: "B" });
});

test("REMOVE unsets only the listed entries and keeps the workspace; main can never be removed", async () => {
  const sb = await sandbox(); const f = fakeClaw({ agents: { entries: { main: { n: 1 }, mizan: { workspace: "x" } } } });
  await applyHqAgents(f.run, { BASHT_HQ_AGENTS_REMOVE: "mizan" }, quiet, sb); assert.equal(f.cfg.agents.entries.mizan, undefined); assert.deepEqual(f.cfg.agents.entries.main, { n: 1 });
  const g = fakeClaw({ agents: { entries: { main: { n: 1 } } } }); const r = await applyHqAgents(g.run, { BASHT_HQ_AGENTS_REMOVE: "main" }, quiet, sb); assert.match(r.error, /protected/); assert.equal(g.writes().length, 0);
});
