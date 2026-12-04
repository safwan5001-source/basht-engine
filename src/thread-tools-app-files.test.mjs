// B7: thread sessions may READ the owner's document originals in <stateDir>/app-files/** (ENG-1's footer names them) and nothing else
// under the state dir (src/plugins/basht-thread-tools.mjs APP_FILES_READ_TOOLS). The plugin reads its dirs from the environment at
// import, so each case runs in a child process against a real temporary state dir.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";

const SRC = new URL("./plugins/basht-thread-tools.mjs", import.meta.url).href;
const KEY = `agent:main:app:owner:${"a".repeat(32)}`;
const ID = "0123456789abcdef0123456789abcdef";

function layout({ appFilesSymlink = false } = {}) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "tt-appfiles-")));
  const state = path.join(root, "state"), ws = path.join(state, "workspace");
  fs.mkdirSync(ws, { recursive: true });
  for (const d of ["app-taint", "app-staging", "app-quarantine", "credentials", "agents/main/agent"]) fs.mkdirSync(path.join(state, d), { recursive: true });
  fs.writeFileSync(path.join(state, "openclaw.json"), "{}");
  fs.writeFileSync(path.join(state, "credentials", "x.json"), "{}");
  if (appFilesSymlink) fs.symlinkSync(state, path.join(state, "app-files"));
  else {
    fs.mkdirSync(path.join(state, "app-files"), { mode: 0o700 });
    for (const n of [`${ID}.pdf`, `${ID}.meta.json`, `${ID}.derived.md`]) fs.writeFileSync(path.join(state, "app-files", n), "x");
    fs.symlinkSync(path.join(state, "openclaw.json"), path.join(state, "app-files", "evil.json"));
    fs.symlinkSync(path.join(state, "credentials"), path.join(state, "app-files", "dirlink"));
  }
  fs.mkdirSync(path.join(root, "home"), { recursive: true });
  return { root, state, ws };
}
/** decisions for [[tool, params], …] in a child whose env points at the layout: "allow" | "block" */
function decide(l, calls) {
  const code = `const m = await import(${JSON.stringify(SRC)}); const t = m.createThreadTools(); const out = [];
for (const [toolName, params] of ${JSON.stringify(calls)}) { const r = t.before_tool_call({ toolName, params }, { sessionKey: ${JSON.stringify(KEY)}, sessionId: "s", trigger: "user", runId: "r" }); out.push(r?.block ? "block" : r?.requireApproval ? "ask" : "allow"); }
console.log(JSON.stringify(out));`;
  const r = spawnSync(process.execPath, ["--input-type=module", "-e", code], { encoding: "utf8",
    env: { ...process.env, OPENCLAW_STATE_DIR: l.state, OPENCLAW_WORKSPACE_DIR: l.ws, OPENCLAW_CONFIG_PATH: "", HOME: path.join(l.root, "home") } });
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout.trim().split("\n").at(-1));
}

test("read-class tools reach exactly <stateDir>/app-files/** (originals, .meta.json, .derived.md, the dir itself)", () => {
  const l = layout();
  const af = path.join(l.state, "app-files");
  const ok = [["read", { path: `${af}/${ID}.pdf` }], ["read", { path: `${af}/${ID}.meta.json` }], ["read", { path: `${af}/${ID}.derived.md` }],
    ["read", { file_path: `${af}/${ID}.derived.md` }], ["ls", { path: af }], ["grep", { pattern: "x", path: af }], ["glob", { pattern: "*.md", path: af }],
 ["read", { path: `${af}/./${ID}.pdf` }],
    ["read", { path: `../app-files/${ID}.pdf` }], ["mcp__openclaw__read", { path: `${af}/${ID}.pdf` }]];
  const got = decide(l, ok);
  ok.forEach(([t, p], i) => assert.equal(got[i], "allow", `${t} ${JSON.stringify(p)}`));
});

test("everything else under the state dir stays blocked: other dirs, traversal, symlinks, case, look-alikes, writes", () => {
  const l = layout();
  const af = path.join(l.state, "app-files");
  const bad = [
    ["read", { path: path.join(l.state, "openclaw.json") }], ["read", { path: path.join(l.state, "app-taint", "x.json") }],
    ["ls", { path: path.join(l.state, "app-staging") }], ["read", { path: path.join(l.state, "app-quarantine", "x.json") }],
    ["read", { path: path.join(l.state, "credentials", "x.json") }], ["ls", { path: l.state }],
    ["read", { path: `${af}/../openclaw.json` }], ["read", { path: `${af}/../credentials/x.json` }], ["read", { path: `${af}/../../state/openclaw.json` }],
    ["read", { path: `${af}/evil.json` }], ["read", { path: `${af}/dirlink/x.json` }], ["ls", { path: `${af}/dirlink` }],
    ["read", { path: path.join(l.state, "APP-FILES", `${ID}.pdf`) }], ["read", { path: path.join(l.state, "App-Files", `${ID}.pdf`) }],
    ["read", { path: path.join(l.state, "app‐files", `${ID}.pdf`) }], ["read", { path: path.join(l.state, "app-files​", `${ID}.pdf`) }],
    ["read", { path: path.join(l.state, "app-filesX", `${ID}.pdf`) }], ["read", { path: path.join(l.state, "app-files.bak", `${ID}.pdf`) }],
    ["write", { path: `${af}/${ID}.pdf`, content: "x" }], ["edit", { path: `${af}/${ID}.meta.json`, oldText: "a", newText: "b" }],
    ["apply_patch", { input: `*** Begin Patch\n*** Delete File: ${af}/${ID}.pdf\n*** End Patch` }],
    ["read", { path: path.join(l.state, "agents", "main", "agent", "openclaw-agent.sqlite") }],
    ["read", { path: `${af}/${ID}.pdf`, cwd: path.join(l.state, "credentials") }], // a cwd in the state dir is judged too
    // stricter than needed, kept: a file:// or "@" form also yields a lexical "<workspace>/file:/…" candidate naming the state dir
    ["read", { path: `file://${af}/${ID}.pdf` }], ["read", { path: `@${af}/${ID}.pdf` }],
  ];
  const got = decide(l, bad);
  bad.forEach(([t, p], i) => assert.equal(got[i], "block", `${t} ${JSON.stringify(p)}`));
});

test("a symlinked app-files (pointing at the state dir) gives no carve-out at all", () => {
  const l = layout({ appFilesSymlink: true });
  const got = decide(l, [["read", { path: path.join(l.state, "app-files", "openclaw.json") }], ["ls", { path: path.join(l.state, "app-files") }]]);
  assert.deepEqual(got, ["block", "block"]);
});

test("review F9: app-files symlinked to ANOTHER real app-files-like directory (inside the state dir) gives no carve-out either", () => {
  const l = layout({ appFilesSymlink: false });
  const af = path.join(l.state, "app-files");
  fs.renameSync(af, path.join(l.state, "credentials", "app-files"));
  fs.symlinkSync(path.join(l.state, "credentials", "app-files"), af);
  const got = decide(l, [["read", { path: `${af}/${ID}.pdf` }], ["ls", { path: af }]]);
  assert.deepEqual(got, ["block", "block"]);
});
