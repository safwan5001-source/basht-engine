// Integration BUG-3/BUG-4/BUG-6: the operator document must give a disable that keeps the config valid, no plugin config block,
// and a real, runnable §11.2 gate command (source text only).
import assert from "node:assert/strict";
import fs from "node:fs";
import { test } from "node:test";
import vm from "node:vm";
import { CRON_RUNNING_PARAMS, SESSIONS_ACTIVE_PARAMS } from "./gateway-link.js";

const doc = fs.readFileSync(new URL("../docs/BASHT_THREADS_RELEASE.md", import.meta.url), "utf8");
const section = (start, end) => { const i = doc.indexOf(start); assert.ok(i >= 0, start); const j = end ? doc.indexOf(end, i + start.length) : -1; return doc.slice(i, j < 0 ? undefined : j); };
const bashBlocks = (text) => [...text.matchAll(/```bash\n([\s\S]*?)```/g)].map((m) => m[1]);

test("BUG-3: the documented disable is enabled:false with the load path KEPT; no command removes the path or empties the list", () => {
  const dis = section("**Disable (the rollback)", "**Residual risk");
  const cmds = bashBlocks(dis).join("\n");
  assert.match(cmds, /config set plugins\.entries\.basht-resume-guard\.enabled false/);
  assert.match(cmds, /config validate/);
  assert.ok(!/plugins\.load\.paths/.test(cmds), "no load-path change in the disable commands");
  for (const block of bashBlocks(doc)) {
    assert.ok(!/plugins\.load\.paths\s+'\[\]'/.test(block), "never empties plugins.load.paths");
    assert.ok(!/config unset plugins\.(entries\.basht-resume-guard|load)/.test(block));
  }
  assert.match(dis, /Never remove the path/);
  assert.match(section("## Rollback", "## Release gate"), /enabled false`, keeping the load path/);
});

test("BUG-4: no plugin config block is ever set (a standalone plugin file accepts none)", () => {
  for (const block of bashBlocks(doc)) assert.ok(!/basht-resume-guard\.config\b/.test(block) && !/"config"\s*:/.test(block), block.slice(0, 80));
  assert.match(doc, /Settings: \*\*none\.\*\*/);
});

test("BUG-6: the §11.2 block is the real gate script: no pasted plan text, the counting reads' exact params, valid node code", () => {
  const block = bashBlocks(section("### §11.2 idle command", "### §11.3"))[0];
  assert.ok(block, "a bash block");
  assert.ok(!/[؀-ۿ]/.test(block), "no Arabic plan text in the operator command");
  assert.ok(!/^\|/m.test(block), "no table rows");
  assert.match(block, /^command -v openclaw >\/dev\/null \|\| \{ echo "openclaw not on PATH"; echo NOT_IDLE_OR_UNKNOWN; exit 1; \}$/m);
  const js = /node -e '\n([\s\S]*)'\s*$/.exec(block.trim())?.[1];
  assert.ok(js, "a node -e script");
  assert.doesNotThrow(() => new vm.Script(js), "the script compiles");
  assert.ok(js.includes(`JSON.stringify(${JSON.stringify(SESSIONS_ACTIVE_PARAMS).replace(/"(\w+)":/g, "$1:")})`), "sessions.list params = the engine's counting read");
  assert.ok(js.includes(`JSON.stringify(${JSON.stringify(CRON_RUNNING_PARAMS).replace(/"(\w+)":/g, "$1:")})`), "cron.list params = the engine's counting read");
  for (const s of ['"approvals","pending","--json"', 'console.log(ok?"IDLE":"NOT_IDLE_OR_UNKNOWN")', "UNKNOWN_INPUTS", "inBlackout"]) assert.ok(js.includes(s), s);
});

test("N5: the enable merge script stops when `config get` fails (never 'no paths' + overwrite)", () => {
  const en = bashBlocks(section("**Enable (production config write", "Settings:"))[0];
  assert.match(en, /^if cur=\$\(openclaw config get plugins\.load\.paths --json 2>"\$err"\); then :$/m, "exit status checked");
  assert.match(en, /^else echo "config get failed: stop, nothing written"; cat "\$err"; rm -f "\$err"; exit 1; fi$/m, "any other failure aborts");
  assert.ok(!/config get[^\n]*2>\/dev\/null\)\s*$/m.test(en), "no swallowed failure");
});

test("N4: the bridge doc no longer says conflict covers an id already used here (that is already_sent)", () => {
  const bridge = fs.readFileSync(new URL("../docs/BASHT_APP_BRIDGE.md", import.meta.url), "utf8");
  assert.ok(!/conflict` \(409[^)]*already used here/.test(bridge));
  assert.match(bridge, /409 already_sent/);
});

test("NEW-3: the enable script treats the CLI's exact 'valid but unset' answer as no paths; any other failure aborts; a set list is merged", async () => {
  const { execFileSync, spawnSync } = await import("node:child_process");
  const os = await import("node:os"); const path = await import("node:path");
  const en = bashBlocks(section("**Enable (production config write", "Settings:"))[0];
  const UNSET = "Config path is valid but unset: plugins.load.paths. The runtime default applies until you set an authored value with openclaw config set plugins.load.paths <value>.";
  const runWith = (getBehaviour) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "b4-enable-"));
    const log = path.join(dir, "calls.log");
    // a stub `openclaw`: `config get` answers per scenario; every other call is only logged
    fs.writeFileSync(path.join(dir, "openclaw"), `#!/bin/bash\necho "$*" >> "${log}"\nif [ "$1 $2" = "config get" ]; then\n${getBehaviour}\nfi\nexit 0\n`, { mode: 0o755 });
    const r = spawnSync("bash", ["-c", en], { env: { PATH: `${dir}:${process.env.PATH}` }, encoding: "utf8" });
    const calls = fs.existsSync(log) ? fs.readFileSync(log, "utf8") : "";
    fs.rmSync(dir, { recursive: true, force: true });
    return { status: r.status, out: r.stdout + r.stderr, calls };
  };
  void execFileSync;
  // the REAL shape (integration ev4/s10-config-get-unset.txt): exit 1, the JSON error on STDOUT, nothing on stderr
  const UNSET_JSON = JSON.stringify({ ok: false, error: { type: "cli_error", message: UNSET } }, null, 2);
  const unset = runWith(`cat <<'JSON'\n${UNSET_JSON}\nJSON\nexit 1`);
  assert.equal(unset.status, 0, unset.out);
  assert.match(unset.calls, /config set plugins\.load\.paths \["\/app\/src\/plugins\/basht-resume-guard\.mjs"\] --strict-json/);
  // the same message on stderr (another CLI build) also counts
  const unsetErr = runWith(`echo '${UNSET}' >&2; exit 1`);
  assert.equal(unsetErr.status, 0, unsetErr.out);
  // any OTHER JSON error on stdout aborts
  const otherJson = runWith(`echo '${JSON.stringify({ ok: false, error: { type: "cli_error", message: "Gateway config could not be read" } })}'; exit 1`);
  assert.equal(otherJson.status, 1); assert.ok(!/config set/.test(otherJson.calls), "nothing written");
  const failing = runWith(`echo 'Error: gateway config could not be read' >&2; exit 1`);
  assert.equal(failing.status, 1); assert.match(failing.out, /config get failed: stop, nothing written/);
  assert.ok(!/config set/.test(failing.calls), "nothing written on a real failure");
  const set = runWith(`echo '["/data/other-plugin.mjs"]'; exit 0`);
  assert.equal(set.status, 0, set.out);
  assert.match(set.calls, /config set plugins\.load\.paths \["\/data\/other-plugin\.mjs","\/app\/src\/plugins\/basht-resume-guard\.mjs"\] --strict-json/, "merged, never overwritten");
});

test("item 11: the release doc no longer offers injectIdempotencyKey as an option", () => {
  assert.ok(!/Optional `injectIdempotencyKey`/.test(doc));
});

test("item 11: the bridge doc's API contract: a retry after a definite refusal goes through resend or a NEW id (/send same id = 409 already_sent)", () => {
  const bridge = fs.readFileSync(new URL("../docs/BASHT_APP_BRIDGE.md", import.meta.url), "utf8");
  const i = bridge.indexOf("**Retrying after a definite refusal (API contract).**");
  assert.ok(i > 0, "the contract paragraph");
  const para = bridge.slice(i, bridge.indexOf("\n\n", i));
  assert.match(para, /`\/send` with the same id answers `409 already_sent`/);
  assert.match(para, /POST \/threads\/:tid\/sends\/:clientMsgId\/resend` with the same id/);
  assert.match(para, /a NEW id/);
  for (const c of ["not_written", "too_large", "cold", "conflict", "archived", "engine_starting"]) assert.ok(para.includes(`\`${c}\``), c);
});

test("D-B4-11/12: the final enablement block merges both plugin paths, sets both entries, denies the agent admin tools; any failure writes nothing", async () => {
  const { spawnSync } = await import("node:child_process");
  const os = await import("node:os"); const path = await import("node:path");
  const block = bashBlocks(section("## Final enablement (W2)", null))[0];
  assert.ok(block, "a bash block");
  const REPO = new URL("..", import.meta.url).pathname.replace(/\/$/, "");
  const UNSET = (p) => JSON.stringify({ ok: false, error: { type: "cli_error", message: `Config path is valid but unset: ${p}. The runtime default applies until you set an authored value with openclaw config set ${p} <value>.` } }, null, 2);
  const runWith = (initial, { failGet = false } = {}) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "b4-final-"));
    const store = path.join(dir, "cfg.json"); const log = path.join(dir, "calls.log");
    fs.writeFileSync(store, JSON.stringify(initial));
    // a stateful stub `openclaw` with the real 2026.11.10 output shapes (unset: exit 1 + JSON error on stdout)
    fs.writeFileSync(path.join(dir, "openclaw"), `#!/usr/bin/env node
const fs = require("fs"); const a = process.argv.slice(2); fs.appendFileSync(${JSON.stringify(log)}, a.join(" ") + "\\n");
const cfg = JSON.parse(fs.readFileSync(${JSON.stringify(store)}, "utf8")); const save = () => fs.writeFileSync(${JSON.stringify(store)}, JSON.stringify(cfg));
const UNSET = ${UNSET.toString()};
if (a[0] === "config" && a[1] === "get") { if (${failGet}) { console.error("Error: gateway config could not be read"); process.exit(1); }
  if (!(a[2] in cfg)) { console.log(UNSET(a[2])); process.exit(1); } console.log(JSON.stringify(cfg[a[2]], null, 2)); process.exit(0); }
if (a[0] === "config" && a[1] === "set") { cfg[a[2]] = JSON.parse(a[3]); save(); console.log("Updated " + a[2] + "."); process.exit(0); }
if (a[0] === "config" && a[1] === "unset") { delete cfg[a[2]]; save(); process.exit(0); }
if (a[0] === "config" && a[1] === "validate") { console.log("Config valid"); process.exit(0); }
if (a[0] === "plugins" && a[1] === "list") { console.log("plugins"); process.exit(0); }
process.exit(2);`, { mode: 0o755 });
    const r = spawnSync("bash", ["-c", block], { env: { PATH: `${dir}:${process.env.PATH}`, BASHT_APP_DIR: REPO, OPENCLAW_STATE_DIR: path.join(dir, "state") }, encoding: "utf8" });
    const out = { status: r.status, out: r.stdout + r.stderr, calls: fs.existsSync(log) ? fs.readFileSync(log, "utf8") : "", cfg: JSON.parse(fs.readFileSync(store, "utf8")) };
    fs.rmSync(dir, { recursive: true, force: true });
    return out;
  };
  const fresh = runWith({});
  assert.equal(fresh.status, 0, fresh.out);
  assert.deepEqual(fresh.cfg["plugins.load.paths"], [`${REPO}/src/plugins/basht-resume-guard.mjs`, `${REPO}/src/plugins/basht-thread-tools.mjs`]);
  assert.deepEqual(fresh.cfg["plugins.entries.basht-resume-guard"], { enabled: true, hooks: { allowConversationAccess: true } });
  assert.deepEqual(fresh.cfg["plugins.entries.basht-thread-tools"], { enabled: true });
  assert.deepEqual(fresh.cfg["tools.deny"], ["gateway", "openclaw", "plugins"]);
  const merged = runWith({ "plugins.load.paths": ["/data/other.mjs", `${REPO}/src/plugins/basht-resume-guard.mjs`], "tools.deny": ["browser"] });
  assert.equal(merged.status, 0, merged.out);
  assert.deepEqual(merged.cfg["plugins.load.paths"], ["/data/other.mjs", `${REPO}/src/plugins/basht-resume-guard.mjs`, `${REPO}/src/plugins/basht-thread-tools.mjs`], "merged, never overwritten");
  assert.deepEqual(merged.cfg["tools.deny"], ["browser", "gateway", "openclaw", "plugins"]);
  const failing = runWith({}, { failGet: true });
  assert.equal(failing.status, 1); assert.match(failing.out, /config get failed: stop, nothing written/);
  assert.ok(!/config set/.test(failing.calls), "nothing written");
  const notArray = runWith({ "plugins.load.paths": { a: 1 } });
  assert.notEqual(notArray.status, 0); assert.ok(!/config set/.test(notArray.calls));
});
