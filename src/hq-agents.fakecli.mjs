// A file-backed fake of the `openclaw config` / `openclaw agents list` CLI, for tests that need the config to survive a REAL process kill (src/hq-agents.test.mjs spawns a child).
// Not a test file itself (the *.test.mjs glob does not pick it up).
import { readFileSync, writeFileSync } from "node:fs";
const UNSET = (p) => ({ code: 1, output: JSON.stringify({ ok: false, error: { type: "cli_error", message: `Config path is valid but unset: ${p}. …` } }) });
export function fileClaw(cfgPath, { dieAfterMutations = 0, onDie = () => process.kill(process.pid, "SIGKILL") } = {}) {
  let n = 0; const load = () => { try { return JSON.parse(readFileSync(cfgPath, "utf8")); } catch { return {}; } }; const save = (c) => writeFileSync(cfgPath, JSON.stringify(c, null, 2));
  const get = (c, p) => p.split(".").reduce((x, k) => (x && typeof x === "object" && k in x ? x[k] : undefined), c);
  const run = async (args) => {
    const [a, b, p, v] = args; const c = load();
    if (a === "agents" && b === "list") { const ents = c.agents?.entries ?? {}; return { code: 0, output: JSON.stringify([{ id: "main", model: "default/model", isDefault: true }, ...Object.keys(ents).filter((k) => k !== "main").map((k) => ({ id: k, model: "default/model", isDefault: false }))]) }; }
    if (b === "get") { const x = get(c, p); return x === undefined ? UNSET(p) : { code: 0, output: JSON.stringify(x, null, 2) }; }
    if (b === "set" || b === "unset") {
      const ks = p.split("."); let o = c; for (const k of ks.slice(0, -1)) o = o[k] ??= {};
      if (b === "set") o[ks.at(-1)] = JSON.parse(v); else delete o[ks.at(-1)];
      save(c); n++; if (dieAfterMutations && n === dieAfterMutations) onDie(); return { code: 0, output: "" };      // applied, THEN killed: the way a real kill lands between two CLI calls
    }
    if (b === "validate") return { code: 0, output: "" };
    return { code: 2, output: "?" };
  };
  return { run };
}
