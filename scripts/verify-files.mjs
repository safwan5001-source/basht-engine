#!/usr/bin/env node
// B7 (CONTRACT §5): READ-ONLY consistency check of the engine's document store against the API's index.
//   node scripts/verify-files.mjs [--state-dir DIR] [--quick] < expected.json
// stdin: JSON, either [{id, sha256, size}, …] or {"files":[…]} — the API's `basht_files` rows that should exist on the engine
// (state sent, not deleted). id = 32 lowercase hex (engine_id), sha256 = 64 lowercase hex, size = bytes.
// The store (ENG-1, src/files-store.js): <stateDir>/app-files/<id>.<ext> + <id>.meta.json {id, ext, size, sha256, …}.
// For every expected id and every id the engine holds, it compares: the original exists (a regular file, opened O_NOFOLLOW, one link),
// its real size and sha256 (hashed from the bytes; --quick: size only) against the expectation AND against the engine's own metadata.
// It writes NOTHING and repairs nothing. Output (stdout): one JSON summary {ok, checked, counts, missing, mismatched, corrupt, extra,
// unreadable} with file ids only (opaque hex; never names, paths or content).
// Exit: 0 everything matches; 1 differences found; 2 bad usage or bad input on stdin; 3 the store cannot be read at all.
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const ID_RE = /^[0-9a-f]{32}$/;
const SHA_RE = /^[0-9a-f]{64}$/;
const EXT_RE = /^(?:pdf|txt|md|csv|json|docx|xlsx|pptx|xls)$/;
const META_RE = /^([0-9a-f]{32})\.meta\.json$/;
const MAX_META = 1024 * 1024;

/** The expectation list from stdin text: {list} or {error}. */
export function parseExpected(text) {
  let j;
  try { j = JSON.parse(text); } catch { return { error: "stdin is not JSON" }; }
  const arr = Array.isArray(j) ? j : Array.isArray(j?.files) ? j.files : null;
  if (!arr) return { error: "expected a JSON array (or {files:[…]})" };
  const seen = new Set();
  for (const [i, e] of arr.entries()) {
    if (!e || typeof e !== "object" || !ID_RE.test(e.id ?? "") || !SHA_RE.test(e.sha256 ?? "") || !Number.isSafeInteger(e.size) || e.size < 0) return { error: `entry ${i} is not {id, sha256, size}` };
    if (seen.has(e.id)) return { error: `entry ${i}: duplicate id` };
    seen.add(e.id);
  }
  return { list: arr.map((e) => ({ id: e.id, sha256: e.sha256, size: e.size })) };
}

function readMeta(p) {
  let fd;
  try {
    fd = fs.openSync(p, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size > MAX_META) return null;
    const m = JSON.parse(fs.readFileSync(fd, "utf8"));
    return m && typeof m === "object" ? m : null;
  } catch { return null; } finally { if (fd !== undefined) { try { fs.closeSync(fd); } catch { /* closed */ } } }
}
/** {size, sha256|null} of a regular, singly-linked file opened O_NOFOLLOW, or {error}. */
function measure(p, { quick }) {
  let fd;
  try {
    fd = fs.openSync(p, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  } catch (e) { return { error: e?.code === "ENOENT" ? "missing" : "unreadable" }; }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.nlink !== 1) return { error: "unreadable" };
    if (quick) return { size: st.size, sha256: null };
    const h = crypto.createHash("sha256"), buf = Buffer.alloc(1 << 20);
    let pos = 0, n;
    while ((n = fs.readSync(fd, buf, 0, buf.length, pos)) > 0) { h.update(buf.subarray(0, n)); pos += n; }
    return { size: pos, sha256: h.digest("hex") };
  } catch { return { error: "unreadable" }; } finally { try { fs.closeSync(fd); } catch { /* closed */ } }
}

/** The comparison (pure read). Returns the summary; `unavailable: true` when app-files cannot be listed. */
export function verifyFiles({ stateDir, expected, quick = false }) {
  const dir = path.join(stateDir, "app-files");
  const out = { ok: false, checked: 0, counts: {}, missing: [], mismatched: [], corrupt: [], extra: [], unreadable: [], unavailable: false };
  let names;
  try {
    const st = fs.lstatSync(dir);
    if (!st.isDirectory()) throw new Error("not a dir");
    names = fs.readdirSync(dir);
  } catch (e) {
    if (e?.code === "ENOENT") names = []; // no document was ever sent: every expected id is missing
    else { out.unavailable = true; return out; }
  }
  const engine = new Map(); // id -> meta
  for (const n of names) {
    const m = META_RE.exec(n);
    if (!m) continue;
    const meta = readMeta(path.join(dir, n));
    engine.set(m[1], meta && meta.id === m[1] && EXT_RE.test(meta.ext ?? "") ? meta : null);
  }
  const want = new Map(expected.map((e) => [e.id, e]));
  for (const id of new Set([...want.keys(), ...engine.keys()])) {
    out.checked += 1;
    const exp = want.get(id), meta = engine.get(id);
    if (!exp) { out.extra.push(id); continue; }
    if (meta === undefined) { out.missing.push(id); continue; }
    if (meta === null) { out.unreadable.push(id); continue; }
    const real = measure(path.join(dir, `${id}.${meta.ext}`), { quick });
    if (real.error === "missing") { out.missing.push(id); continue; }
    if (real.error) { out.unreadable.push(id); continue; }
    const metaOk = meta.size === real.size && (quick || meta.sha256 === real.sha256);
    const expOk = exp.size === real.size && (quick || exp.sha256 === real.sha256);
    if (!metaOk) out.corrupt.push(id); // the bytes on disk are not what the engine recorded
    if (!expOk) out.mismatched.push(id); // the bytes are not what the API recorded
  }
  for (const k of ["missing", "mismatched", "corrupt", "extra", "unreadable"]) { out[k].sort(); out.counts[k] = out[k].length; }
  out.ok = Object.values(out.counts).every((v) => v === 0);
  return out;
}

async function main(argv) {
  let stateDir = process.env.OPENCLAW_STATE_DIR?.trim() || path.join(os.homedir(), ".openclaw"), quick = false;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--state-dir" && argv[i + 1]) stateDir = argv[++i];
    else if (argv[i] === "--quick") quick = true;
    else { process.stderr.write("usage: verify-files.mjs [--state-dir DIR] [--quick] < expected.json\n"); return 2; }
  }
  if (!path.isAbsolute(stateDir)) { process.stderr.write("verify-files: --state-dir must be absolute\n"); return 2; }
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  const parsed = parseExpected(Buffer.concat(chunks).toString("utf8"));
  if (parsed.error) { process.stderr.write(`verify-files: ${parsed.error}\n`); return 2; }
  const r = verifyFiles({ stateDir, expected: parsed.list, quick });
  process.stdout.write(`${JSON.stringify(r)}\n`);
  if (r.unavailable) return 3;
  return r.ok ? 0 : 1;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main(process.argv.slice(2)).then((code) => { process.exitCode = code; }, () => { process.exitCode = 3; });
}
