#!/usr/bin/env node
// D-B4-9 condition 1: derive (or check) the resume guard's Daftra READ allowlist from a catalog dump.
//
//   node scripts/daftra-read-allowlist.mjs derive <catalog-dump.json> [--date YYYY-MM-DD]   prints the allowlist JSON
//   node scripts/daftra-read-allowlist.mjs check  <catalog-dump.json>                       exit 1 when the committed file differs
//   node scripts/daftra-read-allowlist.mjs check                                             invariants of the committed file only
//
// The dump is `{ capturedAt, source, tools: [{name, description}], metaTools?: [...] }`: names and descriptions only, taken from the
// Daftra MCP with daftra_search_tools (read-only; execute_tools is never called). It is NOT committed (it describes one account's
// catalog); the committed file is src/plugins/daftra-read-allowlist.json.
//
// Rule (both the name AND the description must say "no side effect"; anything else is not a read):
//   1. the name is a read verb form: daftra_get_*, daftra_list_*, daftra_search_*, daftra_find_*, or a report run
//      (daftra_run_*report*, daftra_run_saved_report, daftra_run_global_report, daftra_run_report_definition);
//      plus the EXPLICIT_READS below, each of which says "read-only" (or asks a yes/no question) in its own description;
//   2. no write word anywhere in the name (create, update, delete, send, email, post, approve, convert, pay, sync, generate,
//      export, …): a read verb in front does not make "get_or_create_x" a read;
//   3. the description has no side-effect phrase (sends a real email, creates/records/changes/generates…, "even though it is a GET",
//      cannot be undone/taken back, …).
// The guard then treats an execute_tools inner call as a read ONLY when its exact lowercased name is in the file. Everything else
// (unknown, new, misspelled, any of the excluded tools, daftra_report_gap) is sensitive.
import fs from "node:fs";

export const ALLOWLIST_PATH = new URL("../src/plugins/daftra-read-allowlist.json", import.meta.url);
const READ_NAME = /^daftra_(?:(?:get|list|search|find)_[a-z0-9_]+|run_[a-z0-9_]*report[a-z0-9_]*|run_saved_report|run_global_report|run_report_definition)$/;
export const EXPLICIT_READS = Object.freeze({
  daftra_check_client_membership_access: /read-only/i,
  daftra_check_payrun_pending_cashouts: /read-only/i,
  daftra_can_product_be_deleted: /^Ask whether/,
});
// The read-only meta tools of the Daftra MCP. They are top-level tools too, but a model may name them inside execute_tools.
export const META_READS = Object.freeze(["daftra_capabilities", "daftra_list_modules", "daftra_my_connection", "daftra_search_tools", "daftra_whoami"]);
// Write VERBS that must not appear anywhere after the read verb ("get_or_create_x", "list_and_delete_x"). Nouns that are also
// verbs (record, email, request, payment, transfer, import, post, issue) are allowed there: "get_email_log" reads an email log.
export const WRITE_WORD = /(?:^|_)(?:or|and|then|create|update|edit|modify|delete|remove|void|cancel|send|approve|unapprove|reject|convert|assign|close|reopen|archive|restore|submit|sync|generate|regenerate|export|download|upload|reset|toggle|activate|deactivate|finalize|deposit|distribute|reconcile|renew|terminate|grant|dismiss|undo|rerun|save|switch|confirm|deliver|mark|apply|run_and|check_in|checkin|clock|punch)(?:_|$)/;
const SIDE_EFFECT = /\b(?:sends?\b|sent to|e-?mails? (?:it|the|a|them)|THIS (?:SENDS|CREATES|CHANGES|FILES)|even though it is a GET|creates? (?:a|an|the|real)\b|raises? (?:a|an|the)\b|records? (?:a|an|the|money|the person)|changes? (?:the|a|an|every|recorded)\b|generates?\b|regenerates?\b|cannot be (?:undone|taken back|recalled)|permanently|posts? (?:a|an|the|it)\b|writes? (?:a|an|the)\b|files? (?:an?|the) )(?![a-z])/i;

/** Why a catalog entry is (not) a read: null when it is a read, else the reason. */
export function notReadBecause({ name, description }) {
  if (typeof name !== "string" || name !== name.toLowerCase() || !/^[a-z0-9_]+$/.test(name)) return "name not canonical";
  const explicit = EXPLICIT_READS[name];
  if (!READ_NAME.test(name) && !explicit) return "name is not a read verb form";
  if (!explicit && WRITE_WORD.test(name.replace(/^daftra_(?:get|list|search|find|run)_/, ""))) return "write word in the name";
  if (typeof description !== "string" || !description.trim()) return "no description";
  if (explicit && !explicit.test(description)) return "explicit read whose description no longer says so";
  if (SIDE_EFFECT.test(description)) return "side-effect phrase in the description";
  return null;
}

export function deriveAllowlist(dump, date = dump.capturedAt) {
  const tools = Array.isArray(dump?.tools) ? dump.tools : [];
  const names = new Set();
  const excluded = [];
  for (const t of tools) { const why = notReadBecause(t); if (why === null) names.add(t.name); else if (READ_NAME.test(t.name ?? "")) excluded.push({ name: t.name, why }); }
  for (const m of META_READS) names.add(m);
  return {
    file: { "//": "D-B4-9 condition 1. Generated by scripts/daftra-read-allowlist.mjs from a Daftra MCP catalog dump. Do not edit by hand: re-derive.",
      date, source: String(dump?.source ?? "unknown"), catalogTools: tools.length, rule: "scripts/daftra-read-allowlist.mjs (read verb name AND no side effect in the description; meta reads; daftra_report_gap is a write)",
      count: names.size, names: [...names].sort() },
    excluded,
  };
}

/** Invariants of a committed file, whatever dump it came from. Returns the list of problems (empty = ok). */
export function checkFile(file) {
  const p = [];
  if (!file || !Array.isArray(file.names)) return ["names missing"];
  const sorted = [...file.names].sort();
  if (JSON.stringify(sorted) !== JSON.stringify(file.names)) p.push("names not sorted");
  if (new Set(file.names).size !== file.names.length) p.push("duplicate names");
  if (file.count !== file.names.length) p.push("count mismatch");
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(file.date))) p.push("date missing");
  for (const n of file.names) {
    if (n === "daftra_report_gap" || n === "execute_tools") { p.push(`${n} is never a read`); continue; }
    if (META_READS.includes(n)) continue;
    if (!READ_NAME.test(n) && !EXPLICIT_READS[n]) p.push(`${n}: not a read verb form`);
    else if (!EXPLICIT_READS[n] && WRITE_WORD.test(n.replace(/^daftra_(?:get|list|search|find|run)_/, ""))) p.push(`${n}: write word`);
  }
  return p;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const [cmd, dumpPath, ...rest] = process.argv.slice(2);
  const date = rest[0] === "--date" ? rest[1] : undefined;
  if (cmd === "derive" && dumpPath) {
    const { file, excluded } = deriveAllowlist(JSON.parse(fs.readFileSync(dumpPath, "utf8")), date);
    process.stdout.write(`${JSON.stringify(file, null, 1)}\n`);
    for (const e of excluded) process.stderr.write(`excluded ${e.name}: ${e.why}\n`);
  } else if (cmd === "check") {
    const committed = JSON.parse(fs.readFileSync(ALLOWLIST_PATH, "utf8"));
    const problems = checkFile(committed);
    if (dumpPath) {
      const { file } = deriveAllowlist(JSON.parse(fs.readFileSync(dumpPath, "utf8")), committed.date);
      if (JSON.stringify(file.names) !== JSON.stringify(committed.names)) {
        const a = new Set(committed.names), b = new Set(file.names);
        problems.push(`differs from the dump: +${[...b].filter((n) => !a.has(n)).join(",")} -${[...a].filter((n) => !b.has(n)).join(",")}`);
      }
    }
    if (problems.length) { console.error(problems.join("\n")); process.exit(1); }
    console.log(`ok: ${committed.count} names, ${committed.date}`);
  } else { console.error("usage: derive <dump> [--date D] | check [<dump>]"); process.exit(2); }
}
