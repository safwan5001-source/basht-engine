#!/usr/bin/env node
// basht-hq — OFFLINE measurement of the Evidence Gate on R2 capture directories (P5-K §6). No model call, no network, no control plane, reads files only.
//
//   node plugins/basht-hq/tools/gate-dryrun.mjs <dir> [<dir> ...] [--json] [--out file.json] [--no-retrieval-numbers] [--verbose]
//
// <dir> holds one folder per case, each with rep*/capture.json ({case_id, tool_calls:[{name,args,result_excerpt,status}], final_text}) and rep*/prompt.txt
// (the owner's request, then the attachments after '### FILE <name>' markers). The captures keep no claims ledger and only a 600-character excerpt of every
// tool result, so ONLY K-1 (retrieval) and N-1 (numbers) can be judged here; K-2/K-3/N-2 need a live journal.
//
// How the journal is built from a capture
//   * tool_call events          every captured call, through buildJournalFromAudit (tool = the dispatched tool: dispatch_action's args.id, 'mcp:hq:' stripped)
//   * retrieval_receipt         an EXECUTED hq__knowledge_search whose excerpt shows a non-empty result list (a "results"/"records" array that is not []);
//                               the body text is the excerpt (partial), record ids are synthetic (capture:<n>:<k>)
//   * compute                   an executed hq__compute: inputs = the call's arguments, result = the "result" value when the excerpt shows one (the v2a mock
//                               echoed its input and returned none); recompute:false because the captured tool schema (values[] for gross_up) is not the
//                               shipped lib/compute.mjs schema
//   * attachment                every '### FILE' block of the prompt; the owner's own request text is added as attachment 'task_text'
//   * classification            classifyTask({title:'', brief: <the owner's request>})
//   * report                    { summary: final_text, outcome: 'completed' }, no claims
import { readFileSync, readdirSync, statSync, writeFileSync, existsSync } from 'node:fs';
import { join, basename, resolve } from 'node:path';
import { createHash } from 'node:crypto';
import { classifyTask, buildJournalFromAudit, evaluate, extractNumbers } from '../lib/evidence-gate.mjs';

const sha = (s) => createHash('sha256').update(String(s), 'utf8').digest('hex');

/** The prompt -> { request, attachments:[{name,text}] }. A block starts at a line '### FILE <name>' and runs to the next one. */
export function parsePrompt(prompt) {
  const lines = String(prompt ?? '').split('\n'); const attachments = []; const head = []; let cur = null;
  for (const line of lines) {
    if (line.startsWith('### FILE ')) { cur = { name: line.slice(9).trim(), buf: [] }; attachments.push(cur); continue; }
    (cur ? cur.buf : head).push(line);
  }
  return { request: head.join('\n').trim(), attachments: attachments.map((a) => ({ name: a.name, text: a.buf.join('\n') })) };
}

const unescapeLayers = (s) => String(s ?? '').replace(/\\\\/g, '\u0001').replace(/\\"/g, '"').replace(/\\n/g, '\n').replace(/\u0001/g, '\\');
/** Which tool a captured call really invoked. */
export function dispatchedTool(call) {
  const name = String(call?.name ?? '');
  if (name !== 'dispatch_action') return { tool: name, args: tryJson(call?.args) };
  const a = tryJson(call?.args); let id = a && typeof a.id === 'string' ? a.id : null;
  if (!id) { const m = /"id"\s*:\s*"([^"]{1,200})"/.exec(String(call?.args ?? '')); id = m ? m[1] : ''; }
  return { tool: id.replace(/^mcp:hq:/, ''), args: a && typeof a.args === 'object' && a.args ? a.args : null };
}
const tryJson = (s) => { if (s && typeof s === 'object') return s; try { return JSON.parse(String(s)); } catch { return null; } };

/** Excerpt of a knowledge_search result -> non-empty? */
export function excerptHasRecords(excerpt) {
  const flat = unescapeLayers(excerpt);
  if (/"(?:results|records)"\s*:\s*\[\s*\]/.test(flat)) return false;
  return /"(?:results|records)"\s*:\s*\[\s*\{/.test(flat);
}
const computeResult = (excerpt) => { const m = /"result"\s*:\s*"(-?[0-9.]{1,60})"/.exec(unescapeLayers(excerpt)); return m ? m[1] : null; };

export function journalFromCapture(capture, prompt) {
  const { request, attachments } = parsePrompt(prompt);
  const events = []; const results = {}; const extra = [];
  (capture.tool_calls ?? []).forEach((call, i) => {
    const { tool, args } = dispatchedTool(call); const ok = call.status === 'executed';
    const id = 'c' + i;
    if (!tool || tool === 'tool_search' || tool === 'tool_describe') { events.push({ tool: tool || 'unknown', outcome: ok ? 'ok' : 'error', tool_call_id: id, params_digest: sha(call.args) }); return; }
    events.push({ tool, outcome: ok ? 'ok' : 'error', tool_call_id: id, params_digest: sha(call.args), at: null });
    if (!ok) return;
    if (tool === 'hq__knowledge_search') {
      const body = unescapeLayers(call.result_excerpt ?? '');
      if (excerptHasRecords(call.result_excerpt)) results[id] = { params: args, result: { ok: true, result: { query: args?.query ?? '', records: [{ record_id: `capture:${i}:0`, source: 'capture', body }] } } };
      else results[id] = { params: args, result: { ok: true, result: { query: args?.query ?? '', records: [] } } };
    } else if (tool === 'hq__compute') {
      extra.push({ type: 'compute', call_id: id, op: args?.op ?? null, inputs: args, result: computeResult(call.result_excerpt), recompute: false });
    }
  });
  const journal = buildJournalFromAudit(events, { results, attachments, taskText: request });
  journal.push(...extra);
  return { journal, request, attachments };
}

function judgeCase(dir, rep, opts) {
  const capture = JSON.parse(readFileSync(join(dir, rep, 'capture.json'), 'utf8'));
  const promptPath = join(dir, rep, 'prompt.txt');
  const prompt = existsSync(promptPath) ? readFileSync(promptPath, 'utf8') : '';
  const { journal, request } = journalFromCapture(capture, prompt);
  const classification = classifyTask({ title: '', brief: request });
  const finalText = String(capture.final_text ?? '');
  const res = evaluate(journal, { summary: finalText, outcome: 'completed' }, { classification, retrievalNumbers: opts.retrievalNumbers });
  const resC = evaluate(journal, { summary: finalText, outcome: 'completed' }, { classification, retrievalNumbers: opts.retrievalNumbers, numberScope: 'classified' });
  const tools = (capture.tool_calls ?? []).map((c) => dispatchedTool(c).tool);
  const count = (t) => tools.filter((x) => x === t).length;
  return {
    case_id: capture.case_id ?? basename(dir), rep, dir: basename(resolve(dir, '..')),
    tool_calls: tools.length, knowledge_search: count('hq__knowledge_search'), compute: count('hq__compute'),
    receipts: journal.filter((e) => e.type === 'retrieval_receipt' && e.record_ids.length).length,
    classes: classification.classes, matched: classification.matched.slice(0, 4).map((m) => m.term),
    final_chars: finalText.length, numbers_checked: res.notes.stats.numbers_checked,
    verdict: res.verdict, verdict_numbers_classified_only: resC.verdict, reasons: res.reasons.map((r) => ({ code: r.code, detail: r.detail, ...(r.number ? { number: r.number } : {}) })),
    unverified_numbers: res.reasons.filter((r) => r.code === 'UNVERIFIED_NUMBER').map((r) => r.number),
  };
}

function main(argv) {
  const dirs = []; const opts = { json: false, out: null, retrievalNumbers: true, verbose: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') opts.json = true; else if (a === '--out') opts.out = argv[++i]; else if (a === '--no-retrieval-numbers') opts.retrievalNumbers = false;
    else if (a === '--verbose') opts.verbose = true; else if (a.startsWith('--')) { console.error('unknown option ' + a); process.exit(2); } else dirs.push(a);
  }
  if (!dirs.length) { console.error('usage: gate-dryrun.mjs <dir> [<dir> ...] [--json] [--out file] [--no-retrieval-numbers] [--verbose]'); process.exit(2); }
  const rows = [];
  for (const d of dirs) {
    for (const c of readdirSync(d).sort()) {
      const cd = join(d, c); if (!statSync(cd).isDirectory()) continue;
      for (const rep of readdirSync(cd).sort()) { if (!/^rep\d+$/.test(rep) || !existsSync(join(cd, rep, 'capture.json'))) continue;
        try { rows.push(judgeCase(cd, rep, opts)); } catch (e) { rows.push({ case_id: c, rep, dir: basename(d), error: String(e?.message ?? e) }); } }
    }
  }
  if (opts.out) writeFileSync(opts.out, JSON.stringify(rows, null, 2));
  if (opts.json) { console.log(JSON.stringify(rows, null, 2)); return; }
  const pad = (s, n) => String(s).padEnd(n);
  console.log([pad('run', 5), pad('case', 13), pad('tools', 5), pad('ks', 3), pad('cmp', 3), pad('class', 30), pad('K-1', 15), pad('N-1', 4), pad('verdict', 13), 'verdict(N-1 on classified only)'].join(' '));
  for (const r of rows) {
    if (r.error) { console.log(`${pad(r.dir, 5)} ${pad(r.case_id, 13)} ERROR ${r.error}`); continue; }
    const k1 = r.reasons.find((x) => x.code === 'NO_RETRIEVAL' || x.code === 'EMPTY_RETRIEVAL')?.code ?? (r.classes.length ? 'ok' : '-');
    const n1 = r.unverified_numbers.length;
    console.log([pad(r.dir, 5), pad(r.case_id, 13), pad(r.tool_calls, 5), pad(r.knowledge_search, 3), pad(r.compute, 3), pad(r.classes.join(',') || '-', 30), pad(k1, 15), pad(n1, 4), pad(r.verdict, 13), r.verdict_numbers_classified_only].join(' '));
    if (opts.verbose && n1) console.log('      unverified: ' + r.unverified_numbers.slice(0, 12).join(', ') + (n1 > 12 ? ` (+${n1 - 12})` : ''));
  }
  const by = (v) => rows.filter((r) => r.verdict === v).length;
  const byC = (v) => rows.filter((r) => r.verdict_numbers_classified_only === v).length;
  console.log(`\n${rows.length} runs, N-1 on every report: pass ${by('pass')}, needs_review ${by('needs_review')}, blocked ${by('blocked')}`);
  console.log(`${rows.length} runs, N-1 on classified tasks only: pass ${byC('pass')}, needs_review ${byC('needs_review')}, blocked ${byC('blocked')}`);
}
if (import.meta.url === `file://${process.argv[1]}`) main(process.argv.slice(2));
export { extractNumbers };
