#!/usr/bin/env node
// BASHT × Daftra command line. Every command prints ONE JSON document on stdout.
// Errors print {"ok":false,"error":...} on stderr and exit 1. Secrets are never printed.
//
//   READ    capabilities | list <entity> | get <entity> <id> | report <name> | statement <client-id> | reconcile-payments <client-id>
//           access-report [entity|report|entity:<name>|report:<name>]   (one minimal GET per endpoint, classified; read-only)
//   FILES   pdf <invoice-id> [file.pdf] | export <entity> | export-report <name> | export-statement <client-id>
//   WRITE   propose <type> | duplicate <source> <id> | show <proposal-id> | execute <proposal-id> | resolve <proposal-id>
//           (propose/show are read-only; execute needs DAFTRA_WRITES_ENABLED=1 AND the exact approval phrase)
import { readFile } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import { basename, join, resolve } from 'node:path';
import { ENTITIES, REPORTS, UNSUPPORTED_READS } from './daftra-entities.mjs';
import { listPage, fetchAllRecords, getOneDetailed, getReport, isPartialReport, downloadInvoicePdf, DaftraError } from './daftra-readonly.mjs';
import { accessReport } from './daftra-access-report.mjs';
import { redactRecord, pickColumns } from './daftra-normalize.mjs';
import { exportDaftraRecords, exportReport } from './daftra-export.mjs';
import { exportData, FORMATS } from './daftra-exports.mjs';
import { safeOutputPath, ensureExportsDir, exportsDir } from './daftra-paths.mjs';
import { clientStatement } from './daftra-statements.mjs';
import { reconcileClientPayments } from './daftra-reconcile.mjs';
import { ACTION_TYPES } from './daftra-finance-preflight.mjs';
import { createProposal } from './daftra-proposal.mjs';
import { proposeDuplicate, DUP_SOURCES } from './daftra-duplicate.mjs';
import { executeProposal, resolveProposal, WriteRefused, assertDirectExecuteAllowed } from './daftra-write.mjs';
import { loadProposal } from './daftra-ledger.mjs';
import { publicProposal } from './daftra-public.mjs';
import { callBroker, BrokerRefused } from './daftra-broker-client.mjs';
import { callBrokerService, createBrokerFetcher, downloadInvoicePdfViaBroker } from './daftra-broker-service-client.mjs';
import { renderCliResult, formatFailure, LANGS, VIEWS } from './daftra-format.mjs';
import { renderWhatsAppCliResult, formatWhatsAppFailure } from './daftra-format-whatsapp.mjs';

// ---- argument parsing: positionals + --flag value (repeatable --query k=v / --param k=v) -------
export function parseArgs(argv) {
  const positional = []; const flags = {}; const query = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) { positional.push(a); continue; }
    const key = a.slice(2);
    if (key === 'all') { flags.all = true; continue; }
    const value = argv[++i];
    if (value === undefined) throw Error('Missing value for --' + key);
    if (key === 'query' || key === 'param') {
      const eq = value.indexOf('=');
      if (eq < 1) throw Error('--' + key + ' expects name=value');
      query[value.slice(0, eq)] = value.slice(eq + 1);
    } else flags[key] = value;
  }
  return { positional, flags, query };
}

async function readInput(flags) {
  if (flags.input !== undefined) return JSON.parse(flags.input);
  if (flags['input-file']) return JSON.parse(await readFile(resolve(flags['input-file']), 'utf8'));
  throw Error('Provide --input \'{"..."}\' or --input-file path.json');
}

const columnsOf = (flags) => flags.columns && flags.columns !== '-' ? flags.columns.split(',').map((c) => c.trim()) : undefined;

// Commands that need the operator secret / write key. With DAFTRA_BROKER_SOCKET set they are ONLY ever forwarded
// to the privileged broker (a different OS user) and never run in this process, even if secrets are in the env.
const BROKERED = new Set(['propose', 'duplicate', 'show', 'execute', 'resolve']);

async function forwardToBroker(command, a1, a2, flags, env) {
  const actor = flags.actor || 'unknown';
  const socket = env.DAFTRA_BROKER_SOCKET;
  try {
    if (command === 'propose') {
      if (!a1) throw Error('Usage: propose <' + Object.keys(ACTION_TYPES).join('|') + '> --input \'{...}\' [--actor name]');
      return await callBroker(socket, { cmd: 'propose', type: a1, input: await readInput(flags), actor });
    }
    if (command === 'duplicate') {
      if (!a1 || !a2) throw Error('Usage: duplicate <invoices|estimates|purchase_invoices> <document-id> --input \'{"date":"YYYY-MM-DD",...overrides}\'');
      return await callBroker(socket, { cmd: 'propose_duplicate', source: a1, docId: a2, overrides: await readInput(flags), actor });
    }
    if (command === 'show') {
      if (!a1) throw Error('Usage: show <proposal-id>');
      return await callBroker(socket, { cmd: 'show', id: a1 });
    }
    if (command === 'execute') {
      if (!a1 || flags.phrase === undefined) throw Error('Usage: execute <proposal-id> --phrase "APPROVE ..." [--actor name]');
      return await callBroker(socket, { cmd: 'execute', id: a1, phrase: flags.phrase, actor });
    }
    if (!a1 || !['true', 'false'].includes(flags.created) || !flags.code) throw Error('Usage: resolve <proposal-id> --created true|false --code <code> [--record-id N]');
    const msg = { cmd: 'resolve', id: a1, created: flags.created === 'true', code: flags.code, actor };
    if (flags['record-id'] !== undefined) msg.recordId = flags['record-id'];
    return await callBroker(socket, msg);
  } catch (e) {
    if (e instanceof BrokerRefused) throw new WriteRefused(e.code, e.message);
    throw e;
  }
}

// SERVICE MODE (separate Railway service broker). The agent can propose / duplicate / show / status. It can NOT approve:
// execute and resolve do not exist for it, because approval happens in the operator console on another device.
async function forwardToService(command, a1, a2, flags, env) {
  const actor = flags.actor || 'unknown';
  const call = (cmd, body) => callBrokerService({ url: env.DAFTRA_BROKER_URL, token: env.DAFTRA_BROKER_TOKEN, cmd, body, env });
  try {
    if (command === 'execute' || command === 'resolve') throw new WriteRefused('AGENT_CANNOT_APPROVE', 'Approval is performed by the operator in the approval console (separate device); there is no agent execute/resolve. Ask the operator to open the console and poll `status <proposal-id>`.');
    if (command === 'propose') {
      if (!a1) throw Error('Usage: propose <' + Object.keys(ACTION_TYPES).join('|') + '> --input \'{...}\' [--actor name]');
      return await call('propose', { type: a1, input: await readInput(flags), actor });
    }
    if (command === 'duplicate') {
      if (!a1 || !a2) throw Error('Usage: duplicate <invoices|estimates|purchase_invoices> <document-id> --input \'{"date":"YYYY-MM-DD",...overrides}\'');
      return await call('propose_duplicate', { source: a1, docId: a2, overrides: await readInput(flags), actor });
    }
    if (!a1) throw Error('Usage: ' + command + ' <proposal-id>');
    return await call(command, { id: a1 });
  } catch (e) {
    if (e instanceof BrokerRefused) throw new WriteRefused(e.code, e.message);
    throw e;
  }
}
const SERVICE_COMMANDS = new Set(['propose', 'duplicate', 'show', 'status', 'execute', 'resolve']);
// Reads in service mode: the agent holds NO Daftra credential (Daftra roles are per entity, not per method, so a key that can
// read can also write). Every GET goes through the broker's /v1/get; a real key that happens to be in the env is never used.
const READ_COMMANDS = new Set(['list', 'get', 'report', 'access-report', 'statement', 'reconcile-payments', 'pdf', 'export', 'export-report', 'export-statement']);
const KEYLESS_PLACEHOLDER = 'keyless-service-mode-no-credential';
const DAFTRA_CREDENTIAL_ENV = ['DAFTRA_API_KEY', 'DAFTRA_API_KEY_FILE', 'DAFTRA_WRITE_API_KEY', 'DAFTRA_WRITE_API_KEY_FILE'];
const OPERATOR_ONLY_ENV = ['DAFTRA_APPROVAL_SECRET', 'DAFTRA_APPROVAL_SECRET_FILE', 'DAFTRA_WRITE_API_KEY', 'DAFTRA_WRITE_API_KEY_FILE', 'DAFTRA_WRITES_ENABLED',
  'OPERATOR_PASSWORD', 'OPERATOR_TOTP_SEED', 'BROKER_AGENT_TOKEN', 'BROKER_AGENT_TOKEN_PREVIOUS', 'BROKER_STATE_DIR', 'RAILWAY_API_TOKEN', 'RAILWAY_TOKEN'];

// `--render ar|en [--view summary|detail]` turns a read result into chat-ready Markdown (daftra-format.mjs).
// `--render whatsapp [--lang ar|en] [--view summary|detail]` does the same for a WhatsApp reply (daftra-format-whatsapp.mjs: *bold*, no tables,
// last 5 records). Presentation only: the data is fetched exactly as without the flag, nothing is ever sent from here, and no
// write/approval command accepts it.
const RENDERABLE = new Set(['list', 'get', 'report', 'statement']);
export function renderOptions(argv) {
  const { positional, flags } = parseArgs(argv);
  if (flags.render === undefined && flags.view === undefined && flags.lang === undefined) return null;
  const whatsapp = flags.render === 'whatsapp';
  if (!whatsapp && !LANGS.includes(flags.render)) throw Error('--render must be one of: ' + [...LANGS, 'whatsapp'].join(', '));
  if (flags.lang !== undefined && !whatsapp) throw Error('--lang is only valid with --render whatsapp (use --render ar|en otherwise)');
  if (whatsapp && flags.lang !== undefined && !LANGS.includes(flags.lang)) throw Error('--lang must be one of: ' + LANGS.join(', '));
  if (flags.view !== undefined && !VIEWS.includes(flags.view)) throw Error('--view must be one of: ' + VIEWS.join(', '));
  if (!RENDERABLE.has(positional[0])) throw Error('--render supports only: ' + [...RENDERABLE].join(', '));
  return whatsapp ? { channel: 'whatsapp', lang: flags.lang ?? 'ar', view: flags.view ?? 'summary' } : { lang: flags.render, view: flags.view ?? 'summary' };
}

export async function run(argv, options = {}) {
  const render = renderOptions(argv);
  const result = await runCommand(argv, options);
  if (!render) return result;
  const { positional } = parseArgs(argv);
  return (render.channel === 'whatsapp' ? renderWhatsAppCliResult : renderCliResult)(positional[0], positional[1], result, render);
}

async function runCommand(argv, { env = process.env, fetcher = fetch, sleep, brokerFetcher = fetch } = {}) {
  const { positional, flags, query } = parseArgs(argv);
  const [command, a1, a2] = positional;
  const actor = flags.actor || 'unknown';
  const serviceMode = Boolean(env.DAFTRA_BROKER_URL || env.DAFTRA_BROKER_TOKEN);
  // Exactly one of the two service-mode variables is a misconfiguration: FAIL CLOSED for every command. Never fall back to
  // talking to Daftra directly with a key that happens to be in the environment.
  if (serviceMode && !(env.DAFTRA_BROKER_URL && env.DAFTRA_BROKER_TOKEN))
    throw Error('Incomplete service-mode configuration: set BOTH DAFTRA_BROKER_URL and DAFTRA_BROKER_TOKEN (or neither, for single-process mode). Refusing to continue.');
  let serviceReadTarget = null;
  if (serviceMode && env.DAFTRA_BROKER_SOCKET) throw Error('Set only one of DAFTRA_BROKER_SOCKET (local broker) and DAFTRA_BROKER_URL (separate service)');
  if (serviceMode && SERVICE_COMMANDS.has(command)) {
    if (!env.DAFTRA_BROKER_URL || !env.DAFTRA_BROKER_TOKEN) throw Error('Service mode needs both DAFTRA_BROKER_URL and DAFTRA_BROKER_TOKEN');
    return forwardToService(command, a1, a2, flags, env);
  }
  if (serviceMode && READ_COMMANDS.has(command)) {
    if (!env.DAFTRA_BROKER_URL || !env.DAFTRA_BROKER_TOKEN) throw Error('Service mode needs both DAFTRA_BROKER_URL and DAFTRA_BROKER_TOKEN');
    serviceReadTarget = { url: env.DAFTRA_BROKER_URL, token: env.DAFTRA_BROKER_TOKEN, env, fetcher: brokerFetcher };
    fetcher = createBrokerFetcher({ url: env.DAFTRA_BROKER_URL, token: env.DAFTRA_BROKER_TOKEN, env, fetcher: brokerFetcher });
    env = { ...env, DAFTRA_API_KEY: KEYLESS_PLACEHOLDER };            // a real key in the env is NEVER used by the agent
  }
  if (!serviceMode && command === 'status') throw Error('status is only available in service mode (DAFTRA_BROKER_URL); use show');
  if (env.DAFTRA_BROKER_SOCKET && BROKERED.has(command)) return forwardToBroker(command, a1, a2, flags, env);
  switch (command) {
    case 'capabilities':
      return {
        ok: true,
        read: Object.keys(ENTITIES), reports: Object.keys(REPORTS), formats: FORMATS,
        not_available_in_daftra_api: UNSUPPORTED_READS,
        writes: Object.keys(ACTION_TYPES),
        writes_enabled: serviceMode ? false : env.DAFTRA_WRITES_ENABLED === '1',
        broker_mode: serviceMode ? 'service' : Boolean(env.DAFTRA_BROKER_SOCKET),
        writes_note: serviceMode ? 'writes are controlled by the broker service and approved by the operator in its console; the agent cannot execute' : undefined,
        daftra_credentials_on_agent: serviceMode ? DAFTRA_CREDENTIAL_ENV.some((k) => env[k]) : undefined,
        reads_via_broker: serviceMode ? true : undefined,
        env_warnings: serviceMode ? [
          ...DAFTRA_CREDENTIAL_ENV.filter((k) => env[k]).map((k) => k + ' is present in the agent environment. Daftra API-key roles are per ENTITY, not per method: any key that can read can also write, so the agent must hold NO Daftra credential (reads go through the broker; the key is ignored by this CLI but remains a bypass for any other process).'),
          ...OPERATOR_ONLY_ENV.filter((k) => env[k] && !DAFTRA_CREDENTIAL_ENV.includes(k)).map((k) => k + ' is present in the agent environment: operator/broker secrets must only be held by the broker service'),
        ] : [
          ...(env.DAFTRA_BROKER_SOCKET ? ['DAFTRA_APPROVAL_SECRET', 'DAFTRA_APPROVAL_SECRET_FILE', 'DAFTRA_WRITE_API_KEY', 'DAFTRA_WRITE_API_KEY_FILE'].filter((k) => env[k]).map((k) => k + ' is present in the agent environment: operator secrets must only be held by the broker') : []),
          // Not service mode: a Daftra key in this environment is the credential this process (and anything else running here) uses directly.
          ...DAFTRA_CREDENTIAL_ENV.filter((k) => env[k] && !(env.DAFTRA_BROKER_SOCKET && k.startsWith('DAFTRA_WRITE_API_KEY'))).map((k) => k + ' is present: single-process mode — this key can also WRITE (Daftra API-key roles are per entity, not per method). Production should use the separate broker service (DAFTRA_BROKER_URL) with NO Daftra key on the agent.'),
        ],
        official_pdf: 'invoices only (invoice_pdf_url); every other PDF is a generated, non-official summary',
        duplicate_sources: Object.keys(DUP_SOURCES),
        not_implemented: ['edit/delete/cancel/refund of invoices, estimates, purchase invoices, expenses or payments', 'delete of any record (products, categories, clients, suppliers)', 'e-invoice (ZATCA) submission', 'delete/deactivate/suspend or bulk operations on customers and suppliers', 'customer/supplier portal passwords, notifications, opening balances, custom fields', 'stock/inventory changes (opening stock, store, tracking)', 'product bundles', 'product import/export and any bulk product operation (DEFERRED by the owner)', 'supplier statements'],
      };
    case 'list': {
      if (!a1) throw Error('Usage: list <entity> [--query k=v]... [--all] [--columns a,b]');
      const columns = columnsOf(flags);
      if (flags.all) {
        const r = await fetchAllRecords(a1, { query, pageSize: Number(flags['page-size'] || 100), sleep }, env, fetcher);
        const rows = r.records.map(redactRecord);
        return { ok: true, entity: a1, complete: true, count: r.count, total: r.total, pages: r.pages, records: columns ? pickColumns(rows, columns) : rows };
      }
      const page = await listPage(a1, ENTITIES[a1]?.unpaginated ? { ...query } : { limit: 20, ...query }, env, fetcher, { sleep });
      const rows = page.records.map(redactRecord);
      return { ok: true, entity: a1, complete: page.complete, count: page.count, total: page.total, warning: page.warning, records: columns ? pickColumns(rows, columns) : rows };
    }
    case 'get': {
      if (!a1 || !a2) throw Error('Usage: get <entity> <id>');
      const got = await getOneDetailed(a1, a2, env, fetcher, { sleep });
      return { ok: true, entity: a1, record: redactRecord(got.record), source: got.source, ...(got.note ? { note: got.note } : {}) };
    }
    case 'report': {
      if (!a1) throw Error('Usage: report <name> [--param k=v]...');
      const payload = redactRecord(await getReport(a1, query, env, fetcher, { sleep }));
      return { ok: true, report: a1, complete: !isPartialReport(a1, query), official: false, payload };
    }
    case 'access-report': {
      return { ok: true, ...(await accessReport(env, fetcher, { sleep, only: a1 })) };
    }
    case 'statement': {
      if (!a1 || !flags.from || !flags.to) throw Error('Usage: statement <client-id> --from YYYY-MM-DD --to YYYY-MM-DD');
      return { ok: true, ...(await clientStatement({ clientId: a1, from: flags.from, to: flags.to }, env, fetcher, { sleep })) };
    }
    case 'reconcile-payments': {
      if (!a1 || !flags.from || !flags.to) throw Error('Usage: reconcile-payments <client-id> --from YYYY-MM-DD --to YYYY-MM-DD');
      return { ok: true, ...(await reconcileClientPayments({ clientId: a1, from: flags.from, to: flags.to }, env, fetcher, { sleep })) };
    }
    case 'pdf': {
      // `pdf <invoice-id>` saves invoice-<id>-<random>.pdf in the private exports dir and returns the login-protected `download_path`.
      // An explicit <file.pdf> still works for local use, but then no download path is issued.
      if (!a1 || !/^[0-9]{1,15}$/.test(String(a1))) throw Error('Usage: pdf <invoice-id> [file.pdf]');
      await ensureExportsDir(env);
      const token = a2 ? null : randomBytes(16).toString('hex');
      const outPath = safeOutputPath(a2 ?? join(exportsDir(env), 'invoice-' + a1 + '-' + token + '.pdf'), 'pdf', env);
      const got = serviceReadTarget
        ? await downloadInvoicePdfViaBroker({ id: a1, outPath, ...serviceReadTarget })
        : await downloadInvoicePdf(a1, outPath, env, fetcher);
      return { ok: true, ...got, official: true, ...(token ? { download_path: '/setup/exports/' + basename(outPath) } : {}) };
    }
    case 'export': {
      if (!a1 || !flags.format || !flags.out) throw Error('Usage: export <entity> --format csv|json|xlsx|docx|pdf --out <file> [--columns a,b] [--query k=v]...');
      return { ok: true, ...(await exportDaftraRecords({ entity: a1, columns: columnsOf(flags), format: flags.format, output: flags.out, query, pageSize: Number(flags['page-size'] || 100) }, env, fetcher, { sleep })) };
    }
    case 'export-report': {
      if (!a1 || !flags.format || !flags.out) throw Error('Usage: export-report <name> --format ... --out <file> [--param k=v]...');
      return { ok: true, ...(await exportReport(a1, query, flags.format, flags.out, env, fetcher, { sleep })) };
    }
    case 'export-statement': {
      if (!a1 || !flags.from || !flags.to || !flags.format || !flags.out) throw Error('Usage: export-statement <client-id> --from --to --format ... --out <file>');
      await ensureExportsDir(env);
      const path = safeOutputPath(flags.out, flags.format, env);
      const s = await clientStatement({ clientId: a1, from: flags.from, to: flags.to }, env, fetcher, { sleep });
      const cols = ['date', 'kind', 'reference', 'debit', 'credit', 'balance'];
      return { ok: true, reconciles: s.reconciles, warnings: s.warnings, ...(await exportData(flags.format, s.rows, cols, {
        source: 'Daftra API', entity: 'client_statement', client_id: s.client_id, from: s.from, to: s.to, totals: s.totals, reconciles: s.reconciles,
        record_count: s.rows.length, exported_at: new Date().toISOString(), complete: true, official: false, warnings: s.warnings,
      }, path, { env, numericColumns: ['debit', 'credit', 'balance'], title: 'Client statement ' + s.client_id })) };
    }
    case 'propose': {
      if (!a1) throw Error('Usage: propose <' + Object.keys(ACTION_TYPES).join('|') + '> --input \'{...}\' [--actor name]');
      return publicProposal(await createProposal(a1, await readInput(flags), { env, fetcher, actor }));
    }
    case 'duplicate': {
      if (!a1 || !a2) throw Error('Usage: duplicate <invoices|estimates|purchase_invoices> <document-id> --input \'{"date":"YYYY-MM-DD",...overrides}\'');
      return publicProposal(await proposeDuplicate({ source: a1, id: a2, overrides: await readInput(flags) }, { env, fetcher, actor }));
    }
    case 'show': {
      if (!a1) throw Error('Usage: show <proposal-id>');
      return publicProposal(await loadProposal(a1, env));
    }
    case 'execute': {
      if (!a1 || flags.phrase === undefined) throw Error('Usage: execute <proposal-id> --phrase "APPROVE ..." [--actor name]');
      assertDirectExecuteAllowed(env);                            // HQ guards execution: only the broker console may execute
      return await executeProposal({ id: a1, phrase: flags.phrase, actor }, { env, fetcher });
    }
    case 'resolve': {
      if (!a1 || !['true', 'false'].includes(flags.created) || !flags.code) throw Error('Usage: resolve <proposal-id> --created true|false --code <code from daftra-approve.mjs resolve> [--record-id N]');
      return await resolveProposal({ id: a1, created: flags.created === 'true', recordId: flags['record-id'], code: flags.code, actor }, { env });
    }
    default:
      throw Error('Unknown command. Run: capabilities');
  }
}

if (process.argv[1] && import.meta.url === new URL('file://' + resolve(process.argv[1])).href) {
  try {
    console.log(JSON.stringify(await run(process.argv.slice(2)), (k, v) => (typeof v === 'bigint' ? v.toString() : v)));
  } catch (error) {
    const body = { ok: false, error: error.message };
    if (error instanceof WriteRefused) body.refused = error.code;
    // Daftra read failures say WHAT kind of failure it was (validation / forbidden / report_not_exposed / transient ...) and who can fix it.
    if (error instanceof DaftraError && error.category) {
      body.status = error.status; body.category = error.category; body.hint = error.hint;
      if (error.owner_action) body.owner_action = error.owner_action;
      if (error.validationErrors) body.validation_errors = error.validationErrors;
    }
    // With --render the failure also carries a ready-to-relay message saying what happened (never raw JSON for the user).
    try { const r = renderOptions(process.argv.slice(2)); if (r) body.markdown = (r.channel === 'whatsapp' ? formatWhatsAppFailure : formatFailure)(body, { lang: r.lang }); if (r?.channel === 'whatsapp') body.preview = formatWhatsAppFailure(body, { lang: r.lang, wire: 'native' }); } catch { /* bad --render flags: plain error */ }
    console.error(JSON.stringify(body));
    process.exitCode = 1;
  }
}
