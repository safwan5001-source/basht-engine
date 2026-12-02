// basht-hq — broker__* tools executed BY THE PLUGIN (C10 #4 fix: no MCP server with one shared credential).
//
// Each call is attested: the claims come from the host tool context (toolContext.agentId / runId / sessionKey and the host's
// toolCallId), never from model arguments, and are signed with the per-gateway secret read from the env var NAMED in config.
// The broker verifies the signature and (when enabled) correlates the call with this Gateway's own audit ledger.
// Tools are registered `optional: true`: no agent sees them unless an operator allowlists them.
import { buildClaims, signAttestation, ATTEST_HEADER } from './vendor/hq-attestation.mjs';

const str = (description, extra = {}) => ({ type: 'string', description, ...extra });
const TASK = str('Control-plane task id (UUID) this call belongs to', { pattern: '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' });
const TENANT = str('Control-plane tenant id (defaults to the configured tenant)', { pattern: '^[a-z][a-z0-9-]{1,47}$' });

const OVERRIDE = str('Owner override token for a document the control plane reports as a cross-task duplicate (single use; only the owner issues it)', { pattern: '^[A-Za-z0-9_-]{16,128}$' });
const WEB_FETCH_PARAMS = { type: 'object', additionalProperties: false, required: ['url'], properties: { url: str('https:// URL'), task_id: TASK, tenant_id: TENANT } };
const MASK = { type: 'object', additionalProperties: false, required: ['x', 'y', 'w', 'h'], properties: {
  x: { type: 'number', minimum: 0, maximum: 1 }, y: { type: 'number', minimum: 0, maximum: 1 }, w: { type: 'number', minimum: 0, maximum: 1 }, h: { type: 'number', minimum: 0, maximum: 1 } } };
const WS_PATH = (d) => str(d + ' (a file inside your own workspace)', { maxLength: 400 });
const FILE_CAP = 25 * 1024 * 1024;

/** P4: read a file the AGENT named, but only inside the host-supplied workspace of THIS agent (realpath containment, no symlink at
 *  the last component, regular file, size cap). The bytes travel inside the attested body (the attestation covers their hash). */
export async function readWorkspaceFile(workspaceDir, rel) {
  const { realpath, open, lstat } = await import('node:fs/promises');
  const { resolve, sep } = await import('node:path');
  const { constants } = await import('node:fs');
  const err = (code, m) => Object.assign(new Error(m), { code });
  if (typeof workspaceDir !== 'string' || !workspaceDir) throw err('NO_WORKSPACE', 'the host did not supply this agent\'s workspace');
  const root = await realpath(workspaceDir); const want = resolve(root, String(rel ?? ''));
  const inside = (p) => p === root || p.startsWith(root + sep);
  let real; try { real = await realpath(want); } catch { throw err('NOT_FOUND', 'file not found in your workspace'); }
  if (!inside(real)) throw err('PATH_NOT_ALLOWED', 'the file is outside your workspace');
  // review M1: lstat BEFORE open (a FIFO / device never blocks the gateway); review M2: open the resolved path, then verify the
  // OPENED file through /proc/self/fd (a parent directory swapped for a symlink in between is caught), and read at most cap + 1
  let st0; try { st0 = await lstat(want); } catch { throw err('NOT_FOUND', 'file not found in your workspace'); }
  if (st0.isSymbolicLink()) throw err('PATH_NOT_ALLOWED', 'symlinks are not followed');
  if (!st0.isFile()) throw err('NOT_A_FILE', 'not a regular file');
  let fh; try { fh = await open(real, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0)); } catch { throw err('PATH_NOT_ALLOWED', 'the file could not be opened safely'); }
  try {
    const st = await fh.stat();
    if (!st.isFile()) throw err('NOT_A_FILE', 'not a regular file');
    let viaFd = null; try { viaFd = await realpath(`/proc/self/fd/${fh.fd}`); } catch { /* not Linux */ }
    if (viaFd !== null && !inside(viaFd)) throw err('PATH_NOT_ALLOWED', 'the opened file is outside your workspace');
    const buf = Buffer.alloc(FILE_CAP + 1); let off = 0;
    for (;;) { const { bytesRead } = await fh.read(buf, off, buf.length - off, off); if (bytesRead <= 0) break; off += bytesRead; if (off > FILE_CAP) throw err('TOO_LARGE', 'file over 25 MiB'); }
    return buf.subarray(0, off);
  } finally { await fh.close(); }
}

export const BROKER_TOOLS = Object.freeze([
  {
    // R4 M2: the new agents' ONLY way to fetch a page (native web_fetch is denied to them). The broker applies the agent's egress
    // mode (R2.3: curated allowlist by default — official for mizan/miyar, research for rawaj/mimar/ibdaa/haseen; open-with-DLP only
    // as a time-boxed owner decision), re-checks every redirect hop and caps the
    // response size.
    name: 'broker__web_fetch', route: '/v1/hq/web_fetch', label: 'Fetch a web page',
    description: 'Fetch a web page through the BASHT broker (your egress policy applies; redirects are re-checked). Never put customer data in the URL.',
    parameters: WEB_FETCH_PARAMS,
    body: (p) => ({ url: p.url, ...(p.task_id ? { task_id: p.task_id } : {}) }),
  },
  {
    name: 'broker__web_fetch_allowlisted', route: '/v1/hq/web_fetch', label: 'Fetch an official page',
    description: 'Fetch a page from an allowlisted official source (e.g. zatca.gov.sa). Never put customer data in the URL. (Same as broker__web_fetch.)',
    parameters: WEB_FETCH_PARAMS,
    body: (p) => ({ url: p.url, ...(p.task_id ? { task_id: p.task_id } : {}) }),
  },
  {
    // P2 item 8: the new agents' search (native web_search is denied to them once this is configured, config nativeWebSearch). The
    // broker DLP-checks the query, rate-limits per agent and annotates every result URL with whether broker__web_fetch may open it.
    name: 'broker__web_search', route: '/v1/hq/web_search', label: 'Search the web',
    description: 'Search the web through the BASHT broker. Never put customer data, names, numbers or identifiers in the query. Each result says whether you may open it with broker__web_fetch (fetch: "allowed" | "not_allowed"); for a needed domain that is not allowed, ask the owner with hq__egress_request.',
    parameters: { type: 'object', additionalProperties: false, required: ['query'], properties: { query: str('search query (max 300 characters, no customer data)', { maxLength: 300 }), count: { type: 'integer', minimum: 1, maximum: 10 }, lang: str('result language, e.g. ar or en', { pattern: '^[a-z]{2}(-[A-Z]{2})?$' }), task_id: TASK, tenant_id: TENANT } },
    body: (p) => ({ query: p.query, ...(p.count ? { count: p.count } : {}), ...(p.lang ? { lang: p.lang } : {}), ...(p.task_id ? { task_id: p.task_id } : {}) }),
  },
  {
    name: 'broker__daftra_read', route: '/v1/get', label: 'Read Daftra',
    description: 'Read an allowlisted Daftra API path through the broker (GET only).',
    parameters: { type: 'object', additionalProperties: false, required: ['path'], properties: { path: str('Daftra API path, e.g. /api2/invoices.json'), query: { type: 'object', additionalProperties: true }, task_id: TASK, tenant_id: TENANT } },
    body: (p) => ({ path: p.path, ...(p.query ? { query: p.query } : {}) }),
  },
  {
    name: 'broker__daftra_status', route: '/v1/status', label: 'Proposal status',
    description: 'Status of a Daftra proposal.',
    parameters: { type: 'object', additionalProperties: false, required: ['id'], properties: { id: str('proposal id', { pattern: '^prop_[0-9a-f]{16}$' }), task_id: TASK, tenant_id: TENANT } },
    body: (p) => ({ id: p.id }),
  },
  {
    name: 'broker__daftra_propose', route: '/v1/propose', label: 'Propose a Daftra draft',
    description: 'Propose a Daftra financial document. Nothing is written until the owner approves it in the broker console.',
    parameters: { type: 'object', additionalProperties: false, required: ['type', 'input', 'task_id'], properties: { type: str('proposal type'), input: { type: 'object', additionalProperties: true }, task_id: TASK, tenant_id: TENANT, override_token: OVERRIDE } },
    body: (p) => ({ type: p.type, input: p.input }),
    // P2 item 6: the owner's override for a cross-task duplicate travels as a header (never in the attested body / the proposal)
    headers: (p) => (typeof p.override_token === 'string' && /^[A-Za-z0-9_-]{16,128}$/.test(p.override_token) ? { 'x-basht-hq-override': p.override_token } : {}),
  },
  {
    // P4 V1 (DEC-40): the deterministic gate, in the broker under ITS identity — the producing agent never approves its own output.
    name: 'broker__visual_check', route: '/v1/hq/visual/check', label: 'Visual quality gate',
    description: 'Check an edited image against the company\'s APPROVED brand asset before anyone reviews it: same size, lossless, the original is the approved version, no change (alpha included) outside the edit masks, the logo / protected regions untouched, and a real visible change inside the masks. A passing image is sealed (its sha256 is what miyar reviews and what gets delivered). It does not judge the brief or the Arabic text: that is miyar\'s independent review.',
    parameters: { type: 'object', additionalProperties: false, required: ['asset_name', 'original_path', 'candidate_path', 'masks'], properties: {
      asset_name: str('Registry name of the approved base asset (e.g. poster-base)', { pattern: '^[a-z0-9][a-z0-9_.-]{1,63}$' }),
      original_path: WS_PATH('The approved original'), candidate_path: WS_PATH('Your edited image'),
      masks: { type: 'array', minItems: 1, maxItems: 20, items: MASK, description: 'Where the brief allows change (fractions of width / height)' },
      min_changed_pixels: { type: 'integer', minimum: 1, maximum: 10_000_000 }, task_id: TASK } },
    files: async (p, ctx) => ({ asset_name: p.asset_name, masks: p.masks, min_changed_pixels: p.min_changed_pixels, task_id: p.task_id,
      original_b64: (await readWorkspaceFile(ctx.workspaceDir, p.original_path)).toString('base64'),
      candidate_b64: (await readWorkspaceFile(ctx.workspaceDir, p.candidate_path)).toString('base64') }),
  },
  {
    // P4 V3 (DEC-42): the only way a file becomes an outbound attachment; the channel later sends the SEALED copy by sha256.
    name: 'broker__attachment_stage', route: '/v1/hq/attachments/stage', label: 'Stage an attachment',
    description: 'Prepare a deliverable file (PNG / JPEG / WebP / GIF image, PDF, ZIP, CSV, TXT, MD) for delivery: the broker checks it with real parsers (corrupt, encrypted, scripted or bomb files are refused; SVG must be exported to PNG first) and seals a read-only copy. Returns its sha256 and MIME type; deliver that sealed copy, never a path.',
    parameters: { type: 'object', additionalProperties: false, required: ['path'], properties: { path: WS_PATH('The file to stage'),
      name: str('File name shown to the recipient (its extension must match the content)', { maxLength: 120 }), task_id: TASK } },
    files: async (p, ctx) => ({ name: p.name ?? String(p.path).split('/').pop(), task_id: p.task_id,
      content_b64: (await readWorkspaceFile(ctx.workspaceDir, p.path)).toString('base64') }),
  },
]);

export const BROKER_TOOL_NAMES = Object.freeze(BROKER_TOOLS.map((t) => t.name));

export function validateBrokerUrl(raw, { allowLoopback = false } = {}) {
  const u = new URL(String(raw));
  const loop = allowLoopback && ['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname);
  if (u.protocol !== 'http:' || (!loop && !/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.railway\.internal$/.test(u.hostname))) throw new Error('broker URL must be http://<service>.railway.internal:<port>');
  if (u.username || u.password || u.search || u.hash || u.pathname !== '/' || !u.port) throw new Error('broker URL must be a bare origin with an explicit port');
  return u;
}

const textResult = (obj) => ({ content: [{ type: 'text', text: JSON.stringify(obj) }], details: obj });

/** Build the concrete tool for one tool context (factory body). Exported for tests. */
export function makeBrokerTool(def, toolContext, cfg) {
  return {
    name: def.name, label: def.label, description: def.description, parameters: def.parameters,
    async execute(toolCallId, params, signal) {
      const env = cfg.env ?? process.env;
      const agentId = toolContext?.agentId; const runId = toolContext?.runId;
      if (!agentId || !runId || !toolCallId) return textResult({ ok: false, refused: 'NO_HOST_IDENTITY', error: 'the host did not supply agent/run/tool-call identity' });
      const secret = env[cfg.secretEnv]; const token = env[cfg.brokerTokenEnv];
      if (!cfg.brokerUrl || typeof secret !== 'string' || secret.length < 32 || typeof token !== 'string' || token.length < 32) return textResult({ ok: false, refused: 'NOT_CONFIGURED', error: 'broker access is not configured' });
      let base; try { base = validateBrokerUrl(cfg.brokerUrl, { allowLoopback: cfg.allowLoopback === true }); } catch (e) { return textResult({ ok: false, refused: 'NOT_CONFIGURED', error: e.message }); }
      let body;
      try { body = JSON.stringify(def.files ? await def.files(params ?? {}, toolContext) : def.body(params ?? {})); }
      catch (e) { return textResult({ ok: false, refused: e?.code ?? 'BAD_INPUT', error: e?.message ?? 'input could not be prepared' }); }
      let claims;
      try { claims = buildClaims({ gatewayId: cfg.gatewayId, agentId, runId, toolCallId, toolName: def.name, sessionKey: toolContext.sessionKey ?? '', taskId: typeof params?.task_id === 'string' ? params.task_id.toLowerCase() : '', method: 'POST', path: def.route, body, now: (cfg.now ?? Date.now)() }); }
      catch (e) { return textResult({ ok: false, refused: e.code ?? 'BAD_CLAIMS', error: e.message }); }
      const headers = { ...(def.headers?.(params ?? {}) ?? {}), Authorization: 'Bearer ' + token, 'Content-Type': 'application/json', Accept: 'application/json', [ATTEST_HEADER]: signAttestation(secret, claims) };
      toolContext.assertInvocationCurrent?.();                       // final live-authority check right before the effect
      let res;
      try { res = await (cfg.fetcher ?? fetch)(new URL(def.route, base), { method: 'POST', redirect: 'manual', headers, body, signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(cfg.timeoutMs ?? 30_000)]) : AbortSignal.timeout(cfg.timeoutMs ?? 30_000) }); }
      catch (e) { return textResult({ ok: false, refused: 'BROKER_UNREACHABLE', error: 'broker unreachable (' + (e?.name ?? 'error') + ')' }); }
      const text = await res.text();
      if (text.length > 4 * 1024 * 1024) return textResult({ ok: false, refused: 'REPLY_TOO_LARGE', error: 'broker reply too large' });
      let reply; try { reply = JSON.parse(text); } catch { return textResult({ ok: false, refused: 'BAD_REPLY', error: 'broker reply is not JSON (HTTP ' + res.status + ')' }); }
      return textResult(reply);
    },
  };
}

export function registerBrokerTools(api, cfg) {
  for (const def of BROKER_TOOLS) api.registerTool((toolContext) => makeBrokerTool(def, toolContext, cfg), { name: def.name, optional: true, workspaceAccess: Boolean(def.files) });
}
