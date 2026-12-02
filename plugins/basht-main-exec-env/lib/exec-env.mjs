// basht-main-exec-env — the ONLY environment a sandboxed `exec` of `main` receives from the Gateway (DEC-05 / R4 H2).
//
// Why: with `agents.entries.main.sandbox` (backend "ssh", see docs/HQ-MAIN-EXEC-SANDBOX.md) OpenClaw runs main's exec as a
// separate, unprivileged OS user and gives it only {PATH, HOME} + `sandbox.docker.env` + per-call env. main's skills still need a
// few NON-gateway values (its own broker bearer, the broker URL, the Daftra tenant root...). This hook forwards exactly those, read
// from the Gateway process environment at call time, and NOTHING else:
//   - only for `event.host === "sandbox"` (host exec already inherits the Gateway env; this plugin never widens it),
//   - only for the configured agents (default ["main"]),
//   - only names in `allow` (an explicit allowlist; no globs), minus the HARD DENY below, which no configuration can override:
//     the Gateway admin token, the TD-A control-plane key, the broker attestation key, model-provider keys, the setup password,
//     app-bridge tokens, Daftra write/approval secrets, broker/operator secrets, cloud credentials.
//   - `set` adds static, non-secret values (only OPENCLAW_WORKSPACE_DIR may carry a denied prefix, and only as an absolute path); a static value that equals the value of any hard-denied
//     variable of the Gateway is dropped (a secret cannot be smuggled in as a literal).
// OpenClaw additionally drops PATH, LD_*, NODE_OPTIONS, proxy and TLS-override keys from hook output (host env key policy).
// Pure: no I/O at registration; register() stays synchronous.

export const PLUGIN_ID = 'basht-main-exec-env';

export const DEFAULT_ALLOW = Object.freeze([
  'DAFTRA_BASE_URL', 'DAFTRA_BROKER_URL', 'DAFTRA_BROKER_TOKEN', 'DAFTRA_WRITES_ENABLED', 'DAFTRA_MAX_WRITES_PER_HOUR',
  'CHROMIUM_PATH', 'TZ', 'LANG',
]);

// Exact names that must never reach a sandboxed exec.
const HARD_DENY_NAMES = new Set([
  'SETUP_PASSWORD', 'BASHT_APP_TOKEN', 'GH_TOKEN', 'GITHUB_TOKEN', 'NPM_TOKEN', 'HOMEBREW_GITHUB_API_TOKEN',
  'DAFTRA_API_KEY', 'DAFTRA_API_KEY_FILE', 'DAFTRA_WRITE_API_KEY', 'DAFTRA_WRITE_API_KEY_FILE',
  'DAFTRA_APPROVAL_SECRET', 'DAFTRA_APPROVAL_SECRET_FILE', 'DAFTRA_BROKER_SOCKET',
  'BROKER_AGENT_TOKEN', 'OPERATOR_PASSWORD', 'OPERATOR_TOTP_SEED',
]);
// Prefixes/patterns that must never reach a sandboxed exec.
const HARD_DENY_PATTERNS = Object.freeze([
  /^OPENCLAW_/,            // OPENCLAW_GATEWAY_TOKEN / _PASSWORD, OPENCLAW_MCP_TOKEN, state/config paths
  /^BASHT_HQ_/,            // BASHT_HQ_CP_SECRET (TD-A control-plane key), BASHT_HQ_GATEWAY_SECRET (broker attestation key)
  /^BASHT_BRIDGE_/,        // app-bridge signing secrets
  /^BROKER_/, /^OPERATOR_/,
  /^(ANTHROPIC|OPENAI|CLAUDE|GEMINI|GOOGLE|OPENROUTER|XAI|GROQ|MISTRAL|DEEPSEEK|ELEVENLABS|PERPLEXITY|BRAVE|TAVILY|FIRECRAWL|EXA)_/,
  /^(AWS|AZURE|GCP|CLOUDSDK|R2|S3|RAILWAY)_/,
  /(^|_)(SECRET|PASSWORD|PASSWD|PRIVATE_KEY|API_KEY|APIKEY|CREDENTIALS?|SESSION_KEY|COOKIE)(_|$)/,
  /^LAB_/,                 // lab tokens (never in production; keeps the lab honest)
  // P2-R M9: generic credential-shaped names an owner might add to `allow` by mistake
  /(^|_)(TOKEN|TOKENS|BEARER|DSN|PAT|AUTH|AUTHORIZATION|PASSPHRASE|SIGNING_KEY|ENCRYPTION_KEY|MASTER_KEY|ACCESS_KEY|SECRET_KEY)(_|$)/,
  /(^|_)(DATABASE|DB|POSTGRES|PG|MYSQL|REDIS|MONGO|MONGODB|AMQP|RABBITMQ)_(URL|URI|DSN|PASSWORD)$/, /^DATABASE_URL$/, /^PG(PASSWORD|PASSFILE)$/,
]);
// Vetted exceptions to the generic patterns above (never to HARD_DENY_NAMES): DAFTRA_BROKER_TOKEN is main's OWN per-agent bearer
// for the Daftra broker (scoped to main, attested per call; the broker derives identity from it). Forwarding it keeps main's
// Daftra capability inside the sandbox; it is NOT the broker's admin/agent-issuing token (BROKER_AGENT_TOKEN, hard-denied).
const VETTED = new Set(['DAFTRA_BROKER_TOKEN']);

export function isHardDenied(name) {
  const n = String(name).toUpperCase();
  if (HARD_DENY_NAMES.has(n)) return true;
  if (VETTED.has(n)) return false;
  return HARD_DENY_PATTERNS.some((re) => re.test(n));
}

const NAME_RE = /^[A-Z_][A-Z0-9_]{0,127}$/;
// Static (`set`) values that are paths, not secrets, but carry a hard-denied prefix. Never copied from the Gateway env.
const SET_ONLY_EXCEPTIONS = new Set(['OPENCLAW_WORKSPACE_DIR']);

/** Effective config; `warnings` lists every entry that was dropped. */
export function resolveConfig(raw = {}) {
  const r = raw && typeof raw === 'object' ? raw : {};
  const warnings = [];
  const agentsValid = Array.isArray(r.agents) && r.agents.length > 0 && r.agents.every((a) => typeof a === 'string' && /^[a-z][a-z0-9_-]{0,63}$/.test(a));
  const agents = agentsValid ? [...new Set(r.agents)] : ['main'];
  if (r.agents !== undefined && !agentsValid) warnings.push('agents is invalid: using ["main"]');
  const allowIn = Array.isArray(r.allow) ? r.allow : DEFAULT_ALLOW;
  const allow = [];
  for (const n of allowIn) {
    if (typeof n !== 'string' || !NAME_RE.test(n)) { warnings.push('allow: invalid name dropped'); continue; }
    if (isHardDenied(n)) { warnings.push('allow: ' + n + ' is hard-denied and is never forwarded'); continue; }
    allow.push(n);
  }
  const set = {};
  for (const [k, v] of Object.entries(r.set && typeof r.set === 'object' && !Array.isArray(r.set) ? r.set : {})) {
    if (!NAME_RE.test(k) || typeof v !== 'string' || v.includes('\0') || v.length > 4096) { warnings.push('set: invalid entry dropped'); continue; }
    if (isHardDenied(k) && !SET_ONLY_EXCEPTIONS.has(k)) { warnings.push('set: ' + k + ' is hard-denied'); continue; }
    if (k === 'OPENCLAW_WORKSPACE_DIR' && !/^\/[A-Za-z0-9._\/-]{1,1024}$/.test(v)) { warnings.push('set: OPENCLAW_WORKSPACE_DIR must be an absolute path'); continue; }
    set[k] = v;
  }
  return { agents, allow, set, warnings };
}

/** The env to merge into one sandboxed exec, or undefined. `env` is the Gateway process environment. */
export function buildExecEnv(cfg, { host, agentId }, env = process.env) {
  if (host !== 'sandbox') return undefined;
  if (typeof agentId !== 'string' || !cfg.agents.includes(agentId)) return undefined;
  const deniedValues = new Set(Object.entries(env).filter(([k, v]) => isHardDenied(k) && typeof v === 'string' && v.length >= 8).map(([, v]) => v));
  const out = {};
  for (const n of cfg.allow) { const v = env[n]; if (typeof v === 'string' && v !== '' && !v.includes('\0') && !deniedValues.has(v)) out[n] = v; }
  for (const [k, v] of Object.entries(cfg.set)) if (!deniedValues.has(v)) out[k] = v;
  return Object.keys(out).length ? out : undefined;
}

export function registerMainExecEnv(api, { env = process.env } = {}) {
  const cfg = resolveConfig(api.pluginConfig ?? {});
  const log = (level, o) => { try { (api.logger?.[level] ?? console.log).call(api.logger, JSON.stringify({ plugin: PLUGIN_ID, ...o })); } catch { /* never */ } };
  for (const w of cfg.warnings) log('warn', { evt: 'exec_env_config', what: w });
  api.on('resolve_exec_env', (event, ctx) => {
    const host = event?.host; const agentId = ctx?.agentId;
    if (host !== 'sandbox' && cfg.agents.includes(agentId)) log('warn', { evt: 'exec_not_sandboxed', agent: agentId, host });   // rollout signal
    const out = buildExecEnv(cfg, { host, agentId }, env);
    if (out) log('info', { evt: 'exec_env_forwarded', agent: agentId, names: Object.keys(out).sort() });              // names only, never values
    return out;
  });
  log('info', { evt: 'exec_env_registered', agents: cfg.agents, allow: cfg.allow, set: Object.keys(cfg.set) });
  return { cfg };
}
