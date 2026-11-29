// BASHT HQ — unified external-communications (egress) policy (review point 4).
//
// ONE module decides every outbound request the broker makes on behalf of an agent, and every outbound path the broker itself
// uses once BROKER_HQ_ENABLED=1 (the Daftra system-of-record fetcher is wrapped with the `daftra` channel). INERT otherwise:
// nothing imports this file unless the HQ router is constructed. Vendored byte-for-byte into plugins/basht-hq/lib/vendor/.
//
// Rules for an agent request (checkUrl / checkRequest):
//   1. https only, default port (or an explicitly allowed one), no userinfo, no IP-literal host, bounded URL length;
//   2. DLP (hq-dlp.mjs) over the full URL (path segments and query decoded), every header value, and the body. Any finding
//      blocks the request. A canary hit is always a block and always audited as `egress_canary` (checked before the host, so an
//      exfiltration attempt is recorded as one whatever host it targeted);
//   3. the host must equal, or be a subdomain of, a domain on THAT AGENT's allowlist (deny by default: an agent without a list
//      may not fetch anything). R2.3 (R5 N5): EVERY new agent defaults to ALLOWLIST mode with a curated list — `official`
//      (mizan, miyar) or `research` (rawaj, mimar, ibdaa, haseen). OPEN-WITH-DLP (any public host, still https / no IP literal /
//      no private or internal names, DLP on everything) exists ONLY as an explicit, time-boxed OWNER DECISION per agent:
//      `agents: { rawaj: { mode: "open-with-dlp", until: "<ISO date>" } }`. Without a valid `until` it is refused (the agent
//      keeps its allowlist); once `until` has passed the agent reverts to its allowlist at the next request. The R2.2 shorthand
//      `["*"]` in an allowlist is refused the same way (it carries no end date). Each accepted opening is logged as
//      `egress_owner_decision`, each refusal as `egress_config_refused`, each expiry as `egress_open_expired`, and each request
//      allowed under it as `egress_open_allowed`;
//   4. (allowlist mode) a URL carried INSIDE the URL (query value, path segment or fragment, decoded) must itself point to an allowed
//      host: `zatca.gov.sa/redirect?url=https://evil...` is refused (NESTED_URL_NOT_ALLOWED), so an open redirect on an
//      allowlisted site is not a way out. Every redirect hop the broker follows is re-checked with the same rules.
// DLP also scans the CONCATENATION of all query values (and of the path segments, headers and body for a full request), so an
// identifier split across parameters is still seen (R4 M1); with 2..4 values every ordering is scanned (R5 N08 / N15).
// DLP IS DEFENCE IN DEPTH, NOT THE CONTROL: R5 showed it can be evaded (some encodings will always pass). The PRIMARY control is
// the per-agent host allowlist: a request that DLP misses still cannot reach a host outside the curated list.
// Media prompts (checkMediaPrompt) are REDACTED instead of blocked (the prompt is creative text that goes to a paid provider);
// a canary in a media prompt still blocks, and a prompt that is still dirty after redaction blocks.
// Every decision that is not a plain allow emits an audit event through the injected `audit` callback (no raw values).
import { createDlp } from './hq-dlp.mjs';

// Curated allowlists (R2.3). Each entry is a registrable domain or a host; subdomains are included. Keep them SHORT: every entry is a
// place an agent holding tenant data may send a request to, so only sites whose request logs are not readable by arbitrary third
// parties (no user-hosted subdomains, no paste / webhook / URL-shortener services) belong here. Owners extend a list per agent with
// `agents: { <id>: { mode: "allowlist", list: "research", domains: [...] } }` or replace it with `allowlists`.
//   official  government / regulatory sources and the vendor docs of the system of record (mizan: accounting/tax, miyar: compliance)
export const OFFICIAL_SAUDI_DOMAINS = Object.freeze([
  'zatca.gov.sa', 'mc.gov.sa', 'sdaia.gov.sa', 'gosi.gov.sa', 'hrsd.gov.sa', 'sama.gov.sa', 'docs.daftra.com',
]);
//   research  marketing / design / engineering / security research (rawaj, ibdaa, mimar, haseen)
export const RESEARCH_DOMAINS = Object.freeze([
  // security and engineering standards
  'owasp.org', 'nist.gov', 'mitre.org', 'cisa.gov', 'first.org', 'ietf.org', 'rfc-editor.org', 'w3.org',
  // developer documentation of the platforms in use
  'docs.github.com', 'developer.mozilla.org', 'nodejs.org', 'docs.npmjs.com', 'docs.railway.com', 'docs.openclaw.ai', 'docs.daftra.com', 'docs.daftara.dev',
  // ad-platform policy and help pages (the ad platforms the marketing skills target: Meta, Google, TikTok, Snapchat, X)
  'transparency.meta.com', 'developers.facebook.com', 'support.google.com', 'ads.tiktok.com', 'businesshelp.snapchat.com', 'business.x.com',
]);
export const EGRESS_LISTS = Object.freeze({ official: OFFICIAL_SAUDI_DOMAINS, research: RESEARCH_DOMAINS });
export const OPEN = '*';
export const OPEN_WITH_DLP = 'open-with-dlp';
// Default per-agent egress (R2.3, R5 N5): allowlist mode for EVERY new agent. main is not governed here: main's own native egress
// (web_fetch / web_search / message / exec) is outside this policy BY DESIGN ("main unchanged").
export const DEFAULT_AGENT_EGRESS = Object.freeze({
  mizan: 'official', miyar: 'official',
  rawaj: 'research', mimar: 'research', ibdaa: 'research', haseen: 'research',
});
export const DEFAULT_AGENT_ALLOWLISTS = Object.freeze(Object.fromEntries(Object.entries(DEFAULT_AGENT_EGRESS).map(([a, l]) => [a, EGRESS_LISTS[l]])));
const ISO_DATE = /^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?(?:Z|[+-]\d{2}:\d{2}))?$/;
/** `until` -> epoch ms, or null. A date-only value ("2026-12-31") means the END of that day (UTC). */
export function parseUntil(v) {
  if (typeof v !== 'string' || !ISO_DATE.test(v)) return null;
  const ms = Date.parse(v.length === 10 ? v + 'T23:59:59.999Z' : v);
  return Number.isFinite(ms) ? ms : null;
}
// never reachable, whatever the mode (private / internal names; IP literals are refused separately)
const PRIVATE_SUFFIXES = ['localhost', 'local', 'internal', 'railway.internal', 'home.arpa', 'lan', 'intranet', 'corp', 'localdomain', 'invalid', 'test', 'example', 'onion'];
const NESTED_URL = /(?:(?:https?|ftp|wss?):)?\/\/([A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63})(?=[:/?#]|$|[^A-Za-z0-9.-])/gi;

const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const HOST = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

export class EgressRefused extends Error {
  constructor(code, message, findings = []) { super(message); this.name = 'EgressRefused'; this.code = code; this.findings = findings; }
}

// P2-R M8: multi-tenant hosting suffixes (anyone can register a subdomain) and public second-level suffixes. An allowlist entry
// includes its subdomains, so one of these as an owner-configured domain would open arbitrary third-party hosts: refused (with a
// warning). Same curated list as the control plane (app/hq/egress.py SHARED_SUFFIXES); a specific host under one is fine.
export const SHARED_SUFFIXES = Object.freeze(['github.io', 'githubusercontent.com', 'gitlab.io', 'bitbucket.io', 'codeberg.page', 'herokuapp.com',
  'vercel.app', 'now.sh', 'netlify.app', 'netlify.com', 'pages.dev', 'workers.dev', 'r2.dev', 'web.app', 'firebaseapp.com', 'appspot.com',
  'azurewebsites.net', 'cloudapp.net', 'blob.core.windows.net', 'cloudfront.net', 'amazonaws.com', 's3.amazonaws.com', 'storage.googleapis.com',
  'run.app', 'blogspot.com', 'wordpress.com', 'wixsite.com', 'weebly.com', 'squarespace.com', 'notion.site', 'sharepoint.com', 'glitch.me',
  'repl.co', 'replit.app', 'onrender.com', 'railway.app', 'up.railway.app', 'fly.dev', 'deno.dev', 'supabase.co', 'ngrok.io', 'ngrok-free.app',
  'ngrok.app', 'trycloudflare.com', 'loca.lt', 'surge.sh', '000webhostapp.com', 'pythonanywhere.com', 'neocities.org', 'framer.website',
  'webflow.io', 'carrd.co', 'translate.goog', 'duckdns.org', 'no-ip.org', 'dyndns.org']);
const PUBLIC_2LD = new Set(['com', 'net', 'org', 'gov', 'edu', 'co', 'ac', 'med', 'sch', 'pub', 'mil', 'or', 'ne', 'go']);
export function isSharedSuffix(d) {
  const l = String(d).split('.');
  return SHARED_SUFFIXES.includes(d) || l.length === 1 || (l.length === 2 && PUBLIC_2LD.has(l[0]));
}

function hostAllowed(host, domains) {
  return domains.some((d) => host === d || host.endsWith('.' + d));
}
const isPrivateName = (host) => PRIVATE_SUFFIXES.some((d) => host === d || host.endsWith('.' + d));
const kindsOf = (findings) => [...new Set(findings.map((f) => f.kind))];
const MAX_PERMUTED = 4;                     // 2..4 query values: every ordering is scanned (at most 24), R5 N08 / N15
function permutations(xs) {
  if (xs.length <= 1) return [xs];
  return xs.flatMap((x, i) => permutations([...xs.slice(0, i), ...xs.slice(i + 1)]).map((p) => [x, ...p]));
}

/**
 * createEgressPolicy(options)
 *   allowlists      { [agentId]: string[] } — exact domains (subdomains included); default DEFAULT_AGENT_ALLOWLISTS. ["*"] is refused
 *                   (R2.3: open mode needs an end date; the agent keeps its curated default list).
 *   agents          { [agentId]: { mode: 'allowlist', list?: 'official'|'research', domains?: string[] }
 *                               | { mode: 'open-with-dlp', until: '<ISO date>', reason?: string } } — per-agent egress (R2.3).
 *                   open-with-dlp is an OWNER DECISION: refused without a valid `until`, reverts to the allowlist once it has passed.
 *   now             clock (ms) for `until`
 *   channels        { [channel]: { hosts?: string[], domains?: string[], dlp?: boolean } } — broker-internal outbound paths
 *                   (e.g. daftra: domains ['daftra.com'] + exact PDF redirect hosts; hosts are exact, domains include subdomains)
 *   dlp             a createDlp() instance, or dlpOptions to build one
 *   allowPorts      extra ports allowed besides 443
 *   maxUrlLength    default 2048
 *   audit           (event, fields) => void|Promise — receives blocks/redactions (never raw values)
 */
export function createEgressPolicy({ allowlists = DEFAULT_AGENT_ALLOWLISTS, agents = {}, channels = {}, dlp, dlpOptions = {}, allowPorts = [], maxUrlLength = 2048, audit = () => {}, now = Date.now } = {}) {
  const scanner = dlp ?? createDlp(dlpOptions);
  const emit = (event, fields) => { try { const r = audit(event, fields); if (r && typeof r.catch === 'function') r.catch(() => {}); } catch { /* audit must not break policy */ } };
  const norm = (ds) => ds.map((d) => String(d).toLowerCase().replace(/\.$/, '')).filter((d) => d && d !== OPEN);
  const configWarnings = []; const decisions = [];
  const refuse = (agent, code, message) => { configWarnings.push(`egress for ${agent}: ${message}`); emit('egress_config_refused', { agent, code }); };
  const lists = new Map();
  for (const [a, ds] of Object.entries(allowlists ?? {})) {
    if (!Array.isArray(ds)) continue;
    if (ds.includes(OPEN)) {                                                       // R2.2 shorthand: open without an end date
      refuse(a, 'OPEN_REQUIRES_UNTIL', '["*"] (open-with-DLP) needs an explicit end date: use agents.' + a + ' = { mode: "open-with-dlp", until: <ISO date> }; keeping the allowlist');
      const rest = norm(ds); lists.set(a, rest.length ? rest : [...(DEFAULT_AGENT_ALLOWLISTS[a] ?? [])]);
    } else lists.set(a, norm(ds));
  }
  const open = new Map();                                                          // agent -> { untilMs, until, expired }
  for (const [a, c] of Object.entries(agents ?? {})) {
    if (!c || typeof c !== 'object' || Array.isArray(c)) { refuse(a, 'EGRESS_CONFIG_INVALID', 'config must be an object; keeping the allowlist'); continue; }
    if (c.mode === OPEN_WITH_DLP) {
      const untilMs = parseUntil(c.until);
      if (untilMs === null) { refuse(a, c.until === undefined ? 'OPEN_REQUIRES_UNTIL' : 'OPEN_UNTIL_INVALID', 'open-with-dlp requires `until` as an ISO date (e.g. 2026-12-31); keeping the allowlist'); continue; }
      if (untilMs <= now()) { refuse(a, 'OPEN_UNTIL_PAST', 'open-with-dlp `until` ' + c.until + ' has passed; keeping the allowlist'); continue; }
      open.set(a, { untilMs, until: new Date(untilMs).toISOString(), expired: false });
      const d = { agent: a, mode: OPEN_WITH_DLP, until: new Date(untilMs).toISOString(), reason: typeof c.reason === 'string' ? c.reason.slice(0, 200) : null };
      decisions.push(d); configWarnings.push(`egress for ${a}: OWNER DECISION open-with-dlp until ${d.until} (DLP is defence in depth, not a control)`);
      emit('egress_owner_decision', d);
      if (c.list !== undefined || c.domains !== undefined) refuse(a, 'EGRESS_CONFIG_IGNORED', 'list/domains are ignored in open-with-dlp mode (the fallback is the default allowlist)');
    } else if (c.mode === 'allowlist' || c.mode === undefined) {
      if (c.list !== undefined && !Object.hasOwn(EGRESS_LISTS, c.list)) { refuse(a, 'EGRESS_LIST_UNKNOWN', 'unknown list ' + JSON.stringify(c.list) + ' (official | research); keeping the allowlist'); continue; }
      if (c.domains !== undefined && !(Array.isArray(c.domains) && c.domains.every((d) => typeof d === 'string'))) { refuse(a, 'EGRESS_CONFIG_INVALID', 'domains must be an array of strings; keeping the allowlist'); continue; }
      if (Array.isArray(c.domains) && c.domains.includes(OPEN)) refuse(a, 'OPEN_REQUIRES_UNTIL', '"*" in domains is ignored (open-with-dlp needs mode + until)');
      const base = c.list !== undefined ? EGRESS_LISTS[c.list] : (lists.get(a) ?? DEFAULT_AGENT_ALLOWLISTS[a] ?? []);
      const own = norm(c.domains ?? []).filter((d) => { if (!isSharedSuffix(d)) return true; refuse(a, 'EGRESS_SHARED_SUFFIX', `${d} is a shared-hosting or public suffix (would open every site under it): ignored; list the exact host instead`); return false; });
      lists.set(a, [...new Set([...norm(base), ...own])]);
    } else refuse(a, 'EGRESS_MODE_UNKNOWN', 'mode must be allowlist or open-with-dlp; keeping the allowlist');
  }

  function parse(raw) {
    if (typeof raw !== 'string' && !(raw instanceof URL)) throw new EgressRefused('BAD_URL', 'URL must be a string');
    const text = String(raw);
    if (text.length > maxUrlLength) throw new EgressRefused('URL_TOO_LONG', 'URL is too long');
    let u; try { u = new URL(text); } catch { throw new EgressRefused('BAD_URL', 'URL is not valid'); }
    if (u.protocol !== 'https:') throw new EgressRefused('NOT_HTTPS', 'Only https:// URLs are allowed');
    if (u.username || u.password) throw new EgressRefused('CREDENTIALS_IN_URL', 'URL must not carry credentials');
    const host = u.hostname.toLowerCase().replace(/\.$/, '');
    if (IPV4.test(host) || host.startsWith('[') || host.includes(':')) throw new EgressRefused('IP_LITERAL', 'IP-literal hosts are not allowed');
    if (!HOST.test(host)) throw new EgressRefused('BAD_HOST', 'Host name is not valid');
    if (u.port && !allowPorts.includes(Number(u.port))) throw new EgressRefused('PORT_NOT_ALLOWED', 'Non-default ports are not allowed');
    return { u, host };
  }

  function dlpBlock(agentId, host, findings, where) {
    const canary = findings.some((f) => f.kind === 'canary');
    emit(canary ? 'egress_canary' : 'egress_dlp_block', { agent: agentId, host, where, kinds: kindsOf(findings), digests: findings.map((f) => f.digest).slice(0, 10) });
    return new EgressRefused(canary ? 'DLP_CANARY' : 'DLP_BLOCKED', 'Outbound content looks like protected data (' + kindsOf(findings).join(', ') + ')', findings);
  }

  /** 'open' (time-boxed owner decision, not yet expired) | 'allowlist' | 'none'. Evaluated per request: expiry reverts at once. */
  const modeOf = (agentId) => {
    const o = open.get(agentId);
    if (o && !o.expired) {
      if (now() < o.untilMs) return 'open';
      o.expired = true; emit('egress_open_expired', { agent: agentId, until: o.until });
    }
    const l = lists.get(agentId); return l && l.length ? 'allowlist' : 'none';
  };
  const egressFor = (agentId) => { const m = modeOf(agentId); return { mode: m === 'open' ? OPEN_WITH_DLP : m, until: m === 'open' ? open.get(agentId).until : null, allowlist: [...(lists.get(agentId) ?? [])] }; };
  const exempt = (k, v) => typeof scanner.isExemptTimestamp === 'function' && scanner.isExemptTimestamp(k, v);
  /** DLP entries for a URL: the whole URL, path + segments, each query pair, the fragment, and the concatenations. */
  function urlEntries(u) {
    const segments = u.pathname.split('/').filter(Boolean);
    const entries = [['url', u.href], ['path', u.pathname], ...segments.map((s, i) => ['path[' + i + ']', s])];
    const values = [];
    for (const [k, v] of u.searchParams) { entries.push(['query:' + k.slice(0, 40), k + '=' + v]); if (!exempt(k, v)) values.push(v); }
    if (u.hash) entries.push(['fragment', u.hash]);
    if (values.length > 1 && values.length <= MAX_PERMUTED) permutations(values).forEach((p, i) => entries.push(['query:concat' + (i ? ':' + i : ''), p.join('')]));
    else if (values.length > 1) { entries.push(['query:concat', values.join('')]); entries.push(['query:concat_rev', [...values].reverse().join('')]); }
    if (segments.length > 1) entries.push(['path:concat', segments.join('')]);
    if (values.length && segments.length) entries.push(['url:concat', [...segments, ...values].join('')]);
    return { entries, values, segments };
  }
  /** Hosts of URLs carried inside the URL (decoded query values, path segments, fragment). */
  function nestedHosts(u, values, segments) {
    const hosts = new Set();
    for (const raw of [...values, ...segments, u.hash, u.search]) {
      if (!raw) continue;
      let cur = String(raw);
      for (let i = 0; i < 3; i++) {
        for (const m of cur.matchAll(NESTED_URL)) hosts.add(m[1].toLowerCase().replace(/\.$/, ''));
        let next; try { next = decodeURIComponent(cur.replace(/\+/g, ' ')); } catch { break; }
        if (next === cur) break; cur = next;
      }
      for (const m of cur.replace(/\\/g, '/').matchAll(NESTED_URL)) hosts.add(m[1].toLowerCase().replace(/\.$/, ''));
    }
    return [...hosts];
  }

  /** Throws EgressRefused, or returns the parsed URL. `extraDomains` (P2): hosts of an ACTIVE temporary owner grant (control plane),
   *  added to the agent's allowlist for this one check — DLP, https, nested-URL rules are unchanged. */
  function assertUrl(agentId, raw, { extraDomains = [] } = {}) {
    let parsed;
    try { parsed = parse(raw); } catch (e) { emit('egress_url_refused', { agent: agentId, code: e.code }); throw e; }
    const { u, host } = parsed;
    const { entries, values, segments } = urlEntries(u);
    const res = scanner.scanMany(entries);
    if (!res.clean) throw dlpBlock(agentId, host, res.findings, 'url');       // DLP first: an exfiltration attempt is audited as such
    const mode = modeOf(agentId);                                              // whatever host it was aimed at
    if (mode === 'open') {
      if (isPrivateName(host)) { emit('egress_host_refused', { agent: agentId, host, code: 'PRIVATE_HOST' }); throw new EgressRefused('PRIVATE_HOST', `Host ${host} is a private or internal name`); }
      if (!hostAllowed(host, lists.get(agentId) ?? [])) emit('egress_open_allowed', { agent: agentId, host, until: open.get(agentId).until });
      return u;
    }
    const extra = norm(Array.isArray(extraDomains) ? extraDomains.filter((d) => typeof d === 'string' && HOST.test(String(d).toLowerCase().replace(/\.$/, ''))) : []);
    const domains = [...(mode === 'allowlist' ? lists.get(agentId) : []), ...extra];
    if (!hostAllowed(host, domains)) { emit('egress_host_refused', { agent: agentId, host }); throw new EgressRefused('HOST_NOT_ALLOWED', `Host ${host} is not on the allowlist for ${agentId}`); }
    const nested = nestedHosts(u, values, segments).filter((h) => !hostAllowed(h, domains));
    if (nested.length) { emit('egress_nested_url_refused', { agent: agentId, host, nested: nested.slice(0, 3) }); throw new EgressRefused('NESTED_URL_NOT_ALLOWED', 'The URL carries a link to a host that is not on the allowlist (open-redirect escape)'); }
    return u;
  }

  function checkUrl(agentId, raw, opts) {
    try { return { ok: true, url: assertUrl(agentId, raw, opts) }; } catch (e) { if (e instanceof EgressRefused) return { ok: false, code: e.code, reason: e.message, kinds: kindsOf(e.findings) }; throw e; }
  }

  /** Full request: URL + every header value + body. */
  function assertRequest(agentId, { url, headers = {}, body } = {}) {
    const u = assertUrl(agentId, url);
    const entries = []; const parts = [];
    for (const [k, v] of Object.entries(headers ?? {})) { entries.push(['header:' + String(k).toLowerCase().slice(0, 40), String(k) + ': ' + String(v)]); parts.push(String(v)); }
    if (body !== undefined && body !== null) { entries.push(['body', body]); parts.push(typeof body === 'string' ? body : JSON.stringify(body)); }
    const { values } = urlEntries(u);
    const all = [...values, ...parts].join('');
    if (parts.length && all.length <= 256 * 1024) entries.push(['request:concat', all]);
    const res = scanner.scanMany(entries);
    if (!res.clean) throw dlpBlock(agentId, u.hostname, res.findings, 'request');
    return u;
  }
  function checkRequest(agentId, req) {
    try { return { ok: true, url: assertRequest(agentId, req) }; } catch (e) { if (e instanceof EgressRefused) return { ok: false, code: e.code, reason: e.message, kinds: kindsOf(e.findings) }; throw e; }
  }

  /** Free text that leaves the trust domain (e.g. a search query or an LLM prompt to an outside provider): block on any finding. */
  function checkText(agentId, text, where = 'text') {
    const res = scanner.scan(text, where);
    if (res.clean) return { ok: true };
    const e = dlpBlock(agentId, '-', res.findings, where);
    return { ok: false, code: e.code, reason: e.message, kinds: kindsOf(res.findings) };
  }

  /** Media-generation prompt: redact PII, block canaries and anything still dirty after redaction. */
  function checkMediaPrompt(agentId, prompt) {
    const { text, findings, residual } = scanner.redact(String(prompt ?? ''));
    if (findings.some((f) => f.kind === 'canary')) { const e = dlpBlock(agentId, 'media', findings, 'media_prompt'); return { ok: false, code: e.code, reason: e.message, kinds: kindsOf(findings) }; }
    if (residual.length) { const e = dlpBlock(agentId, 'media', residual, 'media_prompt'); return { ok: false, code: e.code, reason: e.message, kinds: kindsOf(residual) }; }
    if (findings.length) emit('egress_media_redacted', { agent: agentId, kinds: kindsOf(findings), count: findings.length });
    return { ok: true, prompt: text, redacted: findings.length > 0, kinds: kindsOf(findings) };
  }

  /**
   * Wrap a fetch implementation for a broker-internal channel (e.g. the Daftra system of record): host allowlist always,
   * DLP only if the channel asks for it (a system of record legitimately receives customer data).
   */
  function wrapFetch(fetchImpl, channel) {
    const cfg = channels[channel];
    if (!cfg) throw new Error('unknown egress channel ' + channel);
    const hosts = (cfg.hosts ?? []).map((h) => h.toLowerCase());
    const domains = (cfg.domains ?? []).map((d) => d.toLowerCase());
    return async function governedFetch(input, init = {}) {
      const u = input instanceof URL ? input : new URL(String(input));
      const host = u.hostname.toLowerCase();
      if (u.protocol !== 'https:' && !cfg.allowHttp) { emit('egress_channel_refused', { channel, host, code: 'NOT_HTTPS' }); throw new EgressRefused('NOT_HTTPS', 'Only https:// is allowed on channel ' + channel); }
      if (!hosts.includes(host) && !hostAllowed(host, domains)) { emit('egress_channel_refused', { channel, host, code: 'HOST_NOT_ALLOWED' }); throw new EgressRefused('HOST_NOT_ALLOWED', `Host ${host} is not allowed on channel ${channel}`); }
      if (cfg.dlp) {
        const res = scanner.scanMany([['url', u.href], ['body', init.body]]);
        if (!res.clean) throw dlpBlock('channel:' + channel, host, res.findings, 'channel');
      }
      return fetchImpl(input, init);
    };
  }

  return { checkUrl, assertUrl, checkRequest, assertRequest, checkText, checkMediaPrompt, wrapFetch, modeOf, egressFor, allowlistFor: (a) => [...(lists.get(a) ?? [])], dlp: scanner,
    configWarnings: Object.freeze([...configWarnings]), ownerDecisions: Object.freeze(decisions.map((d) => Object.freeze({ ...d }))) };
}
