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
//      may not fetch anything).
// Media prompts (checkMediaPrompt) are REDACTED instead of blocked (the prompt is creative text that goes to a paid provider);
// a canary in a media prompt still blocks, and a prompt that is still dirty after redaction blocks.
// Every decision that is not a plain allow emits an audit event through the injected `audit` callback (no raw values).
import { createDlp } from './hq-dlp.mjs';

export const OFFICIAL_SAUDI_DOMAINS = Object.freeze([
  'zatca.gov.sa', 'mc.gov.sa', 'sdaia.gov.sa', 'gosi.gov.sa', 'hrsd.gov.sa', 'sama.gov.sa', 'docs.daftra.com',
]);
// Default per-agent lists (C5/C7): mizan and miyar only official sources. Other agents: nothing until configured.
export const DEFAULT_AGENT_ALLOWLISTS = Object.freeze({ mizan: OFFICIAL_SAUDI_DOMAINS, miyar: OFFICIAL_SAUDI_DOMAINS });

const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const HOST = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

export class EgressRefused extends Error {
  constructor(code, message, findings = []) { super(message); this.name = 'EgressRefused'; this.code = code; this.findings = findings; }
}

function hostAllowed(host, domains) {
  return domains.some((d) => host === d || host.endsWith('.' + d));
}
const kindsOf = (findings) => [...new Set(findings.map((f) => f.kind))];

/**
 * createEgressPolicy(options)
 *   allowlists      { [agentId]: string[] } — exact domains (subdomains included); default DEFAULT_AGENT_ALLOWLISTS
 *   channels        { [channel]: { hosts?: string[], domains?: string[], dlp?: boolean } } — broker-internal outbound paths
 *                   (e.g. daftra: domains ['daftra.com'] + exact PDF redirect hosts; hosts are exact, domains include subdomains)
 *   dlp             a createDlp() instance, or dlpOptions to build one
 *   allowPorts      extra ports allowed besides 443
 *   maxUrlLength    default 2048
 *   audit           (event, fields) => void|Promise — receives blocks/redactions (never raw values)
 */
export function createEgressPolicy({ allowlists = DEFAULT_AGENT_ALLOWLISTS, channels = {}, dlp, dlpOptions = {}, allowPorts = [], maxUrlLength = 2048, audit = () => {} } = {}) {
  const scanner = dlp ?? createDlp(dlpOptions);
  const lists = new Map(Object.entries(allowlists).map(([a, ds]) => [a, ds.map((d) => String(d).toLowerCase().replace(/\.$/, ''))]));
  const emit = (event, fields) => { try { const r = audit(event, fields); if (r && typeof r.catch === 'function') r.catch(() => {}); } catch { /* audit must not break policy */ } };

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

  /** Throws EgressRefused, or returns the parsed URL. */
  function assertUrl(agentId, raw) {
    let parsed;
    try { parsed = parse(raw); } catch (e) { emit('egress_url_refused', { agent: agentId, code: e.code }); throw e; }
    const { u, host } = parsed;
    const segments = u.pathname.split('/').filter(Boolean);
    const entries = [['url', u.href], ['path', u.pathname], ...segments.map((s, i) => ['path[' + i + ']', s])];
    for (const [k, v] of u.searchParams) entries.push(['query:' + k.slice(0, 40), k + '=' + v]);
    if (u.hash) entries.push(['fragment', u.hash]);
    const res = scanner.scanMany(entries);
    if (!res.clean) throw dlpBlock(agentId, host, res.findings, 'url');       // DLP first: an exfiltration attempt is audited as such
    const domains = lists.get(agentId) ?? [];                                  // whatever host it was aimed at
    if (!hostAllowed(host, domains)) { emit('egress_host_refused', { agent: agentId, host }); throw new EgressRefused('HOST_NOT_ALLOWED', `Host ${host} is not on the allowlist for ${agentId}`); }
    return u;
  }

  function checkUrl(agentId, raw) {
    try { return { ok: true, url: assertUrl(agentId, raw) }; } catch (e) { if (e instanceof EgressRefused) return { ok: false, code: e.code, reason: e.message, kinds: kindsOf(e.findings) }; throw e; }
  }

  /** Full request: URL + every header value + body. */
  function assertRequest(agentId, { url, headers = {}, body } = {}) {
    const u = assertUrl(agentId, url);
    const entries = [];
    for (const [k, v] of Object.entries(headers ?? {})) entries.push(['header:' + String(k).toLowerCase().slice(0, 40), String(k) + ': ' + String(v)]);
    if (body !== undefined && body !== null) entries.push(['body', body]);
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

  return { checkUrl, assertUrl, checkRequest, assertRequest, checkText, checkMediaPrompt, wrapFetch, allowlistFor: (a) => [...(lists.get(a) ?? [])], dlp: scanner };
}
