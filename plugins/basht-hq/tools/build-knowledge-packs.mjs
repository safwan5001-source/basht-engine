#!/usr/bin/env node
// BASHT HQ P2 item 7 — knowledge seed packs for the control plane's owner-only POST /internal/v1/hq/knowledge/import
// (CP P2-C knowledge_import.py: {label, records[<=200]: {seed_key, version, scope_kind, tenant_id?, domain, title, body, source,
// confidence, sensitivity}}, all or nothing, with a leak check). Dev / lab tool; not loaded by the plugin.
//   node build-knowledge-packs.mjs --repo <root> --tenant <tenant-id> --tenant-names "Nebras,نبراس" --out <dir>
// GLOBAL pack: professional knowledge from the repo's skills/*/references/*.md, one record per `## ` section (domain from the skill).
// TENANT pack: docs/business/<dir>/*.md (the business plan), PII REMOVED with the broker's DLP redaction (IBAN, VAT, national id,
// mobile, e-mail) before it leaves the repo, scoped to --tenant. Local leak check BEFORE writing (the CP repeats its own):
//   global records: no DLP finding at all and none of the tenant's names / id; tenant records: no remaining DLP finding.
// Writes global.json, tenant-<id>.json (import bodies) and leak_check.json (counts only, never values). Exit 2 on any finding.
import { readFileSync, readdirSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, resolve, dirname, basename } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const DOMAIN_OF = { 'basht-accounting': 'accounting', 'basht-ads-campaigns': 'marketing.ads', 'basht-conversion-optimization': 'marketing.cro', 'basht-creative-direction': 'creative.direction',
  'basht-local-seo': 'marketing.seo', 'basht-market-intelligence': 'marketing.research', 'basht-marketing-automation': 'marketing.automation', 'basht-marketing-strategy': 'marketing.strategy',
  'basht-performance-analytics': 'marketing.analytics', 'basht-social-media': 'marketing.social', 'basht-video-creative': 'creative.video' };
const slug = (s) => (s.toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40) || createHash('sha256').update(s).digest('hex').slice(0, 10));
function sections(text, fallbackTitle) {
  const out = []; let cur = { title: fallbackTitle, lines: [] };
  for (const line of text.split('\n')) {
    const m = /^##\s+(.+)$/.exec(line);
    if (m) { if (cur.lines.join('\n').trim()) out.push(cur); cur = { title: m[1].trim(), lines: [] }; } else cur.lines.push(line);
  }
  if (cur.lines.join('\n').trim()) out.push(cur);
  return out.map((s) => ({ title: s.title.slice(0, 300), body: s.lines.join('\n').trim().slice(0, 20000) }));
}
export async function buildPacks({ repo, tenant, tenantNames = [] }) {
  const { createDlp } = await import(resolve(here, '../lib/vendor/hq-dlp.mjs'));
  const dlp = createDlp({ customerNames: [] });
  const global = []; const tenantRecs = []; const check = { global: { records: 0, findings: 0, tenant_name_hits: 0 }, tenant: { records: 0, redacted: 0 }, used: [] };
  for (const skill of Object.keys(DOMAIN_OF)) {
    const dir = join(repo, 'skills', skill, 'references'); if (!existsSync(dir)) continue;
    for (const f of readdirSync(dir).filter((x) => x.endsWith('.md')).sort()) {
      if (/ACCEPTANCE_TESTS/i.test(f)) continue;                                   // test catalogues are not knowledge
      for (const s of sections(readFileSync(join(dir, f), 'utf8'), basename(f, '.md'))) {
        global.push({ seed_key: `skill.${skill.replace(/^basht-/, '')}.${slug(basename(f, '.md'))}.${slug(s.title)}`.slice(0, 100), version: 1, scope_kind: 'global', domain: DOMAIN_OF[skill], title: s.title, body: s.body,
          source: `repo:skills/${skill}/references/${f}`, confidence: 'medium', sensitivity: 'internal' });
      }
      check.used.push(`skills/${skill}/references/${f}`);
    }
  }
  const lowerNames = [tenant, ...tenantNames].filter(Boolean).map((n) => n.toLowerCase());
  for (const r of global) {
    check.global.records++;
    const all = [r.title, r.body, r.source, r.domain].join('\n');
    check.global.findings += dlp.scan(all).findings.length;
    if (lowerNames.some((n) => all.toLowerCase().includes(n))) check.global.tenant_name_hits++;
  }
  const bdir = join(repo, 'docs', 'business');
  for (const d of existsSync(bdir) ? readdirSync(bdir).sort() : []) {
    for (const f of readdirSync(join(bdir, d)).filter((x) => x.endsWith('.md')).sort()) {
      for (const s of sections(readFileSync(join(bdir, d, f), 'utf8'), basename(f, '.md'))) {
        const red = dlp.redact(s.body); const redTitle = dlp.redact(s.title);
        check.tenant.redacted += red.findings.length + redTitle.findings.length;
        if (red.residual.length + redTitle.residual.length) { check.tenant.dropped_residual = (check.tenant.dropped_residual ?? 0) + 1; continue; }   // still dirty after redaction: never exported
        tenantRecs.push({ seed_key: `business.${slug(d)}.${slug(basename(f, '.md'))}.${slug(s.title)}`.slice(0, 100), version: 1, scope_kind: 'tenant', tenant_id: tenant, domain: 'business.plan',
          title: redTitle.text.slice(0, 300) || 'section', body: red.text.slice(0, 20000), source: `repo:docs/business/${d}/${f}`, confidence: 'medium', sensitivity: 'confidential' });
        check.tenant.records++;
      }
      check.used.push(`docs/business/${d}/${f}`);
    }
  }
  check.ok = check.global.findings === 0 && check.global.tenant_name_hits === 0 && tenantRecs.every((x) => dlp.scan(x.title + '\n' + x.body).findings.length === 0);
  return { global: { label: 'basht-global-professional-v1', records: global.slice(0, 200) }, tenant: { label: `basht-${tenant}-business-v1`, records: tenantRecs.slice(0, 200) }, check };
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const arg = (k) => { const i = process.argv.indexOf('--' + k); return i > 0 ? process.argv[i + 1] : undefined; };
  const r = await buildPacks({ repo: resolve(arg('repo') ?? join(here, '../../..')), tenant: arg('tenant') ?? 'nebras-tumouh', tenantNames: String(arg('tenant-names') ?? '').split(',').filter(Boolean) });
  const out = resolve(arg('out') ?? '.'); mkdirSync(out, { recursive: true });
  writeFileSync(join(out, 'global.json'), JSON.stringify(r.global, null, 1)); writeFileSync(join(out, `tenant-${r.tenant.records[0]?.tenant_id ?? 'x'}.json`), JSON.stringify(r.tenant, null, 1));
  writeFileSync(join(out, 'leak_check.json'), JSON.stringify(r.check, null, 1));
  console.log(JSON.stringify({ global: r.global.records.length, tenant: r.tenant.records.length, check: { ...r.check, used: r.check.used.length } }));
  process.exit(r.check.ok ? 0 : 2);
}
