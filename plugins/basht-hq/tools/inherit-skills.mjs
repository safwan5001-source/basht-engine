#!/usr/bin/env node
// BASHT HQ P2 item 7 — install the inherited skills into NEW agents' workspaces (dev / lab tool; not loaded by the plugin).
//
//   node inherit-skills.mjs --repo <repo root> --workspaces '{"mizan":"/abs/ws",...}' [--main-workspace /abs] [--plan inheritance.json]
//                           [--dry-run] [--json]
// Source: the repo's skills/<name>/ (the SINGLE source of truth; never main's live/synced copy). For each (agent, skill) of the plan it
// writes <workspace>/skills/<name>/: SKILL.md (frontmatter kept, `requires` dropped — new agents have no shell — and an ADAPTER section
// mapping the skill to that agent's broker tools inserted before the original body), the references/ text files, never scripts/
// (new agents cannot execute them; a copy would only be dead weight), and INHERITED.json (source path + sha256 of every source file,
// adapter id, installer version) so drift from the repo is detectable. main is never a target: an agent id `main`, or a workspace
// equal to / inside / containing --main-workspace, is refused; so are symlinks on the destination path. Re-running replaces only
// directories that carry INHERITED.json (installer-owned); anything else is refused. Prints the per-agent `skills` list to put in
// agents.entries.<id>.skills (that list is the agent's FINAL skill set in OpenClaw).
import { readFileSync, readdirSync, lstatSync, mkdirSync, writeFileSync, rmSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, resolve, relative, dirname, isAbsolute } from 'node:path';
import { fileURLToPath } from 'node:url';

export const INSTALLER_VERSION = 'basht-hq-inherit-v1';
const sha = (b) => createHash('sha256').update(b).digest('hex');
const inside = (child, parent) => { const r = relative(parent, child); return r === '' || (!r.startsWith('..') && !isAbsolute(r)); };
const TEXT = /\.(md|txt|json|csv|ya?ml)$/i;

function walk(dir, base = dir, out = []) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isSymbolicLink()) throw new Error('symlink in skill source: ' + relative(base, p));
    if (e.isDirectory()) walk(p, base, out); else if (e.isFile()) out.push(relative(base, p));
  }
  return out.sort();
}

/** SKILL.md -> { front: {name, description, emoji}, body } (the repo's frontmatter: name, description, optional metadata block). */
export function parseSkill(text) {
  const m = /^---\n([\s\S]*?)\n---\n?([\s\S]*)$/.exec(text);
  if (!m) throw new Error('SKILL.md has no frontmatter');
  const fm = m[1];
  const name = /^name:\s*(.+)$/m.exec(fm)?.[1]?.trim();
  const descLine = /^description:\s*(.+)$/m.exec(fm)?.[1]?.trim();
  const emoji = /"emoji"\s*:\s*"([^"]+)"/.exec(fm)?.[1] ?? null;
  if (!name || !descLine) throw new Error('SKILL.md frontmatter needs name and description');
  return { front: { name, description: descLine, emoji }, body: m[2] };
}

export function renderSkill({ name, description, emoji }, body, { agent, adapterId, adapterText, sourceSha }) {
  const meta = emoji ? `metadata:\n  { "openclaw": { "emoji": ${JSON.stringify(emoji)} } }\n` : '';
  return `---\nname: ${name}\ndescription: ${description}\n${meta}---\n`
    + `<!-- BASHT HQ: inherited from the repo's skills/${name}/SKILL.md (sha256 ${sourceSha}) for agent ${agent}; adapter ${adapterId}. Do not edit here: change the repo skill and re-run the installer. -->\n\n`
    + `## How this skill works for ${agent} (BASHT HQ adapter)\n\n${adapterText}\n\n---\n\n${body}`;
}

export function installInherited({ repo, plan, workspaces, mainWorkspace = null, dryRun = false }) {
  const report = { installer: INSTALLER_VERSION, agents: {}, refused: [] };
  const skillsRoot = join(repo, 'skills');
  for (const [agent, items] of Object.entries(plan.agents)) {
    const ws = workspaces[agent];
    if (!ws) continue;
    if (agent === 'main') { report.refused.push({ agent, why: 'main is never a target' }); continue; }
    const w = resolve(ws);
    if (!isAbsolute(ws)) { report.refused.push({ agent, why: 'workspace must be absolute' }); continue; }
    if (mainWorkspace && (inside(w, resolve(mainWorkspace)) || inside(resolve(mainWorkspace), w))) { report.refused.push({ agent, why: 'workspace overlaps main\'s workspace' }); continue; }
    if (!existsSync(w) || lstatSync(w).isSymbolicLink() || !lstatSync(w).isDirectory()) { report.refused.push({ agent, why: 'workspace missing or a symlink' }); continue; }
    const installed = [];
    for (const { skill, adapter } of items) {
      const src = join(skillsRoot, skill);
      const adapterText = plan.adapters[adapter];
      if (!adapterText) throw new Error('unknown adapter ' + adapter);
      const files = walk(src).filter((f) => !f.startsWith('scripts/') && (f === 'SKILL.md' || (f.startsWith('references/') && TEXT.test(f))));
      const skillMd = readFileSync(join(src, 'SKILL.md'), 'utf8');
      const { front, body } = parseSkill(skillMd);
      if (front.name !== skill) throw new Error(`skills/${skill}: frontmatter name ${front.name} differs`);
      const dest = join(w, 'skills', skill);
      for (const p of [join(w, 'skills'), dest]) if (existsSync(p) && lstatSync(p).isSymbolicLink()) throw new Error('refusing symlink ' + p);
      if (existsSync(dest) && !existsSync(join(dest, 'INHERITED.json'))) { report.refused.push({ agent, skill, why: 'destination exists and is not installer-owned' }); continue; }
      const manifest = { installer: INSTALLER_VERSION, agent, skill, adapter, source: 'skills/' + skill, files: {} };
      for (const f of files) manifest.files[f] = sha(readFileSync(join(src, f)));
      manifest.excluded = walk(src).filter((f) => !files.includes(f));
      if (!dryRun) {
        rmSync(dest, { recursive: true, force: true });
        mkdirSync(dest, { recursive: true, mode: 0o755 });
        writeFileSync(join(dest, 'SKILL.md'), renderSkill(front, body, { agent, adapterId: adapter, adapterText, sourceSha: manifest.files['SKILL.md'] }));
        for (const f of files.filter((x) => x !== 'SKILL.md')) { mkdirSync(dirname(join(dest, f)), { recursive: true }); writeFileSync(join(dest, f), readFileSync(join(src, f))); }
        writeFileSync(join(dest, 'INHERITED.json'), JSON.stringify(manifest, null, 1) + '\n');
      }
      installed.push({ skill, adapter, files: files.length, excluded: manifest.excluded.length });
    }
    report.agents[agent] = { workspace: w, skills: installed.map((i) => i.skill), installed };
  }
  return report;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const arg = (k) => { const i = process.argv.indexOf('--' + k); return i > 0 ? process.argv[i + 1] : undefined; };
  const here = dirname(fileURLToPath(import.meta.url));
  const plan = JSON.parse(readFileSync(arg('plan') ?? join(here, 'inheritance.json'), 'utf8'));
  const r = installInherited({ repo: resolve(arg('repo') ?? join(here, '../../..')), plan, workspaces: JSON.parse(arg('workspaces') ?? '{}'), mainWorkspace: arg('main-workspace') ?? null, dryRun: process.argv.includes('--dry-run') });
  console.log(JSON.stringify(r, null, process.argv.includes('--json') ? 0 : 1));
  process.exit(r.refused.length ? 2 : 0);
}
