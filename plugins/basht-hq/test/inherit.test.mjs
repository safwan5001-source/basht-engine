// P2 item 7: inherited-skills installer (repo skills/ is the single source; never main) and knowledge seed packs (leak-checked).
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, rm, readFile, readdir, symlink } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { installInherited, parseSkill } from '../tools/inherit-skills.mjs';
import { buildPacks } from '../tools/build-knowledge-packs.mjs';

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
const plan = JSON.parse(readFileSync(join(repo, 'plugins/basht-hq/tools/inheritance.json'), 'utf8'));

test('inherit-skills: C2 plan installed from repo skills/ with adapters; no scripts; main and overlaps refused; idempotent; foreign dirs untouched', async () => {
  const base = await mkdtemp(join(tmpdir(), 'basht-inherit-'));
  try {
    const ws = {}; for (const a of ['main', 'mizan', 'miyar', 'rawaj', 'ibdaa', 'mimar']) { ws[a] = join(base, a); await mkdir(ws[a]); }
    const r = installInherited({ repo, plan: { ...plan, agents: { ...plan.agents, main: [{ skill: 'basht-daftra', adapter: 'daftra-read-only' }] } }, workspaces: { ...ws, evil: ws.main }, mainWorkspace: ws.main });
    assert.deepEqual(r.refused.map((x) => x.agent), ['main']);
    assert.deepEqual(r.agents.mizan.skills, ['basht-daftra', 'basht-accounting']);
    assert.equal(r.agents.rawaj.skills.length, 9); assert.deepEqual(r.agents.ibdaa.skills, ['basht-creative-direction', 'basht-video-creative']); assert.deepEqual(r.agents.mimar.skills, []);
    assert.deepEqual(await readdir(ws.main), [], 'nothing written into main\'s workspace');
    const md = await readFile(join(ws.mizan, 'skills/basht-daftra/SKILL.md'), 'utf8');
    assert.match(md, /broker__daftra_propose/); assert.doesNotMatch(md.split('---')[1], /requires/, 'no shell requirement');
    assert.equal(parseSkill(md).front.name, 'basht-daftra');
    assert.match(await readFile(join(ws.miyar, 'skills/basht-daftra/SKILL.md'), 'utf8'), /READ ONLY/);
    assert.ok(!(await readdir(join(ws.mizan, 'skills/basht-daftra'))).includes('scripts'), 'scripts are never copied');
    const man = JSON.parse(await readFile(join(ws.mizan, 'skills/basht-daftra/INHERITED.json'), 'utf8'));
    assert.match(man.files['SKILL.md'], /^[0-9a-f]{64}$/); assert.ok(man.excluded.some((f) => f.startsWith('scripts/')));
    assert.equal(installInherited({ repo, plan, workspaces: { mizan: ws.mizan } }).refused.length, 0, 're-run replaces installer-owned dirs');
    await mkdir(join(ws.ibdaa, 'skills/basht-video-creative-x'), { recursive: true });
    await rm(join(ws.ibdaa, 'skills/basht-video-creative'), { recursive: true }); await mkdir(join(ws.ibdaa, 'skills/basht-video-creative'));
    assert.equal(installInherited({ repo, plan, workspaces: { ibdaa: ws.ibdaa } }).refused[0].why, 'destination exists and is not installer-owned');
    await symlink(ws.main, join(base, 'link')); assert.equal(installInherited({ repo, plan, workspaces: { mizan: join(base, 'link') } }).refused[0].why, 'workspace missing or a symlink');
  } finally { await rm(base, { recursive: true, force: true }); }
});

test('knowledge seed packs: global records carry no DLP finding and no tenant name; tenant records are PII-redacted; CP import shape', async () => {
  const r = await buildPacks({ repo, tenant: 'nebras-tumouh', tenantNames: ['nebras', 'نبراس'] });
  assert.equal(r.check.ok, true, JSON.stringify(r.check));
  assert.ok(r.global.records.length > 10 && r.global.records.length <= 200); assert.ok(r.tenant.records.length > 0);
  const keys = ['seed_key', 'version', 'scope_kind', 'domain', 'title', 'body', 'source', 'confidence', 'sensitivity'];
  for (const x of r.global.records) { assert.deepEqual(Object.keys(x).sort(), [...keys].sort()); assert.match(x.seed_key, /^[a-z0-9][a-z0-9_.:-]{1,99}$/); assert.match(x.domain, /^[a-z][a-z0-9_.-]{1,40}$/); }
  for (const x of r.tenant.records) { assert.equal(x.tenant_id, 'nebras-tumouh'); assert.equal(x.scope_kind, 'tenant'); }
  assert.equal(new Set(r.global.records.map((x) => x.seed_key)).size, r.global.records.length, 'unique seed keys');
});
