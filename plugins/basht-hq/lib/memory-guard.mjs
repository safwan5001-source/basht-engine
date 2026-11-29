// basht-hq — memory guard for the NEW agents' workspaces (P2 item 3, the compensating control for global dreaming in TD-A).
//
// OpenClaw's memory-core dreaming is global (no per-agent scope in 2026.11.10) and writes, WITHOUT any agent tool, into every configured
// agent's workspace: DREAMS.md / dreams.md, memory/dreaming/<phase>/*.md, memory/.dreams/** (the derived session corpus) and promotions
// into MEMORY.md; it may also add managed blocks to existing daily notes memory/YYYY-MM-DD.md. A new agent's workspace is provisioned
// with NO memory (R3 §6: no write tools, no memory tools, tenant notes live in the control plane), so ANY of these artifacts there is
// by definition unwanted, and a tenant-A line in it could reach a later tenant-B task (R3 E-10).
// This guard runs inside the Gateway (gateway_start, every `intervalMs`, default 60 s, plus once at start) and, for each configured
// new agent (NEVER main; a workspace equal to main's is refused), MOVES those artifacts out of the workspace into a 0700 quarantine
// directory (default <OPENCLAW_STATE_DIR>/basht-hq/memory-quarantine/<agent>/<UTC stamp>/), with a manifest (path, size, sha256), and
// logs `hq_memory_quarantine` (counts and digests only, never content). Empty daily notes (the flush's empty file, R3 E-11) are left.
// Moving the files also defeats re-promotion: the deep phase rehydrates candidates from the live files and skips missing ones.
// It never reads or touches main's workspace, and it never deletes anything (the owner reviews the quarantine).
import { createHash } from 'node:crypto';
import { lstat, mkdir, readdir, readFile, rename, writeFile, rm } from 'node:fs/promises';
import { join, relative, resolve, sep, dirname, isAbsolute } from 'node:path';

const DAILY = /^\d{4}-\d{2}-\d{2}\.md$/;
const ROOT_ARTIFACTS = ['DREAMS.md', 'dreams.md', 'MEMORY.md', 'memory.md'];

async function exists(p) { try { return await lstat(p); } catch { return null; } }
async function walk(dir, out = []) {
  let entries; try { entries = await readdir(dir, { withFileTypes: true }); } catch { return out; }
  for (const e of entries) {
    const p = join(dir, e.name);
    if (e.isSymbolicLink()) { out.push({ path: p, symlink: true }); continue; }
    if (e.isDirectory()) await walk(p, out); else if (e.isFile()) out.push({ path: p });
  }
  return out;
}
/** child is parent itself or below it */
const inside = (child, parent) => { const r = relative(parent, child); return r === '' || (!r.startsWith('..') && !isAbsolute(r)); };

/** The files a scan would quarantine in one workspace: [{ path, rel, reason }]. */
export async function findMemoryArtifacts(workspace, { allowMemoryMd = [] } = {}) {
  const found = [];
  for (const name of ROOT_ARTIFACTS) {
    const p = join(workspace, name); const st = await exists(p);
    if (!st) continue;
    if (name.toLowerCase() === 'memory.md' && st.isFile() && allowMemoryMd.length) {
      const h = createHash('sha256').update(await readFile(p)).digest('hex');
      if (allowMemoryMd.includes(h)) continue;                                      // the provisioned, pinned MEMORY.md (if any)
    }
    found.push({ path: p, rel: name, reason: name.toLowerCase().startsWith('dream') ? 'dream_diary' : 'memory_promotion' });
  }
  const mem = join(workspace, 'memory');
  if (await exists(mem)) {
    for (const f of await walk(mem)) {
      const rel = relative(workspace, f.path);
      const parts = rel.split(sep);
      if (f.symlink) { found.push({ path: f.path, rel, reason: 'symlink' }); continue; }
      if (parts.length === 2 && DAILY.test(parts[1])) { const st = await exists(f.path); if (st && st.size === 0) continue; found.push({ path: f.path, rel, reason: 'daily_note' }); continue; }
      found.push({ path: f.path, rel, reason: parts[1] === '.dreams' ? 'session_corpus' : parts[1] === 'dreaming' ? 'dream_report' : 'memory_file' });
    }
  }
  return found;
}

export function createMemoryGuard({ agents = {}, mainAgentId = 'main', mainWorkspace = null, quarantineDir, intervalMs = 60_000, allowMemoryMd = {}, log = () => {}, now = Date.now, setInt = setInterval, clearInt = clearInterval } = {}) {
  const targets = [];
  const refused = [];
  for (const [agent, ws] of Object.entries(agents ?? {})) {
    if (agent === mainAgentId) { refused.push({ agent, why: 'main is never scanned' }); continue; }
    if (typeof ws !== 'string' || !ws.startsWith('/')) { refused.push({ agent, why: 'workspace must be an absolute path' }); continue; }
    const w = resolve(ws);
    if (mainWorkspace && (inside(resolve(mainWorkspace), w) || inside(w, resolve(mainWorkspace)))) { refused.push({ agent, why: 'workspace overlaps main\'s workspace' }); continue; }
    if (quarantineDir && inside(resolve(quarantineDir), w)) { refused.push({ agent, why: 'quarantine directory is inside the workspace' }); continue; }
    targets.push({ agent, workspace: w });
  }
  let timer = null; let running = null;
  const stats = { scans: 0, quarantined: 0, errors: 0 };

  async function scanOnce() {
    if (running) return running;
    running = (async () => {
      const report = [];
      stats.scans++;
      for (const { agent, workspace } of targets) {
        let found;
        try { found = await findMemoryArtifacts(workspace, { allowMemoryMd: allowMemoryMd[agent] ?? [] }); } catch { stats.errors++; continue; }
        if (!found.length) continue;
        if (!quarantineDir) { log({ evt: 'hq_memory_artifacts_found', agent, count: found.length, reasons: [...new Set(found.map((f) => f.reason))] }); report.push({ agent, found: found.length, moved: 0 }); continue; }
        const stamp = new Date(now()).toISOString().replace(/[:.]/g, '-');
        const dest = join(quarantineDir, agent, stamp);
        const manifest = [];
        try { await mkdir(dest, { recursive: true, mode: 0o700 }); } catch { stats.errors++; continue; }
        for (const f of found) {
          try {
            const st = await lstat(f.path);
            const digest = st.isFile() ? createHash('sha256').update(await readFile(f.path)).digest('hex') : null;
            const to = join(dest, f.rel);
            await mkdir(dirname(to), { recursive: true, mode: 0o700 });
            try { await rename(f.path, to); }
            catch (e) { if (e.code !== 'EXDEV') throw e; await writeFile(to, await readFile(f.path), { mode: 0o600 }); await rm(f.path, { force: true }); }
            manifest.push({ rel: f.rel, reason: f.reason, size: st.size, sha256: digest });
            stats.quarantined++;
          } catch { stats.errors++; }
        }
        await writeFile(join(dest, 'MANIFEST.json'), JSON.stringify({ agent, workspace, at: new Date(now()).toISOString(), files: manifest }, null, 1), { mode: 0o600 }).catch(() => { stats.errors++; });
        log({ evt: 'hq_memory_quarantine', agent, moved: manifest.length, reasons: [...new Set(manifest.map((m) => m.reason))], digests: manifest.map((m) => (m.sha256 ?? '').slice(0, 16)).slice(0, 20) });
        report.push({ agent, found: found.length, moved: manifest.length, dest });
      }
      return report;
    })();
    try { return await running; } finally { running = null; }
  }

  return {
    targets, refused, stats, scanOnce,
    start() { if (timer || !targets.length) return; scanOnce().catch(() => {}); timer = setInt(() => { scanOnce().catch(() => {}); }, Math.max(5_000, intervalMs)); timer?.unref?.(); },
    stop() { if (timer) { clearInt(timer); timer = null; } },
  };
}

/** Workspaces of the configured new agents from the OpenClaw config (agents.entries.<id>.workspace), main excluded. */
export function newAgentWorkspacesFromConfig(config, { mainAgentId = 'main', only } = {}) {
  const out = {};
  const entries = config?.agents?.entries ?? {};
  for (const [id, e] of Object.entries(entries)) {
    if (id === mainAgentId || (Array.isArray(only) && !only.includes(id))) continue;
    if (typeof e?.workspace === 'string' && e.workspace.startsWith('/')) out[id] = e.workspace;
  }
  return out;
}
