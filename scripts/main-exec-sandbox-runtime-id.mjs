#!/usr/bin/env node
// Prints the directory name OpenClaw 2026.11.10's SSH sandbox backend uses for a sandbox runtime:
//   remote workspace = <sandbox.ssh.workspaceRoot>/<runtimeId>/workspace
// Mirrors dist/shared-*.mjs resolveSandboxScopeKey + dist/ssh-backend-*.mjs buildRemoteShellRuntimeId.
//
// BASHT uses scope "shared" for main (docs/HQ-MAIN-EXEC-SANDBOX.md): its scope key is the constant "shared", so the runtime id is
// constant too and main's HOST workspace can be configured to the very same real directory as the remote one (same path, same
// files, same memory; the SSH backend refuses symlinks anywhere in that path). Scope "agent" hashes the workspace path into the
// id, so host and remote paths can never coincide; it is printed only for diagnostics.
// If a future OpenClaw changes the id, OpenClaw looks for another directory and tries to SEED a copy there; the sandbox user
// cannot create entries under the root-owned workspaceRoot, so exec fails closed instead (verified in the P2 Track S lab).
// usage: main-exec-sandbox-runtime-id.mjs shared
//        main-exec-sandbox-runtime-id.mjs agent <agentId> <absolute workspace path>
import { createHash } from 'node:crypto';
import { isAbsolute, resolve } from 'node:path';

const sha = (s) => createHash('sha256').update(s).digest('hex');

/** buildRemoteShellRuntimeId(scopeKey) of OpenClaw 2026.11.10 */
export function runtimeIdForScopeKey(scopeKey) {
  const t = String(scopeKey).trim() || 'session';
  if (/:workspace:[a-f0-9]{32}$/i.test(t)) return `openclaw-ssh-workspace-${sha(t).slice(0, 32)}`;
  const n = t.toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 32);
  const r = Array.from(t).reduce((e, ch) => ((e * 33) ^ ch.charCodeAt(0)) >>> 0, 5381);
  return `openclaw-ssh-${n || 'session'}-${r.toString(16).slice(0, 8)}`;
}

export function sharedRuntimeId() { return runtimeIdForScopeKey('shared'); }

export function agentRuntimeId(agentId, workspaceDir) {
  if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(agentId)) throw new Error('invalid agent id');
  if (!isAbsolute(workspaceDir)) throw new Error('workspace path must be absolute');
  return runtimeIdForScopeKey(`agent:${agentId}:workspace:${sha(resolve(workspaceDir)).slice(0, 32)}`);
}

if (process.argv[1] && import.meta.url === new URL('file://' + resolve(process.argv[1])).href) {
  const [mode, agentId, ws] = process.argv.slice(2);
  try {
    if (mode === 'shared') process.stdout.write(sharedRuntimeId() + '\n');
    else if (mode === 'agent') process.stdout.write(agentRuntimeId(agentId, ws) + '\n');
    else throw new Error('usage: main-exec-sandbox-runtime-id.mjs shared | agent <agentId> <workspace>');
  } catch (e) { process.stderr.write(e.message + '\n'); process.exit(2); }
}
