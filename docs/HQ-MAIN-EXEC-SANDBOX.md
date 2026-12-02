# HQ main exec sandbox (DEC-05 / R4 H2) — Track S

Status: **code shipped INERT. No change is applied to production. Basht's model, settings, memory and workspace are untouched by this
branch.** Nothing runs unless an operator sets `BASHT_MAIN_EXEC_SANDBOX=1` *and* applies the config below. Roll out on a staging
volume first (canary), never directly on production.

## Problem
`main` runs `exec` (and read/write/edit) as the Gateway OS user. A prompt-injected or misbehaving `main` can therefore read the
Gateway's `/proc/<pid>/environ`, `openclaw.json`, the state DB, other agents' workspaces, and obtain the Gateway admin token, the TD-A
control-plane key (`BASHT_HQ_CP_SECRET`), the broker attestation key (`BASHT_HQ_GATEWAY_SECRET`) and provider keys. That defeats the
identity guarantees of the HQ control plane (R4 H2).

## Design (decided)
Same container, **privilege separation by OS user**, using OpenClaw's own `sandbox.backend: "ssh"` for the agent `main` only:

```
Gateway (uid openclaw) --ssh 127.0.0.1:2222, per-boot key--> sshd (root, loopback) --ForceCommand, env -i--> exec as uid basht-sbx
```
* `basht-sbx` is key-only, belongs to group `basht-ws` only, no sudo. The Gateway user is also in `basht-ws`.
* `/data` becomes `openclaw:basht-ws 0710` (traverse only). Every other top-level entry of `/data` (state dir, `claude/`, other agents'
  workspaces, backups) is `0700` for the Gateway user: invisible to the sandbox user. `openclaw.json*` are `0600`. Homebrew stays
  readable/executable but not writable (a writable brew prefix would let the sandbox plant binaries on the Gateway PATH).
* `main`'s workspace moves (atomic rename, nothing copied, symlink left at the old path) to the SSH backend's own remote path
  `/data/.basht-sandbox/<runtimeId>/workspace` (scope `shared` makes the id a constant). Host path == remote path, so memory files,
  bootstrap files, `memory_search`, dreaming and the sandboxed tools all see the same files. The sandbox root is root-owned: if the id ever
  changes OpenClaw cannot seed a divergent copy and exec **fails closed**.
* SSH keys are generated at **every boot** under `/run/basht-sandbox` (never on the volume, never committed). Client key readable by the
  Gateway user only; host key by root only; `known_hosts` pins this boot's key; `StrictHostKeyChecking` stays on.
* sshd: loopback only, `AllowUsers basht-sbx`, pubkey only, no forwarding/tty/agent/rc/user env, `ForceCommand` wrapper with
  `env -i` (PATH, HOME, USER, LANG only). The Gateway multiplexes its SSH sessions over one ControlMaster (socket in a directory only the
  Gateway user can enter): exec overhead ~0.2 s instead of ~1.6 s.
* Environment: the sandboxed exec gets only `{PATH, HOME…}` + what plugin `basht-main-exec-env` (hook `resolve_exec_env`) forwards:
  an explicit allowlist (default: main's own broker bearer + broker/Daftra base URLs + TZ/LANG) minus a **hard deny** that no config can
  override (OPENCLAW_*, BASHT_HQ_*, provider keys, cloud creds, anything *SECRET/PASSWORD/API_KEY…*, setup password, app-bridge, Daftra
  write/approval secrets). Forwarding happens only for `host==="sandbox"` and only for the listed agents.
* `tools.elevated.enabled=false` for main (otherwise `exec elevated`/`host:"gateway"` would leave the sandbox: verified refused).
* Gateway-written files in the shared workspace (dreaming: `DREAMS.md`, `MEMORY.md` promotions, `memory/*.md`) are created `0600`; the
  `supervise` loop (every 5 s) re-opens them for the group through an `O_NOFOLLOW` helper that runs **as the Gateway user**, and
  chmods the sandbox user's own new files the same way (run as that user). Both are symlink-safe.

## Workspace guard (P3-S M2): planted symlinks and identity files
Threat: the sandbox user can write main's workspace, so it can plant a symlink there (`memory/x.md -> /data/.openclaw/openclaw.json`,
`AGENTS.md -> ...`, `skills/x/SKILL.md -> ...`, `memory -> /data/.openclaw`) hoping a Gateway-side reader (bootstrap/context files,
`memory_get`/`memory_search`/indexer, dreaming, skills loader, `agents.files.*`) follows it as the Gateway user and puts a Gateway-only
file into the model context. Lab result on OpenClaw 2026.11.10 (`BASHT_HQ_Lab/p3/reports/P3_S_M2_symlink_identity.md`): **no reader followed
a link** (all refuse symlink path components; 0 canary hits in prompts, index, state DB, logs, workspace). The supervisor nevertheless
runs, every tick and once at `prepare`, a scan **as the Gateway user** (same `O_NOFOLLOW` fd walk as the mode normalizer):
* a symlink whose target resolves **outside** the workspace is **moved** (rename; never read, followed or deleted) into
  `$DATA_DIR/.basht-sandbox-audit/quarantine/` (Gateway-owned 0700, unreachable for the sandbox user) and logged to the supervisor log and
  `events.jsonl` (path, target, resolved target, planting uid). Links that stay inside the workspace are left alone.
  `BASHT_SBX_SYMLINK_POLICY=private` (default) keeps an outside link whose target is world-accessible (e.g. a venv's `python ->
  /usr/bin/python3`: it gives the sandbox user nothing it lacks); `strict` quarantines every outside link.
* sha256 of `AGENTS/SOUL/IDENTITY/USER/TOOLS/HEARTBEAT/BOOTSTRAP.md` and `skills/*/SKILL.md` is recorded (`identity-sha256.json`) and every
  add/change/remove is logged (`identity-added|changed|removed`, old/new hash, file owner uid). **Detection only**: main edits these files
  on owner request, so nothing is blocked or reverted. `MEMORY.md` and `memory/*` change constantly and are not hashed.
* `main-exec-sandbox.sh guard` runs the same scan once; `status` shows the number of quarantined links. Review `events.jsonl` after the
  staging canary; an `identity-changed` you did not ask for is the signal.
Residual: a planted link lives up to one tick (5 s) before it is moved (readers refuse it meanwhile); the sandbox user can still rewrite
identity files and add skills (that is by design, see above), and replacing an identity file by a symlink makes OpenClaw treat it as
missing until the next tick.

## What is NOT changed
* Other agents (mizan etc.) keep running as before. Provider calls, channels, the Gateway token, the HQ plugin: unchanged.
* Basht's model, fallbacks, prompts, persona files, memory contents: untouched. Migration only renames the directory.
* `/data/workspace` keeps working through a compatibility symlink.

## Enabling (staging canary first)
1. Deploy the image from this branch to a **staging** service with a copy/fresh volume. Nothing changes yet.
2. Set `BASHT_MAIN_EXEC_SANDBOX=1` (service variable; not a secret). Boot. Logs show `moved /data/workspace -> /data/.basht-sandbox/...`
   and the config the script wants. Exec of main still runs as before until the config is applied.
3. Apply the config (owner, via the usual config path; the script prints the exact paths):
```jsonc
{
  "agents": {
    "defaults": { "sandbox": { "ssh": {
      "target": "basht-sbx@127.0.0.1:2222", "command": "/run/basht-sandbox/bin/ssh", "workspaceRoot": "/data/.basht-sandbox",
      "identityFile": "/run/basht-sandbox/client/id_ed25519", "knownHostsFile": "/run/basht-sandbox/client/known_hosts",
      "strictHostKeyChecking": true, "updateHostKeys": false } } },
    "entries": { "main": {
      "workspace": "/data/.basht-sandbox/openclaw-ssh-shared-8198076c/workspace",   // = `main-exec-sandbox.sh workspace-dir`
      "sandbox": { "mode": "all", "backend": "ssh", "scope": "shared", "workspaceAccess": "rw" },
      "tools": { "elevated": { "enabled": false },
        // the sandbox tool policy is a DENY-BY-DEFAULT allowlist: keep memory/web/media tools available to main
        "sandbox": { "tools": { "alsoAllow": ["group:memory", "group:web", "group:media", "message", "cron", "tts", "image_generate", "pdf", "bundle-mcp"] } } } } }
  },
  "plugins": {
    "load": { "paths": ["/app/plugins/basht-main-exec-env"] },
    "entries": { "basht-main-exec-env": { "enabled": true, "config": {
      "agents": ["main"],
      "allow": ["DAFTRA_BASE_URL", "DAFTRA_BROKER_URL", "DAFTRA_BROKER_TOKEN", "TZ", "LANG"],
      "set": { "OPENCLAW_WORKSPACE_DIR": "/data/.basht-sandbox/openclaw-ssh-shared-8198076c/workspace" } } } }
  }
}
```
   Do not set the Gateway's `OPENCLAW_WORKSPACE_DIR` yourself: the entrypoint exports the real path.
4. Canary checklist on staging (all must hold, then keep it a day): `id` in exec = `basht-sbx`; secrets probe (env, `/proc/*/environ`,
   `openclaw.json`, state dir, other workspaces) all denied; `daftra-cli` read through the broker; transport leads; `ffmpeg -version`;
   `python3`; `git`; `curl` to the broker; Chromium PDF; write/edit `MEMORY.md`, `memory_search` finds the new text; dreaming run, then
   the sandbox can still read `DREAMS.md`; kill sshd => exec **errors** (never runs on the host); `main-exec-sandbox.sh status`.
5. Only then plan production, with the owner present and a Railway volume snapshot taken first.

## Rollback
1. Remove the `sandbox` block / `workspace` of `agents.entries.main`, the `plugins` entries above, set `BASHT_MAIN_EXEC_SANDBOX` to `0` or delete it.
2. Stop the Gateway, run `main-exec-sandbox.sh unmigrate` (moves the workspace back to `/data/workspace`, mode 0700, group openclaw), boot.
   The entrypoint's `chown -R openclaw:openclaw /data` + `chmod 700 /data` then restore the previous layout by themselves.
   Per-boot keys disappear with the container; nothing persists on the volume besides `/data/.basht-sandbox` (empty after unmigrate).

## Fail-closed behaviour (verified in the lab)
sshd down / key mismatch / runtime-id drift / symlink in the sandbox path => exec, read, write fail with an error. There is no fallback to
host execution. `supervise` restarts sshd within one tick. If `prepare` fails at boot, the entrypoint logs it and the Gateway still starts;
a sandboxed main then cannot exec until fixed.

## Residual risks
* The sandbox user shares the container: kernel/namespace escapes, `/tmp` world-readable files, network egress (loopback services such as
  the Gateway HTTP port stay reachable; they require the Gateway token, which the sandbox user cannot read, 401 verified).
* `main` can still use its own broker bearer (by design) and read/modify its own workspace, including its skills copy.
* Admin/owner tools of the Gateway that `main` can call through the model API (not exec) are governed by tool policy, not by this isolation.
* `/app/entrypoint.sh` is owned by the Gateway user and run by root at boot (pre-existing); the new scripts are root-owned.
* Per-boot host key => `known_hosts` rotates every boot; fine because the Gateway reads it fresh.

## Tests
`npm run test:sandbox` (plugin allowlist/hard-deny, normalize + workspace-guard helper; root shell tests `plugins/basht-main-exec-env/test/migrate-safety.test.sh` and `guard-safety.test.sh`), `npm run test:packaging` (Dockerfile/entrypoint invariants:
inert flag, ordering, no baked keys). Lab evidence: `BASHT_HQ_Lab/p2/sandbox/evidence/`, report `reports/P2_S_exec_sandbox.md`.
