#!/bin/bash
set -e

chown -R openclaw:openclaw /data
chmod 700 /data

# Persistent Claude configuration; never follow a pre-existing symlink.
if [ ! -L /data/claude ] && install -d -m 700 -o openclaw -g openclaw /data/claude; then
  export CLAUDE_CONFIG_DIR=/data/claude
else
  echo '[entrypoint] Claude configuration directory unavailable; Claude login must not be attempted' >&2
  unset CLAUDE_CONFIG_DIR
fi

# Homebrew lives on the volume so agent-installed packages survive redeploys. The copy is staged and renamed into
# place, so a failed copy (e.g. a full volume) never leaves a half tree that later boots would trust, and it never
# stops the service: this boot then keeps using the image's Homebrew and the next boot retries.
if [ ! -d /data/.linuxbrew ]; then
  rm -rf /data/.linuxbrew.partial
  if cp -a /home/linuxbrew/.linuxbrew /data/.linuxbrew.partial && mv /data/.linuxbrew.partial /data/.linuxbrew; then
    echo "[entrypoint] Homebrew copied to the volume" >&2
  else
    rm -rf /data/.linuxbrew.partial || true
    echo "[entrypoint] could not copy Homebrew to the volume (full?); using the image copy for this boot" >&2
  fi
fi

if [ -d /data/.linuxbrew ]; then
  rm -rf /home/linuxbrew/.linuxbrew
  ln -sfn /data/.linuxbrew /home/linuxbrew/.linuxbrew
fi

# DEC-05 / R4 H2 exec sandbox for `main` (docs/HQ-MAIN-EXEC-SANDBOX.md). OFF unless BASHT_MAIN_EXEC_SANDBOX=1; nothing changes otherwise.
# Step 1 (before the skill syncs): move main's workspace to the sandbox's real path so every writer below uses it.
SBX_ON=0
if [ "${BASHT_MAIN_EXEC_SANDBOX:-0}" = "1" ]; then
  if SBX_WS="$(/app/main-exec-sandbox.sh migrate)" && [ -n "$SBX_WS" ]; then SBX_ON=1; export OPENCLAW_WORKSPACE_DIR="$SBX_WS"
  else echo "[entrypoint] main exec sandbox: migration refused (see above); sandbox NOT started, workspace untouched" >&2; fi
elif [ -L /data/workspace ] && case "$(readlink /data/workspace)" in /data/.basht-sandbox/*) true;; *) false;; esac; then
  # P2-R M3: the flag was turned off on a migrated volume without `unmigrate`. Files are intact (reached through the symlink), but the
  # skill syncs below refuse a symlinked workspace. Nothing is changed automatically: the owner runs the documented rollback.
  echo "[entrypoint] WARNING: /data/workspace is still the exec-sandbox symlink but the sandbox flag is off; skill sync will be skipped. Roll back with: /app/main-exec-sandbox.sh unmigrate (Gateway stopped)" >&2
fi

# BASHT Daftra skill: refresh the read-only reference copy inside the persistent workspace. A sync problem must
# never stop the Gateway from starting. No secrets are involved here or anywhere in this container.
/app/skill-sync.sh /app/skills "${OPENCLAW_WORKSPACE_DIR:-/data/workspace}" openclaw:openclaw \
  || echo "[entrypoint] skill sync skipped (see message above); OpenClaw starts normally" >&2

/app/skill-sync.sh /app/skills "${OPENCLAW_WORKSPACE_DIR:-/data/workspace}" openclaw:openclaw basht-accounting \
  || echo "[entrypoint] accounting skill sync skipped (see message above); OpenClaw starts normally" >&2

# Transport skill installation remains separate from marketing and accounting.
/app/skill-sync.sh /app/skills "${OPENCLAW_WORKSPACE_DIR:-/data/workspace}" openclaw:openclaw basht-transport-sales \
  || echo "[entrypoint] transport skill sync skipped; OpenClaw starts normally" >&2

# Office documents skill v3 (B7, docs/BASHT_OFFICE.md): installed only while BASHT_FILES=on. The volume's older copy is
# kept once in the workspace's .skill-backups/ for rollback; the old venv on the volume is never touched.
if [ "${BASHT_FILES:-}" = "on" ]; then
  /app/skill-sync.sh /app/skills "${OPENCLAW_WORKSPACE_DIR:-/data/workspace}" openclaw:openclaw basht-office-documents \
    || echo "[entrypoint] office documents skill sync skipped; OpenClaw starts normally" >&2
fi

# Marketing installer is allowlisted and add-only: existing workspace copies are NEVER overwritten.
# A collision is logged for manual review; Gateway still starts normally.
/app/install-marketing-skills.sh /app/skills "${OPENCLAW_WORKSPACE_DIR:-/data/workspace}" openclaw:openclaw \
  || echo "[entrypoint] marketing skill installation incomplete; existing workspace skills preserved" >&2

# skill-sync runs as root after the ownership pass above: on a fresh volume it creates the workspace and its skills/
# directory root-owned, and the agent could not write its memory there until the next boot. Hand them back.
WS_DIR="${OPENCLAW_WORKSPACE_DIR:-/data/workspace}"
for d in "$WS_DIR" "$WS_DIR/skills"; do
  if [ -d "$d" ] && [ ! -L "$d" ]; then chown -h openclaw:openclaw "$d" || true; fi
done

# Step 2 (after every root-side write above): permissions, per-boot SSH keys, loopback sshd, supervisor. The config that points main at it
# is applied by the owner; until then main's exec still runs as before, and once it is applied a dead sshd means exec FAILS (no host fallback).
if [ "$SBX_ON" = "1" ]; then
  if /app/main-exec-sandbox.sh prepare >&2; then
    /app/main-exec-sandbox.sh supervise >&2 &
  else echo "[entrypoint] main exec sandbox: prepare failed; sshd is down, so a sandboxed main cannot exec (fail closed)" >&2; fi
fi

exec gosu openclaw node src/server.js
