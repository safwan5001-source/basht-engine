#!/bin/bash
# BASHT DEC-05 / R4 H2: privilege-separated exec sandbox for the agent `main`, in the SAME container (docs/HQ-MAIN-EXEC-SANDBOX.md).
#
# INERT BY DEFAULT: entrypoint.sh calls this only when BASHT_MAIN_EXEC_SANDBOX=1. Run as root, BEFORE the Gateway starts.
#   migrate       one-time, idempotent: move main's workspace (same filesystem, atomic rename) to the sandbox's REAL path
#                 $SBX_ROOT/<runtimeId>/workspace and leave a compatibility symlink at the old path; prints the new path
#   prepare       users/permissions, per-boot SSH keys, loopback sshd for the sandbox user; prints the config main needs and
#                 whether the current config already has it
#   supervise     every 5 s: restart sshd if it died (exec fails closed meanwhile) and give the Gateway group access to files the
#                 sandbox wrote (see normalize_modes); backgrounded by entrypoint.sh
#   guard         one-shot of the supervisor's M2 scan: quarantine outward-pointing symlinks in main's workspace, log identity-file changes
#   status        one-line health for the Railway console
#   unmigrate     rollback: move the workspace back to its old path (run with the Gateway stopped, flag off afterwards)
#
# Why the workspace moves: OpenClaw's SSH backend keeps the remote workspace at <sandbox.ssh.workspaceRoot>/<runtimeId>/workspace
# and refuses any symlink on that path (lab finding). With sandbox scope "shared" the runtime id is a constant, so main's HOST
# workspace is configured to that very directory: host tools (memory_search/memory_get, bootstrap files, dreaming) and sandboxed
# tools (exec/read/write/edit as $SBX_USER) see the same files at the same path. $SBX_ROOT and the runtime directory are
# root-owned, so OpenClaw can never seed a divergent copy: if the id ever changes, exec fails closed.
#
# What it builds:
#   - sandbox user ($SBX_USER): key-only, ForceCommand wrapper with a clean environment, member of $SBX_GROUP only. It can traverse
#     $DATA_DIR and read/write ONLY main's workspace (group + default ACLs). It cannot read the state dir (openclaw.json, state DB,
#     gateway.token), other agents' workspaces, /data/claude, the per-boot keys, or any Gateway /proc/<pid>/environ (other uid).
#   - sshd on 127.0.0.1:$SBX_PORT only, AllowUsers $SBX_USER, pubkey only, no forwarding/tty/agent/user-rc/user environment.
#   - keys generated EVERY boot under $RUN_DIR (never on the volume, never committed): the client key is readable only by the
#     Gateway user, the host key only by root; known_hosts pins this boot's host key (strictHostKeyChecking stays on).
# Secrets: none are read, written or printed here.
set -euo pipefail

SBX_USER="${BASHT_SBX_USER:-basht-sbx}"
GW_USER="${BASHT_GW_USER:-openclaw}"
SBX_GROUP="${BASHT_SBX_GROUP:-basht-ws}"
DATA_DIR="${BASHT_DATA_DIR:-/data}"
STATE_DIR="${OPENCLAW_STATE_DIR:-$DATA_DIR/.openclaw}"
LEGACY_WS="${BASHT_LEGACY_WORKSPACE_DIR:-$DATA_DIR/workspace}"
RUN_DIR="${BASHT_SBX_RUN_DIR:-/run/basht-sandbox}"
SBX_ROOT="${BASHT_SBX_ROOT:-$DATA_DIR/.basht-sandbox}"
SBX_PORT="${BASHT_SBX_PORT:-2222}"
AGENT_ID="${BASHT_SBX_AGENT:-main}"
SBX_PATH="${BASHT_SBX_PATH:-/home/linuxbrew/.linuxbrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}"
SSHD="${BASHT_SBX_SSHD:-/usr/sbin/sshd}"
NODE_BIN="${BASHT_SBX_NODE:-node}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RID_HELPER="${BASHT_SBX_RID_HELPER:-$HERE/main-exec-sandbox-runtime-id.mjs}"
NORM_HELPER="${BASHT_SBX_NORM_HELPER:-$HERE/main-exec-sandbox-normalize.mjs}"
# P3-S M2: Gateway-user-owned audit directory on the volume (invisible to the sandbox user): quarantine/ for symlinks that point out of
# the workspace (never deleted), identity-sha256.json (record of AGENTS/SOUL/IDENTITY/USER/TOOLS/HEARTBEAT/BOOTSTRAP.md + skills/*/SKILL.md)
# and events.jsonl (every quarantine / identity change). BASHT_SBX_SYMLINK_POLICY=private (default) | strict (see the helper's header).
AUDIT_DIR="${BASHT_SBX_AUDIT_DIR:-$DATA_DIR/.basht-sandbox-audit}"

log() { echo "[main-exec-sandbox] $*" >&2; }
die() { log "REFUSED: $*"; exit 3; }
rid() { "$NODE_BIN" "$RID_HELPER" shared; }
real_ws() { echo "$SBX_ROOT/$(rid)/workspace"; }

check_users() {
  [ "$(id -u)" = 0 ] || die "must run as root"
  for c in "$SSHD" ssh-keygen setfacl getent "$NODE_BIN"; do command -v "$c" >/dev/null 2>&1 || die "missing $c"; done
  id "$SBX_USER" >/dev/null 2>&1 || die "user $SBX_USER does not exist (Dockerfile creates it)"
  id "$GW_USER" >/dev/null 2>&1 || die "user $GW_USER does not exist"
  getent group "$SBX_GROUP" >/dev/null || die "group $SBX_GROUP does not exist"
  [ "$(id -u "$SBX_USER")" != 0 ] && [ "$(id -u "$SBX_USER")" != "$(id -u "$GW_USER")" ] || die "sandbox user must be a distinct non-root uid"
  id -nG "$GW_USER" | tr ' ' '\n' | grep -qx "$SBX_GROUP" || die "$GW_USER must be in $SBX_GROUP"
  ! id -nG "$SBX_USER" | tr ' ' '\n' | grep -qx "$(id -gn "$GW_USER")" || die "$SBX_USER must not be in the Gateway user's group"
  [ ! -L "$DATA_DIR" ] || die "$DATA_DIR must not be a symlink"
}

layout_dirs() {   # root-owned, group-traversable: the sandbox user can reach the workspace but never create a runtime directory
  local r; r="$(rid)"
  install -d -m 0710 -o root -g "$SBX_GROUP" "$SBX_ROOT" "$SBX_ROOT/$r"
  [ ! -L "$SBX_ROOT" ] && [ ! -L "$SBX_ROOT/$r" ] || die "sandbox root must not be a symlink"
  # P2-R H1: NOTHING here is ever deleted. A runtime directory of another id that still holds a workspace means the runtime id
  # changed under a live volume (e.g. an OpenClaw upgrade changed the helper's result): main's memory lives there, so refuse to
  # start the sandbox (exec fails closed; the /data/workspace symlink still reaches the old files) until the owner resolves it.
  # Anything else that is not ours is moved, never removed, into a root-only quarantine.
  local e base
  for e in "$SBX_ROOT"/* "$SBX_ROOT"/.[!.]* "$SBX_ROOT"/..?*; do
    [ -e "$e" ] || [ -L "$e" ] || continue
    base="$(basename "$e")"
    case "$base" in "$r"|.quarantine) continue;; esac
    if [ ! -L "$e" ] && { [ -e "$e/workspace" ] || [ -L "$e/workspace" ]; }; then
      die "$e holds a workspace but the runtime id is now $r (id drift): refusing; nothing was moved or deleted. Restore the previous id or move $e/workspace to $SBX_ROOT/$r/workspace by hand"
    fi
    quarantine "$e"
  done
  for e in "$SBX_ROOT/$r"/* "$SBX_ROOT/$r"/.[!.]* "$SBX_ROOT/$r"/..?*; do
    [ -e "$e" ] || [ -L "$e" ] || continue
    [ "$(basename "$e")" = workspace ] && continue
    quarantine "$e"
  done
}

quarantine() {   # move (same filesystem, atomic) into $SBX_ROOT/.quarantine (root 0700): unreachable for both users, never deleted
  local q="$SBX_ROOT/.quarantine"
  install -d -m 0700 -o root -g root "$q"; [ ! -L "$q" ] || die "$q must not be a symlink"
  mv -T -- "$1" "$q/$(date -u +%Y%m%dT%H%M%SZ)-$$-$(basename "$1")"
  log "quarantined $1 (not deleted) under $q"
}

migrate() {
  check_users
  local ws; ws="$(real_ws)"
  # P2-R M4: an existing /data/workspace symlink that does not point at the real workspace would be replaced below and orphan
  # whatever it points to. Refuse instead.
  if [ -L "$LEGACY_WS" ] && [ "$(readlink -- "$LEGACY_WS")" != "$ws" ]; then
    case "$(readlink -- "$LEGACY_WS")" in
      "$SBX_ROOT"/*) die "$LEGACY_WS points at $(readlink -- "$LEGACY_WS") but the runtime id is now $(rid) (id drift): refusing; nothing was moved or deleted. Restore the previous id or move that workspace to $ws by hand";;
      *) die "$LEGACY_WS is a symlink to $(readlink -- "$LEGACY_WS"), not to $ws: refusing (resolve by hand; nothing was changed)";;
    esac
  fi
  layout_dirs
  if [ -d "$ws" ] && [ ! -L "$ws" ]; then
    if [ -d "$LEGACY_WS" ] && [ ! -L "$LEGACY_WS" ]; then die "both $LEGACY_WS and $ws exist: refusing to choose (merge by hand)"; fi
  elif [ -d "$LEGACY_WS" ] && [ ! -L "$LEGACY_WS" ]; then
    [ "$(stat -c %d "$LEGACY_WS")" = "$(stat -c %d "$SBX_ROOT")" ] || die "$LEGACY_WS and $SBX_ROOT are on different filesystems (no atomic move)"
    mv -T -- "$LEGACY_WS" "$ws"
    log "moved $LEGACY_WS -> $ws (atomic rename; nothing copied)"
  else
    install -d -m 2770 -o "$GW_USER" -g "$SBX_GROUP" "$ws"; log "created an empty workspace at $ws"
  fi
  # Compatibility: anything that still uses the old path (a config not yet updated, a script default) reaches the same files.
  if [ ! -e "$LEGACY_WS" ] || [ -L "$LEGACY_WS" ]; then ln -sfn "$ws" "$LEGACY_WS"; fi
  echo "$ws"
}

unmigrate() {
  check_users
  local ws; ws="$(real_ws)"
  [ -d "$ws" ] && [ ! -L "$ws" ] || die "no migrated workspace at $ws"
  if [ -L "$LEGACY_WS" ]; then rm -f -- "$LEGACY_WS"; fi
  [ ! -e "$LEGACY_WS" ] || die "$LEGACY_WS exists and is not our symlink"
  mv -T -- "$ws" "$LEGACY_WS"; chgrp "$(id -gn "$GW_USER")" "$LEGACY_WS"; chmod 0700 "$LEGACY_WS"
  log "moved $ws -> $LEGACY_WS; now remove agents.entries.$AGENT_ID.sandbox/workspace from the config and unset BASHT_MAIN_EXEC_SANDBOX"
  echo "$LEGACY_WS"
}

harden_permissions() {
  local ws="$1" e base
  # /data: the Gateway user owns it; the sandbox user (via $SBX_GROUP) may only TRAVERSE it.
  chown "$GW_USER:$SBX_GROUP" "$DATA_DIR"; chmod 0710 "$DATA_DIR"
  layout_dirs
  # Every other top-level entry of /data becomes invisible to the group (state dir, claude config, backups, ...), except
  # Homebrew, which stays readable/executable but NOT writable: a writable brew prefix would let the sandbox plant binaries on
  # the Gateway's PATH.
  for e in "$DATA_DIR"/* "$DATA_DIR"/.[!.]* "$DATA_DIR"/..?*; do
    [ -e "$e" ] || [ -L "$e" ] || continue
    base="$(basename "$e")"
    [ -L "$e" ] && continue
    case "$base" in "$(basename "$SBX_ROOT")") continue;; .linuxbrew) chmod g-w,o-w "$e" 2>/dev/null || true; continue;; esac
    chmod g-rwx,o-rwx "$e"
  done
  if [ -d "$STATE_DIR" ]; then chmod 0700 "$STATE_DIR"; find "$STATE_DIR" -maxdepth 1 -type f -name 'openclaw.json*' -exec chmod 0600 {} +; fi
  # main's workspace: shared read/write for the Gateway user and the sandbox user through the group and default ACLs (umask-proof).
  chown -h "$GW_USER:$SBX_GROUP" "$ws"
  chgrp -R -h "$SBX_GROUP" "$ws"
  find "$ws" -type d -exec chmod g+rwxs,o-rwx {} +
  find "$ws" -type f -exec chmod g+rw,o-rwx {} +
  setfacl -R -P -m "g:$SBX_GROUP:rwX,d:g:$SBX_GROUP:rwX,d:u::rwX,d:o::---" "$ws"
  # Workspace-origin plugins/hooks need an explicit enable in the (unreachable) config and cannot shadow bundled or installed
  # plugins; still, report anything there so a planted copy is visible at the next boot.
  for e in "$ws/.openclaw/extensions" "$ws/hooks"; do
    if [ -d "$e" ] && [ -n "$(ls -A "$e" 2>/dev/null)" ]; then log "WARNING: $e is not empty (workspace plugins/hooks load only when enabled in config): $(ls -A "$e" | head -5 | tr '\n' ' ')"; fi
  done
}

write_sshd() {
  install -d -m 0755 -o root -g root "$RUN_DIR" "$RUN_DIR/bin" "$RUN_DIR/auth" /run/sshd
  install -d -m 0700 -o root -g root "$RUN_DIR/sshd"
  install -d -m 0700 -o "$GW_USER" -g "$(id -gn "$GW_USER")" "$RUN_DIR/client"
  rm -f "$RUN_DIR/sshd/ssh_host_ed25519_key" "$RUN_DIR/sshd/ssh_host_ed25519_key.pub" "$RUN_DIR/client/id_ed25519" "$RUN_DIR/client/id_ed25519.pub"
  ssh-keygen -q -t ed25519 -N '' -C "basht-sandbox-host" -f "$RUN_DIR/sshd/ssh_host_ed25519_key"
  ssh-keygen -q -t ed25519 -N '' -C "basht-sandbox-client" -f "$RUN_DIR/client/id_ed25519"
  chown "$GW_USER:$(id -gn "$GW_USER")" "$RUN_DIR/client/id_ed25519" "$RUN_DIR/client/id_ed25519.pub"; chmod 0600 "$RUN_DIR/client/id_ed25519"
  # restrict = no port/agent/X11 forwarding, no pty, no ~/.ssh/rc; from= pins the loopback source.
  printf 'restrict,from="127.0.0.1" %s\n' "$(cat "$RUN_DIR/client/id_ed25519.pub")" > "$RUN_DIR/auth/$SBX_USER"
  chmod 0644 "$RUN_DIR/auth/$SBX_USER"
  printf '[127.0.0.1]:%s %s\n' "$SBX_PORT" "$(cut -d' ' -f1,2 "$RUN_DIR/sshd/ssh_host_ed25519_key.pub")" > "$RUN_DIR/client/known_hosts"
  chown "$GW_USER:$(id -gn "$GW_USER")" "$RUN_DIR/client/known_hosts"; chmod 0644 "$RUN_DIR/client/known_hosts"
  # ForceCommand: a clean environment (nothing inherited from sshd beyond identity), umask 007, no interactive shells.
  cat > "$RUN_DIR/bin/sbx-shell" <<EOF
#!/bin/sh
umask 0007
[ -n "\$SSH_ORIGINAL_COMMAND" ] || { echo "basht sandbox: interactive sessions are not allowed" >&2; exit 126; }
cd "\$HOME" 2>/dev/null || cd /
exec /usr/bin/env -i PATH='$SBX_PATH' HOME="\$HOME" USER="\$USER" LOGNAME="\$LOGNAME" SHELL=/bin/sh LANG=C.UTF-8 /bin/sh -c "\$SSH_ORIGINAL_COMMAND"
EOF
  chmod 0755 "$RUN_DIR/bin/sbx-shell"
  # Client wrapper (sandbox.ssh.command): OpenClaw opens several SSH sessions per tool call (workdir check, skills refresh, staging,
  # the command, cleanup); a handshake costs ~0.25 s. Multiplex them over one master connection whose control socket lives in a
  # directory only the Gateway user can enter (the sandbox user can never reach it). Command-line -o options take precedence over
  # the -F file OpenClaw generates.
  install -d -m 0700 -o "$GW_USER" -g "$(id -gn "$GW_USER")" "$RUN_DIR/client/cm"
  cat > "$RUN_DIR/bin/ssh" <<EOF
#!/bin/sh
exec /usr/bin/ssh -o ControlMaster=auto -o ControlPath='$RUN_DIR/client/cm/%C' -o ControlPersist=300 "\$@"
EOF
  chmod 0755 "$RUN_DIR/bin/ssh"
  cat > "$RUN_DIR/sshd/sshd_config" <<EOF
# generated by main-exec-sandbox.sh at boot; loopback-only exec sandbox for agent $AGENT_ID
Port $SBX_PORT
ListenAddress 127.0.0.1
AddressFamily inet
HostKey $RUN_DIR/sshd/ssh_host_ed25519_key
PidFile $RUN_DIR/sshd/sshd.pid
AuthorizedKeysFile $RUN_DIR/auth/%u
AuthorizedPrincipalsFile none
AllowUsers $SBX_USER
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
HostbasedAuthentication no
PermitRootLogin no
PermitEmptyPasswords no
UsePAM no
StrictModes yes
PermitUserEnvironment no
PermitUserRC no
AllowTcpForwarding no
AllowStreamLocalForwarding no
AllowAgentForwarding no
X11Forwarding no
PermitTunnel no
GatewayPorts no
PermitTTY no
PermitListen none
PermitOpen none
DisableForwarding yes
ForceCommand $RUN_DIR/bin/sbx-shell
MaxStartups 64:30:128
MaxSessions 64
MaxAuthTries 2
LoginGraceTime 10
ClientAliveInterval 30
ClientAliveCountMax 3
LogLevel VERBOSE
PrintMotd no
PrintLastLog no
Banner none
EOF
  chmod 0600 "$RUN_DIR/sshd/sshd_config"
  "$SSHD" -t -f "$RUN_DIR/sshd/sshd_config" || die "sshd config test failed"
}

start_sshd() {
  if [ -s "$RUN_DIR/sshd/sshd.pid" ] && kill -0 "$(cat "$RUN_DIR/sshd/sshd.pid")" 2>/dev/null; then kill "$(cat "$RUN_DIR/sshd/sshd.pid")" || true; sleep 0.5; fi
  rm -f "$RUN_DIR/sshd/sshd.pid"
  "$SSHD" -f "$RUN_DIR/sshd/sshd_config" -E "$RUN_DIR/sshd/sshd.log"
  for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s "$RUN_DIR/sshd/sshd.pid" ] && break; sleep 0.2; done   # up to ~2 s for sshd to write its pid
  [ -s "$RUN_DIR/sshd/sshd.pid" ] || die "sshd did not start (see $RUN_DIR/sshd/sshd.log)"
}

# Two directions. (1) OpenClaw's sandbox write tool creates NEW files 0600 (fs-safe guest O_EXCL temp + rename; existing files keep their mode), which
# would hide them from the Gateway user (memory_search/memory_get, dreaming, bootstrap files). Run AS the sandbox user, so it can
# only ever chmod what that user owns (a planted symlink cannot redirect it to anything else).
normalize_modes() {
  local ws; ws="$(real_ws)"
  runuser -u "$SBX_USER" -- find "$ws" -xdev -user "$SBX_USER" \( -type f ! -perm -0060 -exec chmod g+rw {} + \) -o \( -type d ! -perm -2070 -exec chmod g+rwxs {} + \) 2>/dev/null || true
  # (2) Gateway-written files (dreaming: DREAMS.md, MEMORY.md, memory/*.md) are 0600 with a zero ACL mask: the sandboxed read/write of
  # main could no longer open them (lab finding, evidence/S_dreaming.txt). Fixed AS the Gateway user through an O_NOFOLLOW helper.
  if [ -d "$AUDIT_DIR" ]; then guard_workspace; else runuser -u "$GW_USER" -- "$NODE_BIN" "$NORM_HELPER" "$ws" >/dev/null 2>&1 || true; fi
}

# P3-S M2 (defence in depth + detection), AS the Gateway user: the helper's fd walk (same one that fixes the modes) moves a symlink the
# sandbox user planted in main's workspace whose target leaves the workspace into $AUDIT_DIR/quarantine (a rename: nothing is read,
# followed or deleted), and records sha256 of the identity files / skills' SKILL.md, logging every change to events.jsonl. Edits are
# never blocked or reverted: main legitimately edits these files on owner request. Output goes to the supervisor log.
ensure_audit_dir() {
  [ ! -L "$AUDIT_DIR" ] || die "$AUDIT_DIR must not be a symlink"
  install -d -m 0700 -o "$GW_USER" -g "$(id -gn "$GW_USER")" "$AUDIT_DIR" "$AUDIT_DIR/quarantine"
}

guard_workspace() {
  local ws; ws="$(real_ws)"
  [ -d "$AUDIT_DIR" ] || return 0
  runuser -u "$GW_USER" -- env BASHT_SBX_SYMLINK_POLICY="${BASHT_SBX_SYMLINK_POLICY:-private}" "$NODE_BIN" "$NORM_HELPER" "$ws" --guard "$AUDIT_DIR" 2>&1 >/dev/null \
    | while IFS= read -r l; do log "$l"; done || true
}

print_snippet() {
  local ws="$1"
  cat <<EOF
[main-exec-sandbox] ready: exec/read/write/edit of "$AGENT_ID" run as $SBX_USER via ssh://$SBX_USER@127.0.0.1:$SBX_PORT in $ws
[main-exec-sandbox] config needed (owner applies once; docs/HQ-MAIN-EXEC-SANDBOX.md has the full snippet incl. the sandbox tool allowlist):
  agents.defaults.sandbox.ssh = {"target":"$SBX_USER@127.0.0.1:$SBX_PORT","command":"$RUN_DIR/bin/ssh","workspaceRoot":"$SBX_ROOT",
      "identityFile":"$RUN_DIR/client/id_ed25519","knownHostsFile":"$RUN_DIR/client/known_hosts","strictHostKeyChecking":true,"updateHostKeys":false}
  agents.entries.$AGENT_ID.workspace = "$ws"
  agents.entries.$AGENT_ID.sandbox = {"mode":"all","backend":"ssh","scope":"shared","workspaceAccess":"rw"}
  agents.entries.$AGENT_ID.tools.elevated.enabled = false
EOF
  local cfg="${OPENCLAW_CONFIG_PATH:-$STATE_DIR/openclaw.json}"
  if [ -r "$cfg" ] && "$NODE_BIN" -e '
      const c = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")); const [a, ws] = process.argv.slice(2);
      const e = c?.agents?.entries?.[a] ?? (c?.agents?.list ?? []).find((x) => x?.id === a);
      const ok = e?.sandbox?.backend === "ssh" && e?.sandbox?.mode === "all" && e?.sandbox?.scope === "shared" && (e?.workspace ?? c?.agents?.defaults?.workspace ?? process.env.OPENCLAW_WORKSPACE_DIR) === ws;
      process.exit(ok ? 0 : 1);' "$cfg" "$AGENT_ID" "$ws" 2>/dev/null; then
    log "config: agents.entries.$AGENT_ID sandbox (ssh, all, shared) and workspace are set"
  else
    log "WARNING: the sandbox runtime is ready but the config does not (yet) sandbox $AGENT_ID at $ws: its exec still runs on the Gateway host"
  fi
}

case "${1:-prepare}" in
  migrate) migrate ;;
  unmigrate) unmigrate ;;
  workspace-dir) real_ws ;;
  guard) check_users; ensure_audit_dir; guard_workspace ;;   # one-shot: the same scan the supervisor runs every tick
  prepare)
    check_users
    ws="$(real_ws)"
    [ -d "$ws" ] && [ ! -L "$ws" ] || die "$ws is missing: run '$0 migrate' first"
    harden_permissions "$ws"
    ensure_audit_dir
    guard_workspace   # boot-time record of the identity files; logs anything that changed while the supervisor was not running
    write_sshd; start_sshd; print_snippet "$ws" ;;
  supervise)
    while sleep "${BASHT_SBX_SUPERVISE_SECONDS:-5}"; do
      normalize_modes
      if ! { [ -s "$RUN_DIR/sshd/sshd.pid" ] && kill -0 "$(cat "$RUN_DIR/sshd/sshd.pid")" 2>/dev/null; }; then
        log "sshd is down; restarting (exec of $AGENT_ID fails closed meanwhile)"; rm -f "$RUN_DIR/sshd/sshd.pid"; "$SSHD" -f "$RUN_DIR/sshd/sshd_config" -E "$RUN_DIR/sshd/sshd.log" || true
      fi
    done ;;
  status)
    pid="$(cat "$RUN_DIR/sshd/sshd.pid" 2>/dev/null || true)"
    echo "sshd_pid=${pid:-none} alive=$( [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && echo yes || echo no) host_key=$(ssh-keygen -lf "$RUN_DIR/sshd/ssh_host_ed25519_key.pub" 2>/dev/null | cut -d' ' -f2) workspace=$(real_ws) quarantined_symlinks=$(ls -A "$AUDIT_DIR/quarantine" 2>/dev/null | wc -l)" ;;
  *) echo "usage: $0 migrate|prepare|supervise|status|guard|workspace-dir|unmigrate" >&2; exit 2 ;;
esac
