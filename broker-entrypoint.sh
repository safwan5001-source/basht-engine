#!/bin/bash
# Entrypoint of the BASHT Daftra broker service.
# 1. (root) validate and prepare the state volume: mkdir, chown, chmod 700 — refusing symlinks / odd paths.
# 2. when BASHT HQ is enabled: start the PARSE WORKER (hq-parse-worker.mjs) as its own uid `broker-parse` with a scrubbed environment, so the
#    hostile-file parsers never run as the broker (second review, finding 3). The broker reaches it over a unix socket only.
# 3. drop privileges with gosu and exec node. It never runs the service as root and never prints secrets.
set -euo pipefail

STATE="${BROKER_STATE_DIR:-/broker-data}"
APP=/app/scripts/daftra-broker-service.mjs
RUN_USER=broker
PARSE_USER=broker-parse
PARSE_DIR=/run/hq-parse
PARSE_SOCK="$PARSE_DIR/parse.sock"
WORKER=/app/hq/hq-parse-worker.mjs

die() { echo "[broker-entrypoint] refusing to start: $*" >&2; exit 1; }

# --- state dir validation: absolute, normalised, not a symlink anywhere, not a system directory -------------------
case "$STATE" in /*) ;; *) die "BROKER_STATE_DIR must be an absolute path" ;; esac
case "$STATE" in *$'\n'*|*..*|*//*|*/) die "BROKER_STATE_DIR is not normalised" ;; esac
case "$STATE" in /|/bin|/boot|/dev|/etc|/lib|/lib64|/proc|/root|/run|/sbin|/sys|/tmp|/usr|/var|/app|/home|/data|/data/*) die "BROKER_STATE_DIR points at a reserved location" ;; esac
[ ! -L "$STATE" ] || die "BROKER_STATE_DIR is a symlink"

if [ "$(id -u)" = "0" ]; then
  command -v gosu >/dev/null 2>&1 || die "gosu is missing: cannot drop privileges"
  mkdir -p -- "$STATE"
  [ ! -L "$STATE" ] || die "BROKER_STATE_DIR became a symlink"
  [ -d "$STATE" ] || die "BROKER_STATE_DIR is not a directory"
  [ "$(realpath -- "$STATE")" = "$STATE" ] || die "BROKER_STATE_DIR resolves through a symlink"
  chown -R -h "$RUN_USER:$RUN_USER" -- "$STATE"
  chmod 700 -- "$STATE"
  if [ "${BROKER_HQ_ENABLED:-0}" = "1" ]; then
    id -u "$PARSE_USER" >/dev/null 2>&1 || die "user '$PARSE_USER' is missing: the isolated file parser cannot start"
    [ -f "$WORKER" ] || die "$WORKER is missing"
    rm -rf -- "$PARSE_DIR" /tmp/hq-parse
    install -d -o "$PARSE_USER" -g "$RUN_USER" -m 2770 -- "$PARSE_DIR"
    install -d -o "$PARSE_USER" -g "$PARSE_USER" -m 700 -- /tmp/hq-parse
    # scrubbed environment (env -i): the worker never sees a Railway variable; a restart loop keeps it alive; tini reaps it with the container
    ( while true; do
        gosu "$PARSE_USER:$PARSE_USER" env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/nonexistent LC_ALL=C TMPDIR=/tmp/hq-parse HQ_PARSE_SOCKET="$PARSE_SOCK" node "$WORKER" || true
        sleep 1
      done ) &
    export BROKER_HQ_PARSE_SOCKET="$PARSE_SOCK"
    echo "[broker-entrypoint] parse worker started as '$PARSE_USER'" >&2
  fi
  echo "[broker-entrypoint] state dir ready; dropping privileges to '$RUN_USER'" >&2
  exec gosu "$RUN_USER:$RUN_USER" node "$APP"
fi

# Started unprivileged (e.g. RAILWAY_RUN_UID set): the volume must already be ours, otherwise fail closed.
# Without root the parse worker cannot get its own uid: with BASHT HQ enabled and the isolated parser required, fail closed instead of parsing in-process.
if [ "${BROKER_HQ_ENABLED:-0}" = "1" ] && [ "${BROKER_HQ_PARSE_REQUIRED:-0}" = "1" ]; then die "BASHT HQ needs the isolated file parser, which needs root to start (started unprivileged)"; fi
[ -d "$STATE" ] && [ -w "$STATE" ] && [ -O "$STATE" ] || die "not root and BROKER_STATE_DIR is not a writable directory owned by uid $(id -u)"
[ "$(realpath -- "$STATE")" = "$STATE" ] || die "BROKER_STATE_DIR resolves through a symlink"
chmod 700 -- "$STATE"
exec node "$APP"
