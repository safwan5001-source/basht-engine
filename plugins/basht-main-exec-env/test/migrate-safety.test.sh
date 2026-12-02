#!/bin/bash
# P2-R H1/M4 regression: main-exec-sandbox.sh migrate/prepare-layout never deletes a workspace. Needs root and two non-root users +
# a group (lab: ocgw/ocsbx/ocws); skipped otherwise. Runs entirely in a temp directory; touches nothing else.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; SCRIPT="$HERE/../../../scripts/main-exec-sandbox.sh"
GW="${T_GW:-ocgw}"; SBX="${T_SBX:-ocsbx}"; GRP="${T_GRP:-ocws}"
if [ "$(id -u)" != 0 ] || ! id "$GW" >/dev/null 2>&1 || ! id "$SBX" >/dev/null 2>&1; then echo "SKIP (needs root + $GW/$SBX)"; exit 0; fi
NODE="${T_NODE:-$(command -v node)}"
pass=0; fail=0
ok() { echo "ok - $1"; pass=$((pass+1)); }; ko() { echo "not ok - $1"; fail=$((fail+1)); }
T="$(mktemp -d)"; trap 'rm -rf -- "$T"' EXIT
printf 'console.log(process.env.T_RID)\n' > "$T/rid.mjs"
run() { env BASHT_DATA_DIR="$T/data" BASHT_SBX_USER="$SBX" BASHT_GW_USER="$GW" BASHT_SBX_GROUP="$GRP" BASHT_SBX_RID_HELPER="$T/rid.mjs" \
          BASHT_SBX_NODE="$NODE" OPENCLAW_STATE_DIR="$T/data/.openclaw" T_RID="$1" bash "$SCRIPT" migrate 2>"$T/err"; }
mkdir -p "$T/data/workspace/memory"; echo "basht memory" > "$T/data/workspace/memory/2026-11-29.md"; chown -R "$GW" "$T/data"

out="$(run rid-A)" && [ "$out" = "$T/data/.basht-sandbox/rid-A/workspace" ] && [ -f "$out/memory/2026-11-29.md" ] && ok "first migrate moves the workspace" || ko "first migrate"
[ "$(readlink "$T/data/workspace")" = "$T/data/.basht-sandbox/rid-A/workspace" ] && ok "compat symlink" || ko "compat symlink"
run rid-A >/dev/null && ok "migrate is idempotent" || ko "idempotent"

# H1: the runtime id changes (e.g. after an upgrade). The old code rm -rf'd rid-A (main's memory) and created an empty workspace.
if run rid-B >/dev/null; then ko "id drift must refuse"; else ok "id drift refuses (exit $?)"; fi
[ -f "$T/data/.basht-sandbox/rid-A/workspace/memory/2026-11-29.md" ] && ok "memory intact after id drift" || ko "MEMORY LOST after id drift"
[ ! -e "$T/data/.basht-sandbox/rid-B/workspace" ] && ok "no divergent empty workspace created" || ko "empty workspace created"
grep -q "id drift" "$T/err" && ok "refusal explains id drift" || ko "refusal message"

# Foreign entries are quarantined, not deleted.
rmdir "$T/data/.basht-sandbox/rid-B" 2>/dev/null; mkdir "$T/data/.basht-sandbox/junk"; echo x > "$T/data/.basht-sandbox/rid-A/stray"
run rid-A >/dev/null && ok "migrate with stray entries" || ko "migrate with stray entries"
[ -n "$(ls "$T/data/.basht-sandbox/.quarantine" | grep -- '-junk$')" ] && [ -n "$(ls "$T/data/.basht-sandbox/.quarantine" | grep -- '-stray$')" ] && ok "stray entries quarantined, not deleted" || ko "quarantine"
[ "$(stat -c %a "$T/data/.basht-sandbox/.quarantine")" = 700 ] && ok "quarantine is root-only" || ko "quarantine mode"

# M4: /data/workspace is a symlink to somewhere else -> refuse, keep it.
mkdir -p "$T/other"; rm "$T/data/workspace"; ln -s "$T/other" "$T/data/workspace"
if run rid-A >/dev/null; then ko "foreign symlink must refuse"; else ok "foreign symlink refuses"; fi
[ "$(readlink "$T/data/workspace")" = "$T/other" ] && ok "foreign symlink untouched" || ko "foreign symlink replaced"

# H1 without the compat symlink (removed by hand): the stale-runtime check itself must refuse.
rm "$T/data/workspace"
if run rid-C >/dev/null; then ko "stale runtime with workspace must refuse"; else ok "stale runtime with workspace refuses"; fi
grep -q "id drift" "$T/err" && [ -f "$T/data/.basht-sandbox/rid-A/workspace/memory/2026-11-29.md" ] && ok "memory intact, drift explained" || ko "stale-runtime refusal"

echo "# pass $pass fail $fail"; [ "$fail" = 0 ]
