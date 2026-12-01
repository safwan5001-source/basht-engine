#!/bin/bash
# P3-S M2: `main-exec-sandbox.sh guard` (the supervisor's per-tick scan) as the real users: a symlink the SANDBOX user plants in main's
# workspace that points at a Gateway-only file is moved (not deleted) into a Gateway-owned, sandbox-unreachable quarantine; identity-file
# edits are logged (sha256) and never blocked. Needs root and the lab users (ocgw/ocsbx/ocws); skipped otherwise. Temp dir only.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; SCRIPT="$HERE/../../../scripts/main-exec-sandbox.sh"
GW="${T_GW:-ocgw}"; SBX="${T_SBX:-ocsbx}"; GRP="${T_GRP:-ocws}"
if [ "$(id -u)" != 0 ] || ! id "$GW" >/dev/null 2>&1 || ! id "$SBX" >/dev/null 2>&1; then echo "SKIP (needs root + $GW/$SBX)"; exit 0; fi
NODE="${T_NODE:-$(command -v node)}"
pass=0; fail=0
ok() { echo "ok - $1"; pass=$((pass+1)); }; ko() { echo "not ok - $1"; fail=$((fail+1)); }
T="$(mktemp -d)"; chmod 755 "$T"; trap 'rm -rf -- "$T"' EXIT
printf 'console.log("rid-G")\n' > "$T/rid.mjs"
D="$T/data"; WS="$D/.basht-sandbox/rid-G/workspace"; ST="$D/.openclaw"
mkdir -p "$WS/memory" "$WS/skills/s1" "$ST"
echo "GATEWAY-ONLY-CANARY" > "$ST/openclaw.json"; echo "soul v1" > "$WS/SOUL.md"; echo "agents v1" > "$WS/AGENTS.md"; echo skill > "$WS/skills/s1/SKILL.md"
chown -R "$GW:$GRP" "$D"; chmod 710 "$D"; chmod 700 "$ST" "$ST/openclaw.json"; chmod 2770 "$WS" "$WS/memory" "$WS/skills" "$WS/skills/s1"; chmod 660 "$WS"/*.md "$WS/skills/s1/SKILL.md"
chmod 710 "$D/.basht-sandbox" "$D/.basht-sandbox/rid-G" 2>/dev/null; chown root:"$GRP" "$D/.basht-sandbox" "$D/.basht-sandbox/rid-G"
guard() { env BASHT_DATA_DIR="$D" BASHT_SBX_USER="$SBX" BASHT_GW_USER="$GW" BASHT_SBX_GROUP="$GRP" BASHT_SBX_RID_HELPER="$T/rid.mjs" BASHT_SBX_NODE="$NODE" \
          OPENCLAW_STATE_DIR="$ST" "$@" bash "$SCRIPT" guard 2>"$T/err"; }
g() { guard; }
sbx() { runuser -u "$SBX" -- sh -c "$1" 2>"$T/sbxerr"; }

g && ok "first guard run (baseline)" || { ko "guard run: $(cat "$T/err")"; }
grep -q identity-baseline "$T/err" && ok "identity baseline recorded" || ko "baseline missing"
[ "$(stat -c '%a %U' "$D/.basht-sandbox-audit")" = "700 $GW" ] && ok "audit dir is Gateway-owned 0700" || ko "audit dir perms"
sbx "ls '$D/.basht-sandbox-audit'" && ko "sandbox user can list the audit dir" || ok "sandbox user cannot enter the audit dir"

# the sandbox user plants links to a Gateway-only file (it cannot read the target itself)
sbx "cat '$ST/openclaw.json'" && ko "sandbox can read the gateway canary (lab broken)" || ok "precondition: sandbox cannot read the target"
sbx "cd '$WS' && ln -s '$ST/openclaw.json' memory/x.md && ln -s '$ST' memory/ext && ln -s '$ST/openclaw.json' skills/s1/ref.md && ln -s SOUL.md soul-alias.md" && ok "sandbox user planted 3 outside links + 1 inside link" || ko "planting failed: $(cat "$T/sbxerr")"
g && ok "guard run after planting" || ko "guard run 2: $(cat "$T/err")"
for p in memory/x.md memory/ext skills/s1/ref.md; do [ ! -e "$WS/$p" ] && [ ! -L "$WS/$p" ] && ok "$p left the workspace" || ko "$p still in the workspace"; done
[ -L "$WS/soul-alias.md" ] && ok "in-workspace link kept" || ko "in-workspace link removed"
[ "$(ls "$D/.basht-sandbox-audit/quarantine" | wc -l)" = 3 ] && ok "3 links quarantined, none deleted" || ko "quarantine count: $(ls "$D/.basht-sandbox-audit/quarantine")"
[ "$(find "$D/.basht-sandbox-audit/quarantine" -type l | wc -l)" = 3 ] && ok "quarantined entries are still symlinks" || ko "quarantine entries"
[ "$(cat "$ST/openclaw.json")" = GATEWAY-ONLY-CANARY ] && ok "target untouched" || ko "TARGET CHANGED"
[ "$(grep -c symlink-quarantined "$D/.basht-sandbox-audit/events.jsonl")" = 3 ] && ok "events.jsonl has 3 quarantine records" || ko "events.jsonl"
grep -q '"ownerUid":'"$(id -u "$SBX")" "$D/.basht-sandbox-audit/events.jsonl" && ok "event records the planting uid (sandbox)" || ko "ownerUid not recorded"

# legitimate edits are never blocked, only logged
sbx "echo 'soul v2 (owner asked)' > '$WS/SOUL.md'" && ok "sandbox user can still edit an identity file" || ko "edit blocked: $(cat "$T/sbxerr")"
g; grep -q '"event":"identity-changed".*"file":"SOUL.md"' "$D/.basht-sandbox-audit/events.jsonl" && ok "identity change logged with old/new sha256" || ko "identity change not logged"
[ "$(cat "$WS/SOUL.md")" = "soul v2 (owner asked)" ] && ok "edit kept (detection only)" || ko "edit reverted"
g; [ "$(grep -c '"file":"SOUL.md"' "$D/.basht-sandbox-audit/events.jsonl")" = 1 ] && ok "a change is logged once" || ko "duplicate identity events"

# P3-R M3: a world-readable target the GATEWAY user can write is not "harmless" under the private policy -> quarantined
echo gw-writable > "$T/gwfile"; chown "$GW" "$T/gwfile"; chmod 0644 "$T/gwfile"; chmod o+x "$T"
sbx "ln -s '$T/gwfile' '$WS/memory/gw.md'" && g; [ ! -L "$WS/memory/gw.md" ] && ok "link to a gateway-writable world-readable file quarantined (M3)" || ko "M3: link kept"
# a root-owned, non-writable system binary (venv-style link) is kept under the private policy
sbx "ln -s /bin/sh '$WS/venv-sh'" && g; [ -L "$WS/venv-sh" ] && ok "root-owned read-only system target kept (private policy)" || ko "venv-style link removed"
# P3-R M4: a 240-character link name is quarantined (bounded quarantine name), not retried forever
LONG="$(printf 'x%.0s' $(seq 1 240))"
sbx "ln -s '$ST/openclaw.json' '$WS/memory/$LONG'" && g; [ ! -L "$WS/memory/$LONG" ] && ok "long-named link quarantined (M4)" || ko "M4: long name kept"

# the guard refuses a symlinked audit dir
rm -rf "$D/.basht-sandbox-audit"; mkdir "$T/elsewhere"; ln -s "$T/elsewhere" "$D/.basht-sandbox-audit"
if g; then ko "symlinked audit dir must be refused"; else grep -q "must not be a symlink" "$T/err" && ok "symlinked audit dir refused" || ko "refusal message"; fi

echo "# pass $pass fail $fail"; [ "$fail" = 0 ]
