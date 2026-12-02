#!/bin/bash
# Build-and-run smoke test of the broker image with FAKE environment only (no Daftra, no secrets, no network egress needed).
#   scripts/smoke-broker-image.sh <image-tag>
# Env: SMOKE_HOST_NETWORK=1 -> run with --network host (for sandboxes without a bridge); default publishes loopback ports.
# Proves: the image starts, drops root, prepares a 0700 state dir, answers /healthz and the root-railway.toml
# healthcheck /setup/healthz, serves no agent API on the public port, refuses unauthenticated console/agent calls,
# and never prints the fake secrets. Does NOT prove Railway networking or any real Daftra behaviour.
set -uo pipefail
IMAGE="${1:?usage: smoke-broker-image.sh <image>}"
NAME="basht-broker-smoke-$$"
FAILS=0; N=0
ok()  { N=$((N+1)); echo "ok $N - $1"; }
bad() { N=$((N+1)); FAILS=$((FAILS+1)); echo "not ok $N - $1"; }
check() { if eval "$2"; then ok "$1"; else bad "$1  [$2]"; fi; }
NAME2="$NAME-hq"
cleanup() { docker rm -f "$NAME" "$NAME2" >/dev/null 2>&1 || true; }
trap cleanup EXIT

PUB=18080; PRIV=18081
SECRET_A="smoke-approval-secret-0123456789-0123456789-abcdef"
SECRET_T="smoke-agent-token-0123456789-0123456789-abcdef"
SECRET_P="smoke-operator-password-0123456789"
SECRET_S="smoke-operator-totp-seed-0123456789-0123456789"
SECRET_K="smoke-fake-daftra-key-0123456789"
FAKE_ENV=(
  -e "DAFTRA_BASE_URL=https://smoke.daftra.com" -e "DAFTRA_API_KEY=$SECRET_K" -e "DAFTRA_APPROVAL_SECRET=$SECRET_A"
  -e "BROKER_AGENT_TOKEN=$SECRET_T" -e "OPERATOR_PASSWORD=$SECRET_P" -e "OPERATOR_TOTP_SEED=$SECRET_S"
  -e "RAILWAY_PRIVATE_DOMAIN=basht-broker.railway.internal" -e "RAILWAY_PUBLIC_DOMAIN=broker.smoke.test"
  -e "BROKER_PUBLIC_HOST=0.0.0.0" -e "BROKER_PRIVATE_HOST=0.0.0.0"          # CI docker bridges have no IPv6; Railway does (default is ::)
)
# NOTE: DAFTRA_WRITES_ENABLED is deliberately NOT set: writes must be disabled by default.
if [ "${SMOKE_HOST_NETWORK:-0}" = 1 ]; then NET=(--network host -e "PORT=$PUB" -e "BROKER_PRIVATE_PORT=$PRIV"); else NET=(-p "127.0.0.1:$PUB:8080" -p "127.0.0.1:$PRIV:8081"); fi
docker run -d --name "$NAME" "${NET[@]}" "${FAKE_ENV[@]}" "$IMAGE" >/dev/null || { echo "not ok - container failed to start"; exit 1; }

for _ in $(seq 1 40); do curl -fsS -m 2 -o /dev/null "http://127.0.0.1:$PUB/healthz" 2>/dev/null && break; sleep 0.5; done
# uid of the node service process, read from /proc (the slim image has no ps). The [n] trick keeps the probe from matching itself.
proc_uid() { docker exec "$NAME" sh -c 'for p in /proc/[0-9]*; do if tr "\000" " " < "$p/cmdline" 2>/dev/null | grep -q "[n]ode /app/scripts/daftra-broker-service"; then awk "/^Uid:/{print \$2}" "$p/status"; fi; done' | head -1; }
code() { curl -sS -m 5 -o /dev/null -w '%{http_code}' "$@" 2>/dev/null || echo 000; }
body() { curl -sS -m 5 "$@" 2>/dev/null || true; }

check "/healthz answers ok on the public port" '[ "$(body http://127.0.0.1:$PUB/healthz)" = ok ]'
check "/setup/healthz (root railway.toml healthcheck) answers ok too" '[ "$(body http://127.0.0.1:$PUB/setup/healthz)" = ok ]'
check "console without a session is not served (no 200 on /console)" '[ "$(code http://127.0.0.1:$PUB/console)" != 200 ]'
check "agent API is NOT served on the public port (/v1/status → 404)" '[ "$(code -X POST http://127.0.0.1:$PUB/v1/status)" = 404 ]'
check "agent API is NOT served on the public port even with the agent token" '[ "$(code -X POST -H "Authorization: Bearer $SECRET_T" -H "Content-Type: application/json" -d "{}" http://127.0.0.1:$PUB/v1/status)" = 404 ]'
check "private port without a token is refused (not 200)" 'c=$(code -X POST -H "Host: basht-broker.railway.internal" -H "Content-Type: application/json" -d "{}" http://127.0.0.1:$PRIV/v1/status); [ "$c" = 401 ] || [ "$c" = 403 ]'
check "private port with the WRONG token is refused" 'c=$(code -X POST -H "Host: basht-broker.railway.internal" -H "Authorization: Bearer wrong-token-0123456789-0123456789-abcdef" -H "Content-Type: application/json" -d "{}" http://127.0.0.1:$PRIV/v1/status); [ "$c" = 401 ] || [ "$c" = 403 ]'
check "private port rejects a public Host header (reachable only via the private name)" 'c=$(code -X POST -H "Host: broker.smoke.test" -H "Authorization: Bearer $SECRET_T" -H "Content-Type: application/json" -d "{}" http://127.0.0.1:$PRIV/v1/status); [ "$c" != 200 ]'
check "no agent execute/approve/enable-writes routes exist on the private port" 'for r in execute approve resolve enable_writes writes; do c=$(code -X POST -H "Host: basht-broker.railway.internal" -H "Authorization: Bearer $SECRET_T" -H "Content-Type: application/json" -d "{}" http://127.0.0.1:$PRIV/v1/$r); [ "$c" = 404 ] || [ "$c" = 405 ] || exit 1; done'
check "the node service process runs as uid 10001 (never root)" '[ "$(proc_uid)" = 10001 ] && [ "$(docker exec "$NAME" id -u broker)" = 10001 ]'
check "state dir exists with mode 700 owned by broker" '[ "$(docker exec "$NAME" stat -c "%a %U" /broker-data)" = "700 broker" ]'
check "container logs state that writes are disabled and never contain the fake secrets" 'logs="$(docker logs "$NAME" 2>&1)"; echo "$logs" | grep -qi "writes are DISABLED" && ! echo "$logs" | grep -q -e "$SECRET_A" -e "$SECRET_T" -e "$SECRET_P" -e "$SECRET_S" -e "$SECRET_K"'
check "public responses never contain the fake secrets" '! { body http://127.0.0.1:$PUB/; body http://127.0.0.1:$PUB/console; body http://127.0.0.1:$PUB/healthz; } | grep -q -e "$SECRET_A" -e "$SECRET_T" -e "$SECRET_P" -e "$SECRET_S" -e "$SECRET_K"'
check "image does not contain OpenClaw, Chromium, Python, curl or git" 'docker run --rm --entrypoint sh "$IMAGE" -c "! command -v openclaw && ! command -v chromium && ! command -v python3 && ! command -v curl && ! command -v git && ! command -v gcc" >/dev/null 2>&1'
# DEC-41 / K8 (visual gate + attachment staging tools), proven INSIDE the built image, as the unprivileged broker user
check "visual tools run as the broker user (convert, pdfinfo, unzip)" 'docker exec -u 10001 "$NAME" sh -c "convert -version >/dev/null && pdfinfo -v >/dev/null 2>&1 && unzip -v >/dev/null"'
check "the restrictive ImageMagick policy ships in the image" 'docker exec -u 10001 "$NAME" test -s /app/hq/magick-policy/policy.xml'
# The mandatory core library (libmagickcore-6.q16-6) ships coder modules that apt cannot leave out (msl, pdf, ps, url -> http/https/ftp, xps, vips ...)
# and links TIFF / HEIF / JPEG 2000 / X11 decoder libraries. The boundary is therefore the POLICY, not file absence: every one of those coders must be
# refused with ImageMagick's own "security policy" message. (The coder names are the real ones: http:, https:, ftp: are what url.so registers; there is
# no "url:" format.) ephemeral: is the coder that DELETES its source after reading: it is probed on a temp file, which must survive.
read -r -d '' POLICY_PROBE <<'PROBE_EOF' || true
refused() { "$@" 2>&1 >/dev/null | grep -q "security policy"; }
svg='<svg xmlns="http://www.w3.org/2000/svg" width="2" height="2"/>'
printf %s "$svg" | refused convert svg:- png:- &&
printf %s "push graphic-context" | refused convert mvg:- png:- &&
printf %s "<image/>" | refused convert msl:- png:- &&
printf %s "%PDF-1.4" | refused convert pdf:- png:- &&
printf %s "%!PS" | refused convert ps:- png:- &&
printf %s "%!PS" | refused convert eps:- png:- &&
printf %s "x" | refused convert xps:- png:- &&
printf %s "x" | refused convert vips:- png:- &&
printf %s "hello" | refused convert text:- png:- &&
refused convert http://127.0.0.1:9/x.png png:- &&
refused convert https://127.0.0.1:9/x.png png:- &&
refused convert ftp://127.0.0.1:9/x.png png:- &&
refused convert inline:data:image/png\;base64,iVBORw0KGgo= png:- &&
refused convert label:hello png:- &&
refused convert @/etc/passwd png:- &&
{ f="$(mktemp)"; echo probe > "$f"; ! convert "ephemeral:$f" png:- >/dev/null 2>&1 && [ -s "$f" ]; rc=$?; rm -f "$f"; [ "$rc" -eq 0 ]; }
PROBE_EOF
policy_probe() { printf %s "$POLICY_PROBE" | docker exec -i -u 10001 -e MAGICK_CONFIGURE_PATH=/app/hq/magick-policy "$NAME" sh -s; }
check "policy in force in the image: every shipped risky coder (SVG, MVG, MSL, PDF, PS, EPS, XPS, VIPS, HTTP(S), FTP, INLINE, LABEL, TEXT, @file) is refused by the policy; ephemeral: leaves its file intact" 'policy_probe'
check "the visual gate really decodes a PNG inside the image (node + convert under the policy; in-process runner, so the REQUIRED flag is lowered for this one probe)" 'docker exec -u 10001 -e BROKER_HQ_PARSE_REQUIRED=0 "$NAME" node -e "
  import(\"/app/hq/hq-visual-gate.mjs\").then(async (g) => { const cp = require(\"node:child_process\");
    const png = cp.execFileSync(\"convert\", [\"-size\", \"4x4\", \"xc:red\", \"png:-\"]);
    const d = await g.decode(png); process.exit(d.width === 4 && d.height === 4 && d.rgba.length === 64 ? 0 : 1); }).catch(() => process.exit(1))"'
check "prlimit (per-tool resource ceilings) exists in the image" 'docker exec "$NAME" test -x /usr/bin/prlimit'
# Optional decoders stay out, asserted at PACKAGE level (dpkg), not by module file names: Recommends of imagemagick-6.q16 are ghostscript, the -extra
# coder package (which carries svg.so, the SVG renderer, DjVu, EXR, WMF...) and netpbm; --no-install-recommends must have kept all of them out.
installed_packages() { docker run --rm --entrypoint dpkg-query "$IMAGE" -W -f '${Package}\n'; }
has_optional_decoders() { installed_packages | grep -Eq '^(ghostscript|gsfonts|libgs[0-9.-]*|libgs-common|librsvg2.*|inkscape|netpbm|libmagickcore-.*-extra|libwmf.*|libdjvulibre.*|libopenexr.*)$'; }
no_optional_binaries() { docker run --rm --entrypoint sh "$IMAGE" -c 'for b in gs rsvg-convert inkscape; do command -v "$b" >/dev/null 2>&1 && exit 1; done; exit 0'; }
check "optional decoder packages stay out of the image (no Ghostscript, SVG renderer, Inkscape or the -extra coder package; checked with dpkg)" '! has_optional_decoders'
check "no gs / rsvg-convert / inkscape binary exists" 'no_optional_binaries'
echo "# image size (bytes): $(docker image inspect "$IMAGE" --format '{{.Size}}')"
check "image has no baked-in secrets (docker inspect env)" '! docker inspect "$IMAGE" --format "{{json .Config.Env}}" | grep -qiE "SECRET|TOKEN|PASSWORD|APPROVAL|OPERATOR|DAFTRA_(API|WRITE)"'
check "image ships no test files" '! docker run --rm --entrypoint sh "$IMAGE" -c "ls /app/scripts" | grep -qE "\.test\.mjs|test-helper"'
check "container still running (no crash loop)" '[ "$(docker inspect -f "{{.State.Running}}" "$NAME")" = true ]'

# Second independent review, finding 3: with BASHT HQ enabled the file parsers run in a SEPARATE uid (broker-parse, 10002) behind a unix socket. A second
# container with HQ switched on (fake secrets, no published ports) proves it INSIDE the built image: who runs the worker, what it can see, what it cannot.
HQ_ENV=(-e "BROKER_HQ_ENABLED=1" -e "BROKER_HQ_GATEWAYS=TD-A" -e "BROKER_HQ_GATEWAY_SECRET_TD_A=smoke-gateway-secret-0123456789-0123456789-abcd"
        -e "BROKER_HQ_TENANT_ID=smoke" -e "BROKER_HQ_CONTROL_PLANE_URL=http://127.0.0.1:9" -e "BROKER_HQ_CP_SECRET=smoke-cp-secret-0123456789-0123456789-abcdefgh")
docker run -d --name "$NAME2" "${FAKE_ENV[@]}" "${HQ_ENV[@]}" "$IMAGE" >/dev/null || { echo "not ok - HQ container failed to start"; exit 1; }
for _ in $(seq 1 40); do docker exec "$NAME2" test -S /run/hq-parse/parse.sock 2>/dev/null && break; sleep 0.5; done
pid_of() { docker exec "$NAME2" sh -c 'for p in /proc/[0-9]*; do if tr "\000" " " < "$p/cmdline" 2>/dev/null | grep -q "$1"; then echo "${p#/proc/}"; fi; done | head -1' sh "$1"; }
uid_of_pid() { docker exec "$NAME2" awk '/^Uid:/{print $2}' "/proc/$1/status"; }
WPID="$(pid_of '[h]q-parse-worker.mjs')"; BPID="$(pid_of '[d]aftra-broker-service.mjs')"
export WPID BPID
check "HQ enabled: the parse worker is running as uid 10002 (broker-parse), the broker service as 10001" '[ -n "$WPID" ] && [ -n "$BPID" ] && [ "$(uid_of_pid "$WPID")" = 10002 ] && [ "$(uid_of_pid "$BPID")" = 10001 ]'
check "the worker socket is group-broker, mode 660 (the broker can use it, nobody else can)" '[ "$(docker exec "$NAME2" stat -c "%a %U %G" /run/hq-parse/parse.sock)" = "660 broker-parse broker" ]'
check "the worker has NO secret in its environment (scrubbed with env -i)" '! docker exec "$NAME2" sh -c "tr \"\\000\" \"\\n\" < /proc/$WPID/environ" 2>/dev/null | grep -qiE "SECRET|TOKEN|PASSWORD|DAFTRA|BROKER_|OPERATOR"'
check "the broker really parses THROUGH the worker inside the image (decode a PNG with the worker runner as uid 10001)" 'docker exec -u 10001 "$NAME2" node -e "
  Promise.all([import(\"/app/hq/hq-tools.mjs\"), import(\"/app/hq/hq-parse-client.mjs\"), import(\"/app/hq/hq-visual-gate.mjs\")]).then(async ([t, c, g]) => {
    t.setToolRunner(c.createWorkerRunner({ socketPath: \"/run/hq-parse/parse.sock\" }));
    const png = require(\"node:child_process\").execFileSync(\"convert\", [\"-size\", \"4x4\", \"xc:red\", \"png:-\"]);
    const d = await g.decode(png); process.exit(d.width === 4 && t.toolRunnerInfo().mode === \"worker\" ? 0 : 1); }).catch(() => process.exit(1))"'
# what a compromised parser (running as 10002) could try: the broker's environment (keys) and its private state
check "as the worker uid (10002): the broker's /proc environment is NOT readable" '! docker exec -u 10002 "$NAME2" sh -c "cat /proc/$BPID/environ >/dev/null" 2>/dev/null'
check "as the worker uid (10002): the broker's state directory is NOT readable or listable" '! docker exec -u 10002 "$NAME2" sh -c "ls /broker-data >/dev/null" 2>/dev/null'
check "HQ container still running and the HQ-disabled container never started a worker" '[ "$(docker inspect -f "{{.State.Running}}" "$NAME2")" = true ] && ! docker exec "$NAME" test -e /run/hq-parse/parse.sock'

echo "1..$N"; echo "# fails $FAILS"
[ "$FAILS" -eq 0 ]
