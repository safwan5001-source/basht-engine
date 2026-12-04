// Static invariants for both container images, their entrypoints and the Railway config. Offline, no Docker needed.
// Run: node --test scripts/check-dockerfiles.mjs
// Proves: the files say what the security design requires. Does NOT prove: that the images build or run
// (the CI `broker-image` job builds and smoke-runs the broker image) or anything about Railway's dashboard state.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (f) => readFileSync(join(root, f), 'utf8');
const code = (f) => read(f).split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');   // comments stripped
const SECRETISH = /DAFTRA_|BROKER_|APPROVAL|OPERATOR_|(?:API|SECRET|TOKEN|PASSWORD|PASSPHRASE|PRIVATE)[_]?KEY|SECRET|PASSWORD/i;

function dockerfileLines(f) {                                    // joins line continuations
  return code(f).replace(/\\\n/g, ' ').split('\n').map((l) => l.trim()).filter(Boolean);
}
function parseToml(text) {                                       // tiny TOML subset: [tables], key = "str"|number
  const out = {}; let cur = out;
  for (const raw of text.split('\n')) {
    const l = raw.replace(/#.*$/, '').trim(); if (!l) continue;
    const tbl = l.match(/^\[([^\]]+)\]$/); if (tbl) { cur = out[tbl[1]] = {}; continue; }
    const kv = l.match(/^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/); if (!kv) continue;
    cur[kv[1]] = /^".*"$/.test(kv[2].trim()) ? kv[2].trim().slice(1, -1) : Number.isNaN(Number(kv[2])) ? kv[2].trim() : Number(kv[2]);
  }
  return out;
}

// ---------------------------------------------------------------- OpenClaw service image
test('OpenClaw Dockerfile: Arabic fonts, skill copy, unchanged OpenClaw/Node pins', () => {
  const t = dockerfileLines('Dockerfile').join('\n');
  assert.match(t, /^FROM node:26-bookworm$/m, 'Node 26 base unchanged');
  assert.match(t, /\bfonts-noto-core\b/, 'Noto fonts (Arabic Naskh/Sans) installed');
  assert.match(t, /\bfontconfig\b/);
  assert.match(t, /fc-cache -f/);
  assert.match(t, /fc-match 'Noto Naskh Arabic' \| grep -qi 'NotoNaskhArabic'/, 'build fails if the Arabic font is not resolvable');
  assert.match(t, /^COPY skills \.\/skills$/m, 'self-contained skill is copied');
  assert.match(t, /^COPY --chmod=755 skill-sync\.sh \.\/skill-sync\.sh$/m);
  assert.match(t, /openclaw@2026\.11\.10/, 'OpenClaw pin unchanged');
  assert.match(t, /grep -Eq '\^v26\\\./, 'Node 26 runtime assertion unchanged');
  assert.match(t, /^ENTRYPOINT \["tini", "--", "\.\/entrypoint\.sh"\]$/m, 'launch chain unchanged');
  assert.match(t, /^HEALTHCHECK .*\/setup\/healthz/m, 'OpenClaw healthcheck unchanged');
  assert.match(t, /^EXPOSE 8080$/m);
  assert.ok(!/\bVOLUME\b/.test(t), 'no volume declared (Railway mounts /data)');
});

test('OpenClaw image and entrypoints hold no broker/Daftra secrets (no DAFTRA_*/BROKER_* anywhere outside comments)', () => {
  for (const f of ['Dockerfile', 'entrypoint.sh', 'skill-sync.sh']) {
    const c = code(f);
    assert.ok(!SECRETISH.test(c), f + ' mentions a secret-like name: ' + (c.match(SECRETISH) ?? [])[0]);
  }
  for (const l of dockerfileLines('Dockerfile').filter((x) => /^(ENV|ARG)\b/.test(x)))
    assert.ok(!/KEY|SECRET|TOKEN|PASSWORD/i.test(l), 'secret-like ENV/ARG: ' + l);
});

test('entrypoint.sh: existing behaviour intact, skill sync is fail-soft and runs before the unchanged exec line', () => {
  const lines = read('entrypoint.sh').split('\n');
  const t = read('entrypoint.sh');
  assert.match(t, /^set -e$/m);
  assert.match(t, /^chown -R openclaw:openclaw \/data$/m);
  assert.match(t, /^chmod 700 \/data$/m);
  assert.match(t, /cp -a \/home\/linuxbrew\/\.linuxbrew \/data\/\.linuxbrew/);
  assert.match(t, /ln -sfn \/data\/\.linuxbrew \/home\/linuxbrew\/\.linuxbrew/);
  assert.equal(lines.filter((l) => l.trim()).at(-1), 'exec gosu openclaw node src/server.js', 'launch line is the last command, unchanged');
  const sync = t.indexOf('/app/skill-sync.sh /app/skills'); const exec = t.indexOf('exec gosu openclaw');
  assert.ok(sync > 0 && sync < exec);
  assert.match(t, /skill-sync\.sh \/app\/skills "\$\{OPENCLAW_WORKSPACE_DIR:-\/data\/workspace\}" openclaw:openclaw \\\n\s+\|\| echo/, 'a sync failure must not stop the Gateway');
});

test('marketing installer is shipped and called fail-soft with an explicit fixed allowlist', () => {
  const docker = dockerfileLines('Dockerfile').join('\n');
  const entry = read('entrypoint.sh');
  const installer = read('scripts/install-marketing-skills.sh');
  assert.match(docker, /^COPY --chmod=755 scripts\/install-marketing-skills\.sh \.\/install-marketing-skills\.sh$/m);
  assert.match(entry, /\/app\/install-marketing-skills\.sh \/app\/skills/);
  assert.ok(entry.indexOf('/app/install-marketing-skills.sh') < entry.indexOf('exec gosu openclaw'));
  assert.match(entry, /marketing skill installation incomplete/, 'fail-soft startup');
  for (const name of ['basht-market-intelligence','basht-marketing-strategy','basht-creative-direction',
    'basht-social-media','basht-ads-campaigns','basht-performance-analytics','basht-video-creative',
    'basht-local-seo','basht-conversion-optimization','basht-marketing-automation']) {
    assert.ok(installer.includes(name), 'missing allowlisted skill: ' + name);
  }
  assert.match(installer, /mv -Tn/, 'never clobber an existing skill');
});

test('main exec sandbox (DEC-05): shipped inert, users created, no baked SSH keys, entrypoint gated by BASHT_MAIN_EXEC_SANDBOX=1', () => {
  const docker = dockerfileLines('Dockerfile').join('\n'); const entry = read('entrypoint.sh');
  assert.match(docker, /\bopenssh-server\b/); assert.match(docker, /\bacl\b/);
  assert.match(docker, /useradd --system -U -M .* basht-sbx/); assert.match(docker, /usermod -p '\*' basht-sbx/, 'sandbox user is never password-usable');
  assert.match(docker, /rm -f \/etc\/ssh\/ssh_host_\*/, 'no SSH host key is baked into the image');
  assert.match(docker, /^COPY --chmod=755 scripts\/main-exec-sandbox\.sh \.\/main-exec-sandbox\.sh$/m);
  assert.match(docker, /^COPY plugins\/basht-main-exec-env \.\/plugins\/basht-main-exec-env$/m);
  assert.match(docker, /chown root:root \/app\/main-exec-sandbox\.sh/, 'the script root runs at boot is not writable by the Gateway user');
  assert.ok(!/^(ENV|ARG)\s+BASHT_MAIN_EXEC_SANDBOX/m.test(docker), 'flag defaults to off: never set in the image');
  const gate = (re) => { const i = entry.search(re); assert.ok(i > 0, String(re)); return i; };
  const mig = gate(/main-exec-sandbox\.sh migrate/), prep = gate(/main-exec-sandbox\.sh prepare/), sup = gate(/main-exec-sandbox\.sh supervise/), skill = gate(/\/app\/skill-sync\.sh \/app\/skills/), ex = gate(/exec gosu openclaw/);
  assert.ok(mig < skill && skill < prep && prep < sup && sup < ex, 'migrate, skill syncs, prepare, supervise, then the unchanged launch');
  assert.equal((code('entrypoint.sh').match(/BASHT_MAIN_EXEC_SANDBOX/g) ?? []).length, 1, 'one gate');
  assert.match(entry, /\[ "\$\{BASHT_MAIN_EXEC_SANDBOX:-0\}" = "1" \]/, 'only the literal 1 enables it');
});

// ---------------------------------------------------------------- broker image
test('Dockerfile.broker: the apt package set is a deliberate allowlist (DEC-41 / K8): visual-gate decoders only, no recommends, no extra coders', () => {
  const t = dockerfileLines('Dockerfile.broker').join('\n');
  const m = /apt-get install -y --no-install-recommends\s+([\s\S]*?)&&\s*rm -rf \/var\/lib\/apt\/lists/.exec(t.replace(/\\\n/g, ' '));
  assert.ok(m, 'the single apt-get install must use --no-install-recommends');
  const pkgs = m[1].split(/\s+/).filter(Boolean).sort();
  assert.deepEqual(pkgs, ['ca-certificates', 'gosu', 'imagemagick', 'poppler-utils', 'tini', 'unzip'],
    'any other package in the broker image needs its own review (surface, size, decoders): update this list deliberately');
  for (const banned of [/ghostscript|\bgs\b/i, /librsvg|rsvg/i, /inkscape/i, /libmagickcore-[\w.-]*extra/i, /imagemagick-[\w.-]*doc/i, /\bsudo\b/])
    assert.ok(!banned.test(t), 'Dockerfile.broker must not contain ' + banned);
  assert.match(t, /^COPY broker\/hq\/lib \.\/hq$/m, 'the visual gate and its ImageMagick policy ship with the HQ extension');
  assert.ok(existsSync(join(root, 'broker/hq/lib/magick-policy/policy.xml')), 'the restrictive ImageMagick policy must exist');
  const pol = read('broker/hq/lib/magick-policy/policy.xml');
  assert.match(pol, /<policy domain="coder" rights="none" pattern="\*"\/>/, 'policy: every coder denied by default');
  assert.match(pol, /<policy domain="delegate" rights="none" pattern="\*"\/>/, 'policy: no delegates');
  assert.match(pol, /<policy domain="path" rights="none" pattern="@\*"\/>/, 'policy: no @file indirection');
  assert.ok(!/pattern="\{[^}]*(SVG|MVG|MSL|URL|HTTP|HTTPS|PS|EPS|PDF|XPS|EPHEMERAL)/i.test(pol), 'policy: no script / vector / remote coder is allowed');
  // The mandatory core library ships coder modules apt cannot leave out (msl, pdf, ps, url -> http/https/ftp, xps, vips ...): the policy is the
  // boundary, so its allowlist is pinned to EXACTLY the formats the gate decodes. Widening it must be a deliberate, reviewed edit of this list.
  const allow = [...pol.matchAll(/<policy domain="coder" rights="read\|write" pattern="\{([^}]*)\}"\/>/g)].map((m) => m[1].split(',').map((x) => x.trim()).sort());
  assert.equal(allow.length, 1, 'policy: exactly one coder allowlist entry');
  assert.deepEqual(allow[0], ['GIF', 'GRAY', 'INFO', 'JPEG', 'JPG', 'NULL', 'PNG', 'RGB', 'RGBA', 'WEBP'], 'policy: coder allowlist changed');
});

test('Dockerfile.broker + entrypoint: the file parsers run in their own uid with a scrubbed environment (second review, finding 3)', () => {
  const d = dockerfileLines('Dockerfile.broker').join('\n'); const e = code('broker-entrypoint.sh');
  assert.match(d, /groupadd --system --gid 10002 broker-parse/); assert.match(d, /useradd --system --uid 10002 --gid broker-parse .* broker-parse/);
  assert.match(d, /ENV BROKER_HQ_PARSE_REQUIRED=1/, 'the isolated parser is mandatory whenever HQ is enabled');
  assert.match(e, /BROKER_HQ_ENABLED/); assert.match(e, /gosu "\$PARSE_USER:\$PARSE_USER" env -i /, 'worker starts with a scrubbed environment (env -i), never the broker environment');
  assert.doesNotMatch(e, /env -i[^\n]*(SECRET|TOKEN|PASSWORD|DAFTRA|OPERATOR)/, 'no secret is handed to the worker');
  assert.match(e, /install -d -o "\$PARSE_USER" -g "\$RUN_USER" -m 2770/, 'socket dir: worker-owned, group broker');
  assert.match(e, /BROKER_HQ_PARSE_REQUIRED[^\n]*die/, 'unprivileged start with the parser required fails closed');
  // the worker never runs as root and the broker code has no direct parser exec left
  assert.match(read('broker/hq/lib/hq-parse-worker.mjs'), /refusing to run as root/);
  for (const f of ['broker/hq/lib/hq-visual-gate.mjs', 'broker/hq/lib/hq-attachments.mjs']) assert.doesNotMatch(code(f), /child_process/, f + ' must not exec parsers itself');
});

test('Dockerfile.broker: minimal, pinned, non-root drop, healthcheck, only the skill scripts', () => {
  const lines = dockerfileLines('Dockerfile.broker'); const t = lines.join('\n');
  const from = lines.filter((l) => /^FROM\b/.test(l));
  assert.equal(from.length, 1, 'single stage, single base');
  assert.match(from[0], /^FROM node:26-bookworm-slim$/, 'pinned major + distro, slim, never :latest');
  for (const banned of [/openclaw/i, /chromium/i, /chrome/i, /linuxbrew|homebrew/i, /python/i, /build-essential|gcc|g\+\+|\bmake\b/i, /\bcurl\b|\bwget\b/i, /\bgit\b/i, /\|\s*(ba)?sh\b/, /npm install|pnpm|yarn/i])
    assert.ok(!banned.test(t), 'Dockerfile.broker must not contain ' + banned);
  assert.match(t, /\bgosu\b/); assert.match(t, /\btini\b/);
  assert.match(t, /useradd --system --uid 10001 --gid broker .*--shell \/usr\/sbin\/nologin broker/);
  assert.match(t, /^COPY skills\/basht-daftra\/scripts \.\/scripts$/m, 'only the skill scripts are copied');
  assert.ok(!/^COPY \. /m.test(t) && !/^ADD /m.test(t), 'no blanket COPY/ADD');
  assert.match(t, /^COPY --chmod=755 broker-entrypoint\.sh \/usr\/local\/bin\/broker-entrypoint\.sh$/m);
  assert.match(t, /^ENTRYPOINT \["tini", "--", "\/usr\/local\/bin\/broker-entrypoint\.sh"\]$/m);
  assert.match(t, /^HEALTHCHECK .*\/healthz/m);
  assert.match(t, /^ENV BROKER_STATE_DIR=\/broker-data$/m);
  assert.match(t, /^EXPOSE 8080$/m, 'only the public console port is exposed');
  assert.ok(!/8081/.test(t.replace(/BROKER_PRIVATE_PORT=8081/, '')), 'private agent port is never EXPOSEd');
  for (const l of lines.filter((x) => /^(ENV|ARG)\b/.test(x)))
    assert.ok(!/KEY|SECRET|TOKEN|PASSWORD|APPROVAL|OPERATOR/i.test(l), 'secret-like ENV/ARG baked into the image: ' + l);
  assert.ok(!/BROKER_AGENT_TOKEN|OPERATOR_|DAFTRA_(API|WRITE|APPROVAL)/.test(t), 'no secret names with values in the image');
});

test('broker-entrypoint.sh: validates the volume path, drops privileges, never prints secrets', () => {
  const t = read('broker-entrypoint.sh'); const c = code('broker-entrypoint.sh');
  assert.match(t, /^set -euo pipefail$/m);
  assert.match(c, /exec gosu "\$RUN_USER:\$RUN_USER" node "\$APP"/);
  assert.match(c, /chmod 700 -- "\$STATE"/);
  assert.match(c, /chown -R -h "\$RUN_USER:\$RUN_USER"/);
  assert.match(c, /\[ ! -L "\$STATE" \]/);
  assert.match(c, /realpath/);
  assert.match(c, /command -v gosu/);
  assert.ok(!/\bset -x\b|\bprintenv\b|\benv\b\s*(\||$)|\bdeclare -x\b|\bexport -p\b/.test(c), 'no env dumps / xtrace');
  assert.ok(!/echo[^\n]*\$\{?(DAFTRA|BROKER_AGENT|OPERATOR)/.test(c), 'never echoes secret variables');
  assert.ok(/\/app\/scripts\/daftra-broker-service\.mjs/.test(c));
});

test('railway.broker.toml is an optional reference; root railway.toml leaves the Dockerfile choice to RAILWAY_DOCKERFILE_PATH', () => {
  const b = parseToml(read('railway.broker.toml'));
  assert.equal(b.build.builder, 'dockerfile');
  assert.equal(b.build.dockerfilePath, 'Dockerfile.broker');
  assert.equal(b.deploy.healthcheckPath, '/healthz');
  assert.equal(b.deploy.restartPolicyType, 'on_failure');
  assert.ok(Number(b.deploy.healthcheckTimeout) > 0);
  assert.equal(b.variables, undefined, 'no [variables] (and so no secrets) in railway.broker.toml');
  assert.match(read('railway.broker.toml'), /RAILWAY_DOCKERFILE_PATH=Dockerfile\.broker/, 'primary wiring documented in the file');
  assert.match(read('railway.broker.toml'), /deprecated/i, 'deprecation noted');
  // the broker must work WITH the root railway.toml present (it applies to every service built from the repo root)
  const r = parseToml(read('railway.toml'));
  assert.equal(r.build.dockerfilePath, undefined, 'root railway.toml must not pin a dockerfilePath, or the service variable could not select Dockerfile.broker');
  assert.equal(r.build.builder, 'dockerfile');
  assert.equal(r.deploy.healthcheckPath, '/setup/healthz');
  assert.equal(String(r.variables?.PORT), '8080', 'root PORT=8080 matches the broker public console port default');
  const svc = join(root, 'skills/basht-daftra/scripts/daftra-broker-service.mjs');
  if (existsSync(svc)) {
    const s = readFileSync(svc, 'utf8');
    assert.ok(s.includes('/setup/healthz') && s.includes('/healthz'), 'broker service answers both /healthz and the root railway.toml healthcheck /setup/healthz');
  }
});

test('.dockerignore keeps tests, git data and env files out of both images; the broker entry has no test-only imports', () => {
  const ig = read('.dockerignore').split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
  for (const need of ['.git', 'node_modules', '.env', 'skills/**/*.test.mjs', 'skills/**/*.test-helper.mjs']) assert.ok(ig.includes(need), '.dockerignore lacks ' + need);
  assert.ok(ig.includes('!.env.example'));
  const dir = join(root, 'skills/basht-daftra/scripts'); const entry = join(dir, 'daftra-broker-service.mjs');
  if (!existsSync(entry)) return;                                      // service not present in this checkout
  const isIgnored = (f) => /\.test\.mjs$|\.test-helper\.mjs$/.test(f);
  const seen = new Set(); const stack = ['daftra-broker-service.mjs'];
  while (stack.length) {
    const f = stack.pop(); if (seen.has(f)) continue; seen.add(f);
    assert.ok(existsSync(join(dir, f)), 'broker import graph references a missing file: ' + f);
    assert.ok(!isIgnored(f), 'broker import graph needs an image-excluded test file: ' + f);
    const src = readFileSync(join(dir, f), 'utf8');
    for (const m of src.matchAll(/(?:from|import)\s*\(?\s*['"]\.\/([\w.-]+\.mjs)['"]/g)) stack.push(m[1]);
  }
  for (const f of seen) assert.ok(!/^\.\.\//.test(f));
});

test('every shell entrypoint parses with bash -n (and shellcheck when installed)', (t) => {
  for (const f of ['entrypoint.sh', 'broker-entrypoint.sh', 'skill-sync.sh', 'scripts/test-entrypoint.sh']) {
    const r = spawnSync('bash', ['-n', join(root, f)], { encoding: 'utf8' });
    assert.equal(r.status, 0, f + ': ' + r.stderr);
    const first = read(f).split('\n')[0]; assert.equal(first, '#!/bin/bash', f + ' shebang');
  }
  const sc = spawnSync('shellcheck', ['--version'], { encoding: 'utf8' });
  if (sc.status !== 0) return t.diagnostic('shellcheck not installed: skipped');
  for (const f of ['broker-entrypoint.sh', 'skill-sync.sh']) {
    const r = spawnSync('shellcheck', ['-S', 'warning', join(root, f)], { encoding: 'utf8' });
    assert.equal(r.status, 0, f + ': ' + r.stdout);
  }
});

test('the legacy Python exporter is gone and nothing references it', () => {
  const dir = join(root, 'skills/basht-daftra/scripts');
  assert.ok(!readdirSync(dir).some((f) => /\.py$/.test(f)), 'no Python files in the skill bundle');
  const hits = [];
  const walk = (d) => { for (const e of readdirSync(d, { withFileTypes: true })) {
    if (['.git', 'node_modules'].includes(e.name)) continue;
    const p = join(d, e.name);
    if (e.isDirectory()) walk(p); else if (/\.(mjs|js|json|md|ya?ml|toml|sh)$/.test(e.name) && !p.endsWith('check-dockerfiles.mjs') && !p.endsWith('DAFTRA_PACKAGING_NOTES.md')) {
      if (/daftra_office_export|test_daftra_office_export|unittest discover/.test(readFileSync(p, 'utf8'))) hits.push(p.slice(root.length + 1));
    } } };
  walk(root);
  assert.deepEqual(hits, [], 'stale references to the removed Python exporter');
});


test('Claude CLI is pinned and uses private persistent configuration without changing launch', () => {
  const docker = dockerfileLines('Dockerfile').join('\n');
  const entry = read('entrypoint.sh');
  assert.match(docker, /npm install -g --allow-scripts=@anthropic-ai\/claude-code @anthropic-ai\/claude-code@2\.1\.332/);
  assert.ok(docker.includes("claude --version | grep -Eq '^2\\.1\\.332( |$)'"));
  assert.match(docker, /USER openclaw\nRUN .*claude auth --help/);
  assert.ok(docker.includes('test "$(id -un)" = openclaw'));
  assert.match(docker, /^ENV CLAUDE_CONFIG_DIR=\/data\/claude$/m);
  assert.match(entry, /\[ ! -L \/data\/claude \] && install -d -m 700 -o openclaw -g openclaw \/data\/claude/);
  assert.match(entry, /export CLAUDE_CONFIG_DIR=\/data\/claude/);
  assert.match(entry, /unset CLAUDE_CONFIG_DIR/);
  assert.ok(entry.indexOf('export CLAUDE_CONFIG_DIR') < entry.indexOf('exec gosu openclaw'));
  assert.ok(!/claude auth login|--set-default/.test(code('entrypoint.sh')));
});

test('office layer: a hash-locked venv for the WRITERS only; no OCR, no extractor, no worker, no self-test in the OpenClaw image (reading is the basht-docs service)', () => {
  const t = dockerfileLines('Dockerfile').join('\n');
  assert.match(t, /\bpython3-venv\b/);
  assert.ok(!/tesseract/i.test(t), 'no OCR engine in the OpenClaw image: reading documents happens in basht-docs');
  assert.ok(!/libreoffice|soffice|unoconv/i.test(t), 'no LibreOffice (docs/BASHT_OFFICE.md, O-D2)');
  assert.match(t, /^COPY tools\/office\/requirements\.txt /m);
  assert.match(t, /python3 -m venv \/opt\/basht-office/);
  const pip = t.match(/\/opt\/basht-office\/bin\/pip install ([^&]+)/);
  assert.ok(pip, 'the venv is installed with pip from the lock file');
  for (const flag of ['--require-hashes', '--no-deps', '--only-binary=:all:', '--no-cache-dir']) assert.ok(pip[1].includes(flag), 'pip install lacks ' + flag);
  assert.equal((t.match(/pip install/g) ?? []).length, 1, 'exactly one pip install in the image');
  assert.match(t, /pip uninstall -y -q pip setuptools/, 'the venv cannot install anything later');
  assert.match(t, /import openpyxl, docx, pptx, xlsxwriter, pypdf, pypdfium2, defusedxml, xlrd, lxml, PIL/, 'build-time import check');
  assert.match(t, /^COPY tools\/docs-client \.\/tools\/docs-client$/m, 'the service client ships');
  assert.match(t, /^COPY tools\/office\/basht_extract\.py \.\/tools\/office\/basht_extract\.py$/m);
  assert.ok(!/^COPY tools\/office \.\/tools\/office$/m.test(t), 'the whole extractor directory is NOT copied');
  assert.ok(!/safe_extract|worker\.py|--selftest/.test(t), 'no extractor, worker or self-test in this image');
  assert.match(t, /^COPY --chmod=755 tools\/office\/basht-extract \/usr\/local\/bin\/basht-extract$/m, 'basht-extract on PATH');
  assert.match(read('tools/office/basht-extract'), /^exec \/opt\/basht-office\/bin\/python -I -S \/app\/tools\/office\/basht_extract\.py "\$@"$/m);
  const ig = read('.dockerignore').split('\n').map((l) => l.trim());
  assert.ok(ig.includes('tools/office/tests'), 'extractor tests never ship');
  // every requirement line is pinned with at least one sha256
  const req = read('tools/office/requirements.txt').replace(/\\\n\s*/g, ' ').split('\n').filter((l) => l && !l.startsWith('#'));
  assert.ok(req.length >= 8);
  for (const l of req) assert.match(l.trim(), /^[a-z0-9-]+==[0-9][^ ]*( +--hash=sha256:[0-9a-f]{64})+$/, 'unpinned or unhashed: ' + l);
});

test('office documents skill v3: synced fail-soft and only while BASHT_FILES=on, before the exec line', () => {
  const entry = read('entrypoint.sh');
  const i = entry.indexOf('basht-office-documents');
  assert.ok(i > 0 && i < entry.indexOf('exec gosu openclaw'));
  assert.match(entry, /if \[ "\$\{BASHT_FILES:-\}" = "on" \]; then\n\s+\/app\/skill-sync\.sh \/app\/skills "\$\{OPENCLAW_WORKSPACE_DIR:-\/data\/workspace\}" openclaw:openclaw basht-office-documents \\\n\s+\|\| echo/);
  assert.match(read('skill-sync.sh'), /basht-daftra\|basht-accounting\|basht-transport-sales\|basht-office-documents\) ;;/);
  const skill = read('skills/basht-office-documents/SKILL.md');
  assert.match(skill, /^name: basht-office-documents$/m);
  assert.match(skill, /^description: "v3\./m, 'skill-sync recognises v3 by this description prefix (backup of older copies)');
  assert.match(skill, /basht-extract <id>/);
});

// ---------------------------------------------------------------- basht-docs image (private document-reading service)
test('Dockerfile.docs: separate machine without production data, three identities, the unchanged extractor, build gate at the required level', () => {
  const t = dockerfileLines('Dockerfile.docs').join('\n');
  assert.match(t, /^FROM debian:bookworm-slim$/m);
  assert.ok(!/^USER\b/m.test(t), 'the launcher starts as root and drops the front and every job to their own uids itself: no USER directive, and never a runtime shell');
  assert.match(t, /useradd --system --uid 10001 --gid docs .*--shell \/usr\/sbin\/nologin docs\b/, 'the HTTP front (holds the token)');
  assert.match(t, /useradd --system --uid 10002 --gid docsparse .*--shell \/usr\/sbin\/nologin docsparse\b/, 'the parser: another uid, another group');
  assert.ok(!/\bVOLUME\b/.test(t), 'no volume: nothing persists and no production data is reachable');
  assert.ok(!/^(ENV|ARG)\b.*(KEY|SECRET|TOKEN|PASSWORD|DATABASE|URL)/mi.test(t), 'no secret-like ENV/ARG: the token is a Railway variable the owner sets, never in the image');
  assert.ok(!SECRETISH.test(code('Dockerfile.docs')), 'no secret-like name anywhere outside comments');
  assert.deepEqual([...t.matchAll(/^COPY (?:--chmod=\d+ )?(\S+)/gm)].map((m) => m[1]).sort(),
    ['skills/basht-office-documents/scripts/office_common.py', 'skills/basht-office-documents/scripts/validate_output.py', 'tools/docs-service/executor.py',
      'tools/docs-service/launcher.py', 'tools/docs-service/server.py', 'tools/office', 'tools/office/requirements.txt'].sort(),
    'only the extractor, its pins, the three service files and the two files validate_output needs are copied');
  assert.match(t, /DOCS_REQUIRE_SANDBOX=seccomp/, 'the isolation requirement is explicit (kernel/Landlock does not exist on Railway)');
  assert.match(t, /DOCS_VALIDATE_SCRIPT=\/app\/skills\/basht-office-documents\/scripts\/validate_output\.py/, 'validate_output runs through the same isolated service');
  assert.ok(!/DOCS_REAP_STRAYS|DOCS_ALLOW_UNPRIVILEGED|DOCS_ALLOW_NO_AUTH|DOCS_ALLOW_ROOT/.test(t.replace(/#.*$/gm, '')), 'no lab-only switch in the image');
  assert.match(t, /runuser -u docsparse -- env TMPDIR=\/tmp\/gate OFFICE_REQUIRE_SANDBOX=seccomp \/opt\/basht-office\/bin\/python -I -S \/app\/tools\/office\/safe_extract\.py --selftest/, 'build gate = the extractor self-test, as the PARSER uid');
  assert.match(t, /echo "\$rep"; exit 1/, 'the report is printed when the gate fails');
  assert.match(t, /--require-hashes/); assert.match(t, /--only-binary=:all:/); assert.match(t, /pip uninstall -y -q pip setuptools/);
  assert.ok(!/libreoffice|openclaw|node\b|npm|gosu|sudo/i.test(t.replace(/#.*$/gm, '')), 'no OpenClaw, Node, LibreOffice or privilege tooling in this image');
  assert.match(t, /^EXPOSE 8080$/m);
  assert.match(t, /^HEALTHCHECK .*\/healthz/m);
  assert.match(t, /^ENTRYPOINT \["tini", "--", "python3", "-I", "-S", "\/app\/tools\/docs-service\/launcher\.py"\]$/m);
});

test('railway.docs.toml is an optional reference with no variables or secrets; the repo-root healthcheck path is answered by the service', () => {
  const c = parseToml(read('railway.docs.toml'));
  assert.equal(c.build.dockerfilePath, 'Dockerfile.docs');
  assert.equal(c.deploy.healthcheckPath, '/healthz');
  assert.ok(!('variables' in c), 'no variables in the reference file');
  assert.ok(!SECRETISH.test(code('railway.docs.toml')));
  assert.match(read('tools/docs-service/server.py'), /"\/healthz", "\/setup\/healthz"/, 'root railway.toml healthcheck (/setup/healthz) works on this service too');
});

test('.dockerignore: the docs service tests never ship', () => {
  assert.match(read('.dockerignore'), /^tools\/docs-service\/tests$/m);
});
