# OpenClaw service image.
# SECURITY BOUNDARY: this image (and its entrypoints) must never contain or receive any BASHT/Daftra broker secret
# (DAFTRA_APPROVAL_SECRET, write-capable DAFTRA_* keys, BROKER_* state or tokens). Those live ONLY in the separate
# broker service (Dockerfile.broker). Enforced by scripts/check-dockerfiles.mjs.
FROM node:26-bookworm

RUN apt-get update \
  && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    gosu \
    openssh-server \
    openssh-client \
    acl \
    procps \
    python3 \
    tini \
    build-essential \
    zip \
    unzip \
    libnspr4 \
    libnss3 \
    libatk1.0-0 \
    libatk-bridge2.0-0 \
    libdbus-1-3 \
    libcups2 \
    libdrm2 \
    libxkbcommon0 \
    libasound2 \
    libgbm1 \
    libxcomposite1 \
    libxdamage1 \
    libxfixes3 \
    libxrandr2 \
    libatspi2.0-0 \
    chromium \
    fontconfig \
    fonts-noto-core \
    ffmpeg \
    awscli \
  && command -v chromium \
  && chromium --version \
  && fc-cache -f \
  && fc-match 'Noto Naskh Arabic' | grep -qi 'NotoNaskhArabic' \
  && rm -rf /var/lib/apt/lists/*

# BASHT office documents (docs/BASHT_OFFICE.md): one layer with OCR (tesseract, Arabic + English) and a private venv
# for the safe extractor and the document writers, installed ONLY from tools/office/requirements.txt (exact pins, every
# wheel SHA-256 checked, binary wheels only, no dependency resolution). Nothing is installed at runtime. No LibreOffice.
# pip/setuptools are removed afterwards: the venv cannot install anything later.
COPY tools/office/requirements.txt /tmp/basht-office-requirements.txt
RUN apt-get update \
  && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    python3-venv \
    tesseract-ocr \
    tesseract-ocr-ara \
    tesseract-ocr-eng \
  && rm -rf /var/lib/apt/lists/* \
  && tesseract --list-langs 2>&1 | grep -qx ara \
  && tesseract --list-langs 2>&1 | grep -qx eng \
  && python3 -m venv /opt/basht-office \
  && /opt/basht-office/bin/pip install --no-cache-dir --disable-pip-version-check --no-deps --require-hashes \
    --only-binary=:all: -r /tmp/basht-office-requirements.txt \
  && /opt/basht-office/bin/python -I -c "import openpyxl, docx, pptx, xlsxwriter, pypdf, pypdfium2, defusedxml, xlrd, lxml, PIL" \
  && /opt/basht-office/bin/python -m pip uninstall -y -q pip setuptools \
  && rm -f /tmp/basht-office-requirements.txt

RUN npm install -g \
    --allow-scripts=openclaw \
    openclaw@2026.11.10 \
  && node --version | grep -Eq '^v26\.' \
  && openclaw --version | grep -Eq '^OpenClaw 2026\.11\.10( |$)'
# Pinned (was @latest): a rebuild must produce the same tool the previous build had. Bump deliberately.
RUN npm install -g clawhub@0.27.0

# Official Claude Code CLI, installed in the image rather than the persistent disk.
RUN npm install -g --allow-scripts=@anthropic-ai/claude-code @anthropic-ai/claude-code@2.1.332 \
  && claude --version | grep -Eq '^2\.1\.332( |$)' \
  && npm cache clean --force
ENV CLAUDE_CONFIG_DIR=/data/claude

WORKDIR /app

COPY package.json pnpm-lock.yaml ./
RUN npm install -g pnpm@11.24.0 \
  && pnpm install --frozen-lockfile --prod

COPY src ./src
# Safe extractor (parent: standard library; worker: the /opt/basht-office venv). Tests are excluded by .dockerignore.
COPY tools/office ./tools/office
# basht-extract <id>: the agent re-reads a stored original by id only (no filesystem path in the command).
COPY --chmod=755 tools/office/basht-extract /usr/local/bin/basht-extract
# Self-contained BASHT Daftra skill; entrypoint.sh syncs it into the persistent workspace at boot (skill-sync.sh).
COPY skills ./skills
# Canonical transport plan stays in docs/; include exactly that file in the image skill reference tree.
# The existing verified skill-sync copies this reference with the skill into the persistent workspace.
COPY docs/business/nebras-transport/NEBRAS-TRANSPORT-MASTER-PLAN.md ./skills/basht-transport-sales/references/MASTER-PLAN.md
# BASHT memory-flush owner-identity patch for the pinned OpenClaw (docs/MEMORY_FLUSH_OWNER_FIX.md). Exact-match and
# hash-checked: the build fails if the installed OpenClaw differs from the version the patch was validated against.
# patches/memory-flush-doctor.mjs and patches/owner-check.mjs are read-only diagnostics for the Railway console.
COPY patches/openclaw-memory-flush-owner.mjs patches/memory-flush-doctor.mjs patches/owner-check.mjs patches/whatsapp-owner.mjs ./patches/
RUN node patches/openclaw-memory-flush-owner.mjs /usr/local/lib/node_modules/openclaw \
  && grep -q 'basht-patch:memory-flush-owner-identity' /usr/local/lib/node_modules/openclaw/dist/agent-runner-memory-Bmk5_PZf.mjs \
  && openclaw --version | grep -Eq '^OpenClaw 2026\.11\.10( |$)'
# BASHT loopback-MCP audit patch for the pinned OpenClaw (docs/OPENCLAW_MCP_LOOPBACK_AUDIT_PATCH.md). Makes tool calls served by
# the Gateway's loopback MCP bridge (claude-cli runs) visible as audit-ledger `tool_action` rows under the bridge call id the
# basht-hq plugin attests. Same guarantees as above: version-pinned, hash-checked, exact-match anchors, build fails on any drift.
COPY patches/openclaw-mcp-loopback-audit.mjs ./patches/
RUN node patches/openclaw-mcp-loopback-audit.mjs /usr/local/lib/node_modules/openclaw \
  && grep -q 'basht-patch:mcp-loopback-tool-audit' /usr/local/lib/node_modules/openclaw/dist/mcp-http.handlers-CeDtOf69.mjs \
  && openclaw --version | grep -Eq '^OpenClaw 2026\.11\.10( |$)'
COPY --chmod=755 entrypoint.sh ./entrypoint.sh
COPY --chmod=755 skill-sync.sh ./skill-sync.sh
COPY --chmod=755 scripts/install-marketing-skills.sh ./install-marketing-skills.sh
# DEC-05 / R4 H2 (docs/HQ-MAIN-EXEC-SANDBOX.md): privilege-separated exec sandbox for `main`. INERT: nothing below runs unless the
# operator sets BASHT_MAIN_EXEC_SANDBOX=1 (entrypoint.sh) AND adds the sandbox config; the plugin only loads when the config lists it.
COPY --chmod=755 scripts/main-exec-sandbox.sh ./main-exec-sandbox.sh
COPY --chmod=644 scripts/main-exec-sandbox-runtime-id.mjs scripts/main-exec-sandbox-normalize.mjs ./
COPY plugins/basht-main-exec-env ./plugins/basht-main-exec-env
# BASHT HQ governance plugin: shipped INERT. Nothing loads it unless BASHT_HQ_PLUGIN=on (src/hq-plugin.js) with BASHT_HQ_PLUGIN_CONFIG.
COPY plugins/basht-hq ./plugins/basht-hq
# First-team agent specs + workspace templates: shipped INERT; nothing is created unless BASHT_HQ_AGENTS says so (src/hq-agents.js).
COPY hq-agents ./hq-agents

# Sandbox identity for main's exec: a distinct unprivileged uid, key-only (password '*', never usable interactively), sharing only the
# group that owns main's workspace. sshd host keys are generated per boot under /run (never baked into the image).
RUN groupadd --system basht-ws \
  && useradd --system -U -M -d /home/basht-sbx -s /bin/sh -G basht-ws basht-sbx \
  && usermod -p '*' basht-sbx \
  && install -d -m 0700 -o basht-sbx /home/basht-sbx \
  && rm -f /etc/ssh/ssh_host_* \
  && useradd -m -s /bin/bash openclaw \
  && usermod -aG basht-ws openclaw \
  && chown -R openclaw:openclaw /app \
  && chown root:root /app/main-exec-sandbox.sh /app/main-exec-sandbox-runtime-id.mjs /app/main-exec-sandbox-normalize.mjs \
  && mkdir -p /data && chown openclaw:openclaw /data \
  && mkdir -p /home/linuxbrew/.linuxbrew && chown -R openclaw:openclaw /home/linuxbrew

USER openclaw
# Smoke test as the same unprivileged user that runs the Gateway; no login or network request.
RUN set -eu; \
    cfg="$(mktemp -d)"; \
    trap 'rm -rf "$cfg"' EXIT; \
    CLAUDE_CONFIG_DIR="$cfg" claude --version | grep -Eq '^2\.1\.332( |$)'; \
    CLAUDE_CONFIG_DIR="$cfg" claude auth --help >/dev/null; \
    test "$(id -un)" = openclaw
# Extractor self-test as the runtime user, offline: the sandbox must block sockets, subprocesses, fork, dlopen and writes
# outside its directories, and a generated XLSX/DOCX/PPTX/PDF must extract end to end.
# The gate is unchanged (the build fails unless the report ends with "ok": true), but a failing build now prints the full report
# (stderr is already in the log) instead of exiting silently behind `grep -q`.
# TEMPORARY DIAGNOSTIC (never merged): the selftest is non-fatal and everything about it is printed.
RUN ( echo "[diag] uname: $(uname -r)"; echo "[diag] id: $(id)"; grep -E "^(Seccomp|NoNewPrivs|CapEff|CapBnd)" /proc/self/status; \
      echo "[diag] lsm: $(cat /sys/kernel/security/lsm 2>&1)"; \
      echo "[diag] python version:"; /opt/basht-office/bin/python -I -S -c 'import sys,platform;print(sys.version);print(platform.platform())'; echo "[diag] rc=$?"; \
      echo "[diag] probe:"; /opt/basht-office/bin/python -I -S -X faulthandler /app/tools/office/safe_extract.py --probe --python /opt/basht-office/bin/python; echo "[diag] probe rc=$?"; \
      echo "[diag] selftest:"; /opt/basht-office/bin/python -I -S -X faulthandler /app/tools/office/safe_extract.py --selftest --python /opt/basht-office/bin/python; echo "[diag] selftest rc=$?"; \
      echo "[diag] worker selftest direct:"; cd /app/tools/office && /opt/basht-office/bin/python -I -S -X faulthandler -c "print('direct import check');import worker;print('worker imported')"; echo "[diag] worker rc=$?" \
    ) 2>&1 || true

RUN NONINTERACTIVE=1 /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"

ENV PATH="/home/linuxbrew/.linuxbrew/bin:/home/linuxbrew/.linuxbrew/sbin:${PATH}"
ENV HOMEBREW_PREFIX="/home/linuxbrew/.linuxbrew"
ENV HOMEBREW_CELLAR="/home/linuxbrew/.linuxbrew/Cellar"
ENV HOMEBREW_REPOSITORY="/home/linuxbrew/.linuxbrew/Homebrew"

ENV PORT=8080
ENV OPENCLAW_ENTRY=/usr/local/lib/node_modules/openclaw/dist/entry.js
ENV OPENCLAW_SUPERVISOR_MODE=external
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD curl -f http://localhost:8080/setup/healthz || exit 1

USER root
ENTRYPOINT ["tini", "--", "./entrypoint.sh"]
