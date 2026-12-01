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
COPY --chmod=755 entrypoint.sh ./entrypoint.sh
COPY --chmod=755 skill-sync.sh ./skill-sync.sh
COPY --chmod=755 scripts/install-marketing-skills.sh ./install-marketing-skills.sh

RUN useradd -m -s /bin/bash openclaw \
  && chown -R openclaw:openclaw /app \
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
RUN /opt/basht-office/bin/python -I -S /app/tools/office/safe_extract.py --selftest --python /opt/basht-office/bin/python \
    | grep -q '"ok": true}$'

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
