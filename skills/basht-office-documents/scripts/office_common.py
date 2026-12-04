"""Shared helpers for the basht-office-documents scripts (run them with /opt/basht-office/bin/python -I).

The ONE place for: where deliverables go (outbox), how they are named (ASCII id), the delivery marker line, the
extractor and venv locations, and the Arabic/RTL formatting defaults. The delivery route may still change (CONTRACT
§2.2 [L7]); change FILE_MARKER here and nowhere else.
"""
import datetime as _dt
import json
import os
import re
import secrets
import sys

# The line the owner's app/bridge picks up to deliver a file. Scripts print it; the agent copies it verbatim.
FILE_MARKER = "[[file: {relpath}]]"
OFFICE_PYTHON = os.environ.get("OFFICE_PYTHON") or "/opt/basht-office/bin/python"
# Production layout: BASHT_DOCS_URL names the private basht-docs service and the reader is its client (same command line and JSON as
# safe_extract.py); this machine parses nothing. Without it (labs) the local extractor is used.
DOCS_URL = os.environ.get("BASHT_DOCS_URL", "").strip()
EXTRACTOR = (os.environ.get("BASHT_OFFICE_EXTRACTOR")
             or ("/app/tools/docs-client/remote_extract.py" if DOCS_URL else "/app/tools/office/safe_extract.py"))
OUTBOX_DIRNAME = "outbox"
EXTS = ("xlsx", "docx", "pptx", "pdf", "csv", "md")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
AR_FONT = "Noto Naskh Arabic"
LATIN_FONT = "Arial"
MONEY_FORMAT = '#,##0.00;[Red](#,##0.00);"-"'
INT_FORMAT = '#,##0;[Red](#,##0);"-"'
PERCENT_FORMAT = '0.0%'
DATE_FORMAT = 'yyyy-mm-dd'


def workspace():
    ws = os.environ.get("OPENCLAW_WORKSPACE_DIR") or "/data/workspace"
    return os.path.abspath(ws)


def has_arabic(s):
    return isinstance(s, str) and any("؀" <= c <= "ۿ" or "ݐ" <= c <= "ݿ" or "ﭐ" <= c <= "ﻼ"
                                      for c in s)


def new_output(ext, slug="doc", when=None):
    """Reserve workspace/outbox/<yyyy-mm>/<ascii-id>.<ext> (never overwrites). Returns (abs_path, relpath)."""
    if ext not in EXTS:
        raise SystemExit("unsupported output type: %s" % ext)
    slug = (slug or "doc").lower()
    if not ID_RE.match(slug):
        raise SystemExit("id must be ASCII: lowercase letters, digits and '-' (max 41), e.g. trial-balance-2026-11")
    when = when or _dt.datetime.now()
    month = when.strftime("%Y-%m")
    base = os.path.join(workspace(), OUTBOX_DIRNAME)
    d = os.path.join(base, month)
    for p in (base, d):
        if os.path.islink(p):
            raise SystemExit("refusing: %s is a symlink" % p)
        os.makedirs(p, mode=0o750, exist_ok=True)
    for _ in range(20):
        name = "%s-%s-%s.%s" % (slug, when.strftime("%Y%m%d"), secrets.token_hex(3), ext)
        path = os.path.join(d, name)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o640)
            os.close(fd)
            return path, "%s/%s/%s" % (OUTBOX_DIRNAME, month, name)
        except FileExistsError:
            continue
    raise SystemExit("could not reserve an output name")


def marker(relpath):
    return FILE_MARKER.format(relpath=relpath)


def is_outbox_path(path):
    """True when path is workspace/outbox/<yyyy-mm>/<ascii-id>.<ext> (the only place deliverables may be written)."""
    rel = os.path.relpath(os.path.realpath(path), os.path.realpath(workspace()))
    return bool(re.fullmatch(r"outbox/\d{4}-\d{2}/[a-z0-9][a-z0-9-]{0,80}\.(%s)" % "|".join(EXTS), rel))


def load_spec(argv):
    """The document spec: JSON from the file named on the command line, or from stdin ('-')."""
    src = argv[1] if len(argv) > 1 else "-"
    data = sys.stdin.read() if src == "-" else open(src, encoding="utf-8").read()
    spec = json.loads(data)
    if not isinstance(spec, dict):
        raise SystemExit("spec must be a JSON object")
    return spec


def report(path, relpath, extra=None):
    out = {"ok": True, "path": path, "relpath": relpath, "marker": marker(relpath)}
    out.update(extra or {})
    print(json.dumps(out, ensure_ascii=False))


def extractor_env():
    """The environment of the extractor's PARENT process (otherwise empty). The isolation level the owner required (OFFICE_REQUIRE_SANDBOX) is passed
    on, validated, so an owner-approved downgrade is honoured by the same extractor the upload path uses; the parsing worker keeps an empty environment."""
    env = {"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin"}
    if DOCS_URL:                                   # the service decides the isolation level, not this process
        env["BASHT_DOCS_URL"] = DOCS_URL
        tok = os.environ.get("BASHT_DOCS_TOKEN", "").strip()     # the client signs its requests with it; absent = the client refuses to send (fail closed)
        if tok:
            env["BASHT_DOCS_TOKEN"] = tok
        return env
    v = os.environ.get("OFFICE_REQUIRE_SANDBOX", "").strip()
    if v in ("kernel", "seccomp", "audit-hook-only"):
        env["OFFICE_REQUIRE_SANDBOX"] = v
    return env
