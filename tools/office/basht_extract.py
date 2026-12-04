"""basht-extract: re-read a stored original by its id, with no filesystem path on the command line.

    basht-extract <id> [--cursor C] [--sheet NAME] [--pages A-B]

<id> (^[0-9a-f]{32}$) is resolved ONLY under ${OPENCLAW_STATE_DIR:-/data/.openclaw}/app-files/: <id>.meta.json gives the
stored kind, <id>.<ext> is the original (both opened without following symlinks, the directory must be a real
directory). The document goes through the same sandboxed extraction with the same limits as every upload
(safe_extract.py). Output on stdout: the derivative (<= 60,000 UTF-16 code units, with the explicit TRUNCATED line and
the cursor to continue), then, on the LAST line, one JSON object {ok, id, meta: Extract} or {ok:false, error}. Exit 0 /
1. Everything is written to a private temp dir that is removed before exit (plus the shared one-at-a-time lock file).
--cursor takes the extractor's cursor (p21, x0:150, b40, s5, c60000) or a bare number (a page for PDF, a block for DOCX,
a slide for PPTX (0-based), a row of the first or --sheet sheet for XLSX/XLS, a character offset for text).
Closed error codes: bad_id, not_found, bad_cursor, and the extractor's (empty, too_large, unsupported_type,
macro_rejected, encrypted, corrupt, unsafe, busy, engine_unavailable).
"""
import argparse
import json
import os
import re
import shutil
import stat
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
if os.environ.get("BASHT_DOCS_URL", "").strip():
    # production layout: this process never parses; the private basht-docs service does (docs/BASHT_DOCS_SERVICE.md). Same extract(ns) contract.
    sys.path.insert(0, os.path.join(os.path.dirname(HERE), "docs-client"))
    import remote_extract as safe_extract  # noqa: E402
else:
    sys.path.insert(0, HERE)
    try:
        import safe_extract  # noqa: E402  (labs only: the production engine image carries no parser)
    except ImportError:
        safe_extract = None

ID_RE = re.compile(r"^[0-9a-f]{32}$")
EXT = {"pdf": "pdf", "txt": "txt", "md": "md", "csv": "csv", "json": "json", "docx": "docx", "xlsx": "xlsx",
       "pptx": "pptx", "xls": "xls"}
MAX_UTF16 = 60_000
CLIP_LINE = ("\n\n⚠ TRUNCATED by basht-extract at 60,000 characters: the rest of this chunk is NOT shown and no cursor "
             "continues from here.\n")
META_MAX = 64 * 1024


class Fail(Exception):
    pass


def utf16_len(s):
    return len(s.encode("utf-16-le")) // 2


def fit(text):
    if utf16_len(text) <= MAX_UTF16:
        return text
    budget = MAX_UTF16 - utf16_len(CLIP_LINE)
    out, n = [], 0
    for ch in text:
        k = 2 if ord(ch) > 0xFFFF else 1
        if n + k > budget:
            break
        out.append(ch)
        n += k
    return "".join(out) + CLIP_LINE


def resolve(doc_id):
    if not ID_RE.match(doc_id or ""):
        raise Fail("bad_id")
    state = os.environ.get("OPENCLAW_STATE_DIR") or "/data/.openclaw"
    files = os.path.join(os.path.realpath(state), "app-files")
    try:
        st = os.lstat(files)
    except OSError:
        raise Fail("not_found")
    if not stat.S_ISDIR(st.st_mode):              # a symlinked or non-directory app-files is refused
        raise Fail("not_found")
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(os.path.join(files, doc_id + ".meta.json"), flags | os.O_NONBLOCK)
    except OSError:
        raise Fail("not_found")
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Fail("not_found")
        raw = os.read(fd, META_MAX + 1)
    finally:
        os.close(fd)
    try:
        meta = json.loads(raw.decode("utf-8")) if len(raw) <= META_MAX else None
    except ValueError:
        meta = None
    if not isinstance(meta, dict) or meta.get("id") not in (None, doc_id):
        raise Fail("not_found")
    kind = meta.get("kind")
    if kind not in EXT:
        raise Fail("unsupported_type")
    path = os.path.join(files, "%s.%s" % (doc_id, EXT[kind]))
    if os.path.dirname(os.path.realpath(path)) != files or os.path.islink(path):
        raise Fail("not_found")
    if not os.path.isfile(path):
        raise Fail("not_found")
    return path, kind


def norm_cursor(kind, c, sheet):
    if not c or not c.isdigit():
        return c
    n = int(c)
    if kind == "pdf":
        return "p%d" % n
    if kind == "docx":
        return "b%d" % n
    if kind == "pptx":
        return "s%d" % n
    if kind in ("xlsx", "xls"):
        # with --sheet a bare number is a row OF THAT SHEET: the worker resolves it once the sheet's index is known (SHEET_ROW is no real sheet index)
        return "x9999:%d" % n if sheet else "x0:%d" % n
    return "c%d" % n


def main(argv):
    ap = argparse.ArgumentParser(prog="basht-extract", add_help=False)
    ap.add_argument("id")
    ap.add_argument("--cursor", default="")
    ap.add_argument("--sheet", default="")
    ap.add_argument("--pages", default="")
    try:
        import io
        import contextlib
        with contextlib.redirect_stderr(io.StringIO()):
            a = ap.parse_args(argv)
    except SystemExit:
        print(json.dumps({"ok": False, "error": "bad_id"}))
        return 1
    os.umask(0o077)
    tmp = None
    try:
        if safe_extract is None:                  # no BASHT_DOCS_URL and no local parser: nothing is read, fail closed
            raise Fail("engine_unavailable")
        path, kind = resolve(a.id)
        cursor = norm_cursor(kind, a.cursor, a.sheet)
        if cursor is None:                        # bare row number with --sheet: keep the sheet, ignore the row
            cursor = ""
        tmp = tempfile.mkdtemp(prefix="basht-extract-")
        py = os.environ.get("OFFICE_PYTHON") or sys.executable
        ns = argparse.Namespace(input=path, kind=kind, out=os.path.join(tmp, "out"), cursor=cursor, quarantine="",
                                python=os.path.abspath(py), max_chars=60_000, ocr="auto", render="",
                                lock="", wait_lock=60.0, pages=a.pages, sheet=a.sheet)
        r = safe_extract.extract(ns)
        if not r.get("ok"):
            raise Fail(r.get("error") or "engine_unavailable")
        with open(r["derivativePath"], encoding="utf-8") as fh:
            raw = fh.read()
        text = fit(raw)
        meta = r["meta"]
        if text != raw:          # never expected (the extractor counts UTF-16 too); if it happens the cursor would lie
            meta.pop("nextCursor", None)
            meta["truncated"] = True
            meta["warnings"] = sorted(set(meta.get("warnings", [])) | {"text_truncated"})
        sys.stdout.write(text.rstrip("\n") + "\n")
        print(json.dumps({"ok": True, "id": a.id, "meta": meta}, ensure_ascii=False))
        return 0
    except Fail as e:
        print(json.dumps({"ok": False, "id": a.id if ID_RE.match(a.id or "") else None, "error": str(e)}))
        return 1
    except Exception:
        print(json.dumps({"ok": False, "error": "engine_unavailable"}))
        return 1
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
