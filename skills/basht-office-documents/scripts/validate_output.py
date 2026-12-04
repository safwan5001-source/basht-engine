"""MANDATORY check before a deliverable is announced. Reopens the file with an independent reader and the safe extractor.

    /opt/basht-office/bin/python -I {baseDir}/scripts/validate_output.py <outbox file> [--spec spec.json]
    ... --in-service   (only the basht-docs service passes this: the content checks run THERE, on a copy of the file; see below)

Checks: the file is in workspace/outbox/<yyyy-mm>/<ascii-id>.<ext>; ZIP integrity (CRC of every part); no VBA,
ActiveX, embedded OLE objects, macro content types, DTDs or external relationships (hyperlinks excepted); RTL where
the content is Arabic; XLSX: every formula has a cached value and, with --spec, every SUM total equals the source rows
recomputed here independently; DOCX: Arabic paragraphs/tables are RTL; PPTX: 16:9; finally the safe extractor reads
it (ok, no hidden content / uncached formulas / external links / DDE) and the spec's key strings are found in it.
Prints {ok, file, checks:[{check, ok, detail}]} and exits 1 when any check fails: then fix and re-run; never deliver.

Where it runs: with BASHT_DOCS_URL set (production) this machine parses NOTHING: the two checks that need THIS filesystem (in_outbox, not_a_symlink) run
here, and every other check runs inside the private basht-docs service — the same script, started there by the service with --in-service on a copy of
the file (tools/docs-client/remote_extract.py --validate does the signed call). If the service cannot be reached the validation FAILS (never a local fallback).
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile
from decimal import ROUND_HALF_UP, Decimal

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from office_common import DOCS_URL, EXTRACTOR, EXTS, OFFICE_PYTHON, extractor_env, has_arabic, is_outbox_path  # noqa: E402

# The signed client is the SAME one the reader uses: with BASHT_DOCS_URL, office_common.EXTRACTOR is BASHT_OFFICE_EXTRACTOR or the installed
# /app/tools/docs-client/remote_extract.py. Never derived from this file's location: the skill is synced into the workspace (/data/workspace/skills/...).
DOCS_CLIENT = EXTRACTOR

CHECKS = []


def check(name, ok, detail=""):
    CHECKS.append({"check": name, "ok": bool(ok), "detail": detail})
    return ok


def zip_checks(path):
    try:
        with zipfile.ZipFile(path) as z:
            bad = z.testzip()
            check("zip_integrity", bad is None, bad or "")
            names = z.namelist()
            lower = [n.lower() for n in names]
            check("no_macros_or_activex", not any(re.search(r"vbaproject|vbadata|activex/|macrosheets/", n) for n in lower))
            # chart data workbooks (embeddings/*.xlsx) are normal; OLE objects (.bin) and anything else are not
            check("no_embedded_objects", not any(n.endswith(".bin") and "printersettings" not in n for n in lower)
                  and not any("/embeddings/" in n and not n.endswith(".xlsx") for n in lower))
            ct = z.read("[Content_Types].xml")
            check("no_macro_content_types", not re.search(rb"macroEnabled|vbaProject|activeX", ct, re.I))
            ext_rels, dtd = [], False
            for n in names:
                if n.endswith((".xml", ".rels")):
                    data = z.read(n)
                    dtd = dtd or b"<!DOCTYPE" in data or b"<!ENTITY" in data
                    if n.endswith(".rels"):
                        for m in re.finditer(rb'<Relationship\b[^>]*TargetMode="External"[^>]*>', data):
                            if not re.search(rb'/hyperlink"', m.group(0)):
                                ext_rels.append(n)
            check("no_dtd", not dtd)
            check("no_external_parts", not ext_rels, ", ".join(ext_rels))
            return True
    except zipfile.BadZipFile as e:
        return check("zip_integrity", False, str(e))


def money(v):
    return Decimal(str(v)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def xlsx_checks(path, spec):
    from openpyxl import load_workbook
    wv = load_workbook(path, data_only=True)
    wf = load_workbook(path, data_only=False)
    missing = []
    for ws_f, ws_v in zip(wf.worksheets, wv.worksheets):
        for row in ws_f.iter_rows():
            for c in row:
                if isinstance(c.value, str) and c.value.startswith("="):
                    if ws_v[c.coordinate].value is None:
                        missing.append("%s!%s" % (ws_f.title, c.coordinate))
        arabic = has_arabic(ws_f.title) or any(has_arabic(c.value) for row in ws_f.iter_rows(max_row=50) for c in row)
        if arabic:
            check("rtl:%s" % ws_f.title, bool(ws_f.sheet_view.rightToLeft))
    check("formulas_have_cached_values", not missing, ", ".join(missing[:10]))
    for sh in (spec or {}).get("sheets", []):
        tot = sh.get("totals")
        rows = sh.get("rows") or []
        if not tot or not rows:
            continue
        ws = wv[str(sh["name"])[:31]]
        r0 = 1 if sh.get("title") else 0
        tr = r0 + len(rows) + 2                       # 1-based row of the totals line
        for c in tot.get("sum", []):
            # the exact sum at the source's own precision, like make_xlsx.py
            ctype = ((sh.get("columns") or [])[int(c)].get("type", "text") if int(c) < len(sh.get("columns") or []) else "text")
            src = sum((Decimal(str(r[c])) for r in rows if c < len(r) and ctype in ("money", "number", "int", "percent")
                             and isinstance(r[c], (int, float)) and not isinstance(r[c], bool)), Decimal(0))
            got = ws.cell(row=tr, column=int(c) + 1).value
            # the cached value must be what the SUM formula evaluates to: the exact source sum (not cents), within float noise
            ok = got is not None and abs(Decimal(str(got)) - src) <= Decimal("1e-9") * max(Decimal(1), abs(src))
            check("total:%s!col%d" % (ws.title, int(c) + 1), ok, "file=%s source=%s" % (got, src))
        if sh.get("freeze", True):
            check("freeze:%s" % ws.title, wf[ws.title].freeze_panes is not None)


def docx_checks(path):
    from docx import Document
    from docx.oxml.ns import qn
    d = Document(path)
    paras = list(d.paragraphs)
    for t in d.tables:
        for row in t.rows:
            for c in row.cells:
                paras += c.paragraphs
    for s in d.sections:
        paras += s.header.paragraphs + s.footer.paragraphs
    bad = [p.text[:30] for p in paras if has_arabic(p.text) and (p._p.pPr is None or p._p.pPr.find(qn("w:bidi")) is None)]
    check("rtl_paragraphs", not bad, "; ".join(bad[:5]))
    tbad = [i for i, t in enumerate(d.tables) if any(has_arabic(c.text) for r in t.rows for c in r.cells)
            and t._tbl.tblPr.find(qn("w:bidiVisual")) is None]
    check("rtl_tables", not tbad, str(tbad))


def pptx_checks(path):
    from pptx import Presentation
    p = Presentation(path)
    check("slide_16x9", (p.slide_width, p.slide_height) == (12192000, 6858000), "%sx%s" % (p.slide_width, p.slide_height))
    bad = []
    for i, s in enumerate(p.slides):
        for sh in s.shapes:
            frames = [sh.text_frame] if getattr(sh, "has_text_frame", False) and sh.has_text_frame else []
            if getattr(sh, "has_table", False) and sh.has_table:
                frames += [c.text_frame for r in sh.table.rows for c in r.cells]
            for tf in frames:
                for para in tf.paragraphs:
                    txt = "".join(r.text for r in para.runs)
                    if has_arabic(txt) and (para._p.pPr is None or para._p.pPr.get("rtl") != "1"):
                        bad.append(i + 1)
    check("rtl_paragraphs", not bad, "slides %s" % sorted(set(bad)))


def extractor_check(path, ext, spec):
    with tempfile.TemporaryDirectory() as td:
        try:
            p = subprocess.run([OFFICE_PYTHON, "-I", "-S", EXTRACTOR, path, "--kind", ext, "--out", os.path.join(td, "o"),
                                "--python", OFFICE_PYTHON, "--wait-lock", "60"], capture_output=True, timeout=200,
                               env=extractor_env())
            r = json.loads(p.stdout)
        except Exception as e:
            return check("extractor_reads_it", False, type(e).__name__)
        if not check("extractor_reads_it", r.get("ok"), r.get("error", "")):
            return False
        w = set(r["meta"].get("warnings", [])) & {"hidden_content", "formulas_uncached", "external_links_ignored",
                                                  "dde_neutralised"}
        check("extractor_no_risky_warnings", not w, ",".join(sorted(w)))
        with open(r["derivativePath"], encoding="utf-8") as fh:
            md = fh.read()
        needles = []
        for sh in (spec or {}).get("sheets", []):
            needles += [str(c.get("header")) for c in sh.get("columns", [])[:2] if c.get("header")]
        for b in (spec or {}).get("blocks", [])[:3]:
            needles += [str(b[k]) for k in ("heading", "paragraph") if k in b]
        for s in (spec or {}).get("slides", [])[:3]:
            needles += [str(s["title"])] if s.get("title") else []
        miss = [n for n in needles if n not in md and not r["meta"].get("truncated")]
        check("content_round_trip", not miss, "; ".join(m[:30] for m in miss))


def content_checks(path, ext, spec):
    """Everything that READS the file (zip, the independent readers, the safe extractor): runs wherever the parser is allowed to run."""
    if ext in ("xlsx", "docx", "pptx") and zip_checks(path):
        try:
            {"xlsx": lambda: xlsx_checks(path, spec), "docx": lambda: docx_checks(path),
             "pptx": lambda: pptx_checks(path)}[ext]()
        except Exception as e:
            check("independent_reader", False, type(e).__name__ + ": " + str(e)[:120])
    if ext in ("xlsx", "docx", "pptx", "pdf", "csv", "md"):
        extractor_check(path, ext, spec)


def remote_checks(path, ext, spec_path):
    """The content checks inside the basht-docs service. Fails closed: no answer = a failed check, never a local parse."""
    argv = [OFFICE_PYTHON, "-I", "-S", DOCS_CLIENT, path, "--kind", ext, "--validate", "--wait-lock", "60"]
    if spec_path:
        argv += ["--spec", spec_path]
    try:
        p = subprocess.run(argv, capture_output=True, timeout=260, env=extractor_env())
        r = json.loads(p.stdout)
        got = r["checks"] if isinstance(r, dict) and isinstance(r.get("checks"), list) else None
    except Exception as e:
        return check("validated_in_service", False, type(e).__name__)
    if got is None:
        return check("validated_in_service", False, str((r or {}).get("reason") or (r or {}).get("error") or "no_answer")[:80])
    for c in got:
        check(c["check"], c["ok"], c.get("detail", ""))


def option(argv, name):
    for i, a in enumerate(argv):
        if a == name and i + 1 < len(argv):
            return argv[i + 1]
        if a.startswith(name + "="):
            return a[len(name) + 1:]
    return None


def main(argv):
    if not argv or argv[0].startswith("-"):
        print(__doc__)
        return 2
    # --in-service is honoured ONLY inside the basht-docs job (the service sets BASHT_DOCS_IN_SERVICE=1 for validate jobs and nowhere else), so an
    # agent on the engine cannot add the flag to make this machine parse the file itself.
    in_service = "--in-service" in argv and os.environ.get("BASHT_DOCS_IN_SERVICE") == "1"
    path = os.path.abspath(argv[0])
    spec_path = option(argv, "--spec")
    spec = None
    if spec_path:
        with open(spec_path, encoding="utf-8") as fh:
            spec = json.load(fh)
    ext = os.path.splitext(path)[1].lower().lstrip(".")
    if in_service:
        ext = (option(argv, "--kind") or ext)
    if not in_service:                      # these two need the real outbox on the machine that owns it; the service holds a scratch copy
        check("in_outbox", is_outbox_path(path), "must be workspace/outbox/<yyyy-mm>/<ascii-id>.<ext>")
        check("not_a_symlink", not os.path.islink(path))
    if DOCS_URL and not in_service:
        if ext in EXTS and all(c["ok"] for c in CHECKS):
            remote_checks(path, ext, spec_path)
    elif in_service or os.path.isfile(EXTRACTOR):
        content_checks(path, ext, spec)
    else:                                   # an engine without the service and without a local parser: nothing may parse the file here
        check("no_parser_here", False, "set BASHT_DOCS_URL (validation runs in the isolated service); this machine has no parser")
    ok = all(c["ok"] for c in CHECKS)
    print(json.dumps({"ok": ok, "file": path, "checks": CHECKS}, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
