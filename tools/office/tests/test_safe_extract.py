"""Safe extractor tests: the hostile corpus (generated at run time) and the extraction contract.

Run with the office venv (the same pinned libraries the image ships):
    OFFICE_PYTHON=/opt/basht-office/bin/python  $OFFICE_PYTHON -m unittest discover -s tools/office/tests -v
Skips cleanly when OFFICE_PYTHON is unset/missing or the libraries are not importable. Set BASHT_OFFICE_REPORT=<file>
to also write the per-case time/memory table as JSON.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
EXTRACTOR = os.path.join(os.path.dirname(HERE), "safe_extract.py")
PY = os.environ.get("OFFICE_PYTHON", "")
REASON = None
if not PY or not os.access(PY, os.X_OK):
    REASON = "OFFICE_PYTHON not set or not executable"
else:
    try:
        import openpyxl, docx, pptx, xlsxwriter, pypdf, pypdfium2, PIL  # noqa: E401,F401
    except ImportError:
        REASON = "office libraries not importable: run these tests with the office venv python"
sys.path.insert(0, HERE)
TMP = None
CASES = []
TRUTH = {}
RESULTS = {}
TABLE = []


def setUpModule():
    global TMP, CASES, TRUTH
    if REASON:
        raise unittest.SkipTest(REASON)
    import corpus
    TMP = tempfile.mkdtemp(prefix="basht-office-test-")
    CASES, TRUTH = corpus.build(os.path.join(TMP, "corpus"))


def tearDownModule():
    if TABLE:
        width = max(len(r["name"]) for r in TABLE)
        lines = ["", "%-*s  %-16s %-16s %8s %8s" % (width, "case", "expected", "got", "wall s", "RSS MB")]
        for r in TABLE:
            lines.append("%-*s  %-16s %-16s %8.2f %8s" % (width, r["name"], r["expect"], r["got"], r["wall_s"],
                                                         r["rss_mb"] if r["rss_mb"] is not None else "-"))
        sys.stderr.write("\n".join(lines) + "\n")
        rep = os.environ.get("BASHT_OFFICE_REPORT")
        if rep:
            with open(rep, "w") as fh:
                json.dump(TABLE, fh, indent=1, ensure_ascii=False)
    if TMP:
        shutil.rmtree(TMP, ignore_errors=True)


def run(path, kind, *extra, env=None):
    out = tempfile.mkdtemp(prefix="o-", dir=TMP)
    q = os.path.join(TMP, "quarantine")
    t = time.monotonic()
    p = subprocess.run([PY, "-I", "-S", EXTRACTOR, path, "--kind", kind, "--out", out, "--quarantine", q, "--python", PY,
                        *extra], capture_output=True, timeout=180, env=env or {"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin"})
    wall = time.monotonic() - t
    assert p.returncode == 0, p.stderr.decode()[-2000:]
    r = json.loads(p.stdout)
    r["_wall"] = wall
    return r


def result(c):
    """Each corpus case is extracted once (default options) and the timing/memory row recorded."""
    if c.name not in RESULTS:
        r = run(c.path, c.kind)
        RESULTS[c.name] = r
        TABLE.append({"name": c.name, "expect": c.expect, "got": "ok" if r["ok"] else r["error"],
                      "wall_s": round(r["_wall"], 3), "rss_mb": r["stats"].get("child_peak_rss_mb"),
                      "reason": r.get("reason")})
    return RESULTS[c.name]


def read(p):
    with open(p, encoding="utf-8") as fh:
        return fh.read()


class HostileCorpus(unittest.TestCase):
    def test_every_case(self):
        self.assertGreaterEqual(len(CASES), 50)
        for c in CASES:
            with self.subTest(case=c.name):
                r = result(c)
                got = "ok" if r["ok"] else r["error"]
                self.assertLess(r["_wall"], 60, "every case finishes well inside the limit")
                if c.expect == "fail":
                    self.assertFalse(r["ok"])
                    continue
                self.assertEqual(got, c.expect, r.get("reason"))
                if r["ok"]:
                    md = read(r["derivativePath"])
                    for n in c.needles:
                        self.assertIn(n, md)
                    for w in c.warnings:
                        self.assertIn(w, r["meta"]["warnings"])
                    self.assertLessEqual(len(md), 60_000, "a chunk never exceeds 60,000 characters")
                    self.assertTrue(md.startswith("<!-- BASHT-UNTRUSTED-DOCUMENT"))
                    self.assertIn("UNTRUSTED DOCUMENT CONTENT", md)
                    if r["meta"]["truncated"]:      # a cursor, or a fixed limit that is spelled out
                        self.assertIn("TRUNCATED", md)
                        if not r["meta"].get("nextCursor"):
                            self.assertIn("fixed limits", md)
                    if r["meta"].get("nextCursor"):
                        self.assertTrue(r["meta"]["truncated"])
                else:
                    self.assertNotIn("derivativePath", r)
                    # the error output never carries document text: only fixed tokens
                    self.assertRegex(r.get("reason", ""), r"^[a-z_]+$")


class Contract(unittest.TestCase):
    def case(self, name):
        return next(c for c in CASES if c.name == name)

    def test_formula_tag_detection_is_conservative(self):
        """Codex P2 (PR #3): <s:f> (a namespace prefix) and <f\\n...> (white space after the name) are formulas too."""
        import importlib.util
        spec = importlib.util.spec_from_file_location("safe_extract_under_test", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "safe_extract.py"))
        se = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(se)
        for yes in (b"<f>", b"<f t=\"shared\">", b"<s:f>", b"<x:f t=\"array\">", b"<f\n t=\"shared\">", b"<f\t>", b"<f/>", b"<a.b-c:f >"):
            self.assertTrue(se.FORMULA_TAG.search(b"<c r=\"A1\">" + yes), yes)
        for no in (b"<font>", b"<sheetFormatPr/>", b"<fill>", b"<s:fills>", b"<format>"):
            self.assertFalse(se.FORMULA_TAG.search(no), no)

    def test_warnings_are_the_closed_set(self):
        codes = {"text_truncated", "pages_truncated", "rows_truncated", "sheets_truncated", "scanned_unreadable",
                 "scanned_images_only", "ocr_used", "not_utf8_text", "formulas_uncached", "hidden_content",
                 "external_links_ignored", "dde_neutralised"}
        for c in CASES:
            r = result(c)
            self.assertTrue(set(r["meta"]["warnings"]) <= codes, (c.name, r["meta"]["warnings"]))
            if not r["ok"]:
                self.assertIn(r["error"], {"empty", "too_large", "unsupported_type", "macro_rejected", "encrypted", "corrupt",
                                           "unsafe", "busy", "engine_unavailable", "bad_cursor"})

    def test_quarantine_records_reason_only(self):
        c = self.case("zip_bomb.xlsx")
        r = run(c.path, c.kind)
        rec = os.path.join(TMP, "quarantine", r["sha256"] + ".json")
        self.assertTrue(os.path.isfile(rec))
        data = json.loads(read(rec))
        self.assertEqual(set(data), {"v", "error", "reason", "kind", "size", "at"})
        self.assertEqual(data["error"], "unsafe")
        self.assertEqual(oct(os.stat(rec).st_mode & 0o777), "0o600")
        self.assertFalse(any(f.endswith(".bin") for f in os.listdir(os.path.join(TMP, "quarantine"))), "bytes never copied")

    def test_pdf_batches_cover_every_page_once(self):
        c = self.case("long.pdf")
        seen, cursor, chunks = [], "", 0
        while True:
            r = run(c.path, "pdf", *(["--cursor", cursor] if cursor else []))
            self.assertTrue(r["ok"])
            m = r["meta"]
            self.assertEqual(m["pages"], 45)
            seen += list(range(m["firstPage"], m["lastPage"] + 1))
            chunks += 1
            if not m.get("nextCursor"):
                self.assertFalse(m["truncated"])
                break
            self.assertIn("pages_truncated", m["warnings"])
            cursor = m["nextCursor"]
        self.assertEqual(seen, list(range(1, 46)))
        self.assertEqual(chunks, 3)

    def test_xlsx_chunks_cover_every_row_once(self):
        c = self.case("arabic_journal.xlsx")
        rows, cursor = [], ""
        for _ in range(200):
            r = run(c.path, "xlsx", "--max-chars", "20000", *(["--cursor", cursor] if cursor else []))
            self.assertTrue(r["ok"])
            md = read(r["derivativePath"])
            self.assertLessEqual(len(md), 20_000)
            rows += [(int(m.group(1))) for m in re.finditer(r"^\| (\d+) \|", md, re.M)]
            cursor = r["meta"].get("nextCursor")
            if not cursor:
                break
        self.assertEqual(len(rows), r["meta"]["rows"], "every non-empty row appears exactly once across chunks")

    def test_xlsx_totals_profile_and_csv(self):
        c = self.case("arabic_journal.xlsx")
        r = run(c.path, "xlsx")
        prof = json.loads(read(r["profilePath"]))["sheets"][0]["profile"]
        col_c = next(p for p in prof if p["col"] == "C")
        # the column sum includes the SUM row (cached by XlsxWriter), so it is exactly twice the journal total
        self.assertAlmostEqual(col_c["sum"], 2 * TRUTH["total_debit"], places=2)
        md = read(r["derivativePath"])
        self.assertIn("| %d |" % (TRUTH["journal_rows"] + 2), md)
        self.assertIn(str(TRUTH["total_debit"]).rstrip("0").rstrip("."), md)
        csv1 = read(r["csvPaths"][0])
        self.assertIn("0101", csv1, "text codes keep their leading zero")

    def test_csv_formula_injection_escaped(self):
        c = self.case("formula_injection.xlsx")
        r = run(c.path, "xlsx")
        csv1 = read(r["csvPaths"][0])
        for line in csv1.splitlines()[1:]:
            for cell in line.split(",")[1:]:
                self.assertFalse(cell[:1] in ("=", "+", "@") or (cell[:1] == "-" and not re.match(r"-\d", cell)), line)
        self.assertIn("'=HYPERLINK", csv1)

    def test_text_that_looks_like_a_formula_is_text(self):
        r = result(self.case("formula_like_text.xlsx"))
        self.assertNotIn("dde_neutralised", r["meta"]["warnings"])
        self.assertIn("1 formulas", read(r["derivativePath"]), "only the real formula is counted")
        csv1 = read(r["csvPaths"][0])
        self.assertIn("'=cmd", csv1, "and it is still escaped in the CSV")

    def test_uncached_formulas_are_reported_not_invented(self):
        c = self.case("uncached.xlsx")
        r = run(c.path, "xlsx")
        md = read(r["derivativePath"])
        self.assertIn("formulas_uncached", r["meta"]["warnings"])
        self.assertNotIn("| 12 |", md.split("<<<BASHT-DOCUMENT-BEGIN")[1].split("Column profile")[0])

    def test_scanned_pdf_ocr_flags_amounts(self):
        c = next((x for x in CASES if x.name == "scanned_arabic.pdf"), None)
        if c is None:
            self.skipTest("no Arabic shaping (Pillow raqm) or Arabic font on this machine")
        if not shutil.which("tesseract"):
            self.skipTest("tesseract not installed")
        r = run(c.path, "pdf")
        self.assertTrue(r["ok"])
        m = r["meta"]
        self.assertEqual((m["textLayer"], m["ocrPages"]), ("none", 1))
        md = read(r["derivativePath"])
        for amount in ("18,400.00", "2,760.00", "21,160.00"):
            self.assertIn("⟦%s⟧" % amount, md)
        self.assertIn("must be checked", md)
        r2 = run(c.path, "pdf", "--ocr", "off")
        self.assertIn("scanned_unreadable", r2["meta"]["warnings"])
        self.assertEqual(r2["meta"]["ocrPages"], 0)

    def test_vision_render_helper_is_bounded(self):
        c = self.case("long.pdf")
        r = run(c.path, "pdf", "--render", "1-45")
        self.assertTrue(r["ok"])
        self.assertEqual(r["meta"]["visionPages"], 10)
        self.assertEqual(len(r["rendered"]), 10)
        g = self.case("giant_page.pdf")
        r = run(g.path, "pdf", "--render", "1")
        from PIL import Image
        with Image.open(r["rendered"][0]) as im:
            self.assertLessEqual(max(im.size), 1600)

    def test_bad_cursor_and_kind(self):
        c = self.case("long.pdf")
        self.assertEqual(run(c.path, "pdf", "--cursor", "x0:1")["error"], "bad_cursor")
        self.assertEqual(run(c.path, "pdf", "--cursor", "p999")["error"], "bad_cursor")
        self.assertEqual(run(c.path, "exe")["error"], "unsupported_type")

    def test_busy_when_another_extraction_holds_the_lock(self):
        import fcntl
        lock = os.path.join(TMP, "lock")
        fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            r = run(self.case("long.pdf").path, "pdf", "--lock", lock)
            self.assertEqual(r["error"], "busy")
        finally:
            os.close(fd)
        self.assertTrue(run(self.case("long.pdf").path, "pdf", "--lock", lock)["ok"])

    def test_deadline_kills_the_worker(self):
        c = self.case("million_merged.xlsx")
        t = time.monotonic()
        r = run(c.path, "xlsx", env={"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin", "BASHT_OFFICE_DEADLINE_S": "3"})
        self.assertLess(time.monotonic() - t, 9)
        self.assertEqual((r["ok"], r["error"]), (False, "unsafe"))
        self.assertIn(r["reason"], ("timeout", "cpu_limit"))

    def test_output_files_are_private(self):
        r = run(self.case("arabic_report.docx").path, "docx")
        st = os.stat(os.path.dirname(r["derivativePath"]))
        self.assertEqual(st.st_mode & 0o077, 0)
        self.assertEqual(os.stat(r["derivativePath"]).st_mode & 0o077, 0)

    def test_selftest(self):
        p = subprocess.run([PY, "-I", "-S", EXTRACTOR, "--selftest", "--python", PY], capture_output=True, timeout=180)
        rep = json.loads(p.stdout)
        self.assertEqual(p.returncode, 0, rep)
        self.assertTrue(rep["ok"])
        for k in ("socket", "subprocess", "os_system", "fork", "write_outside", "dlopen"):
            self.assertEqual(rep["sandbox"][k], "blocked", k)


if __name__ == "__main__":
    unittest.main()
