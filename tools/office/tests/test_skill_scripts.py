"""skills/basht-office-documents/scripts: create XLSX/DOCX/PPTX into the outbox, validate them, and prove the
validator fails on the defects it exists for. Runs with the office venv (skips cleanly without it)."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
SCRIPTS = os.path.join(ROOT, "skills", "basht-office-documents", "scripts")
PY = os.environ.get("OFFICE_PYTHON", "")
SKIP = None if PY and os.access(PY, os.X_OK) else "OFFICE_PYTHON not set"
XLSX = {"id": "trial-balance", "sheets": [{"name": "ميزان المراجعة", "title": "ميزان المراجعة — نوفمبر 2026",
        "columns": [{"header": "رمز الحساب", "type": "text"}, {"header": "اسم الحساب"}, {"header": "مدين", "type": "money"},
                    {"header": "دائن", "type": "money"}],
        "rows": [["0101", "الصندوق", 1250.505, 0], ["0102", "=cmd|' /C calc'!A0", 0.1, 300.2], ["0103", "البنك", 0.2, 0]],
        "totals": {"label": "الإجمالي", "label_column": 1, "sum": [2, 3]}}]}
DOCX = {"id": "claim-letter", "header": "شركة نبراس — الإدارة المالية", "blocks": [
    {"heading": "خطاب مطالبة مالية", "level": 1}, {"paragraph": "الرصيد المستحق 21,160.00 ريال."},
    {"bullets": ["بند أول"]}, {"table": {"header": ["رقم الفاتورة", "المبلغ"], "rows": [["2026-0457", "21,160.00"]]}}]}
PPTX = {"id": "q3-deck", "slides": [{"title": "النتائج المالية", "subtitle": "باشت", "notes": "ملاحظة"},
        {"title": "أبرز النقاط", "bullets": ["نمو 18٪"]}, {"title": "المصروفات", "table": {"header": ["البند", "المبلغ"],
         "rows": [["الرواتب", "95,000"]]}}, {"title": "الإيرادات", "chart": {"categories": ["الرياض", "جدة"],
         "series": [{"name": "الإيرادات", "values": [420000, 310000]}]}}]}


@unittest.skipIf(SKIP, SKIP or "")
class SkillScripts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="bx-skill-")
        self.env = {"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin", "OPENCLAW_WORKSPACE_DIR": os.path.join(self.tmp, "ws"),
                    "OFFICE_PYTHON": PY, "BASHT_OFFICE_EXTRACTOR": os.path.join(ROOT, "tools", "office", "safe_extract.py")}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def make(self, script, spec):
        sp = os.path.join(self.tmp, script + ".json")
        with open(sp, "w") as fh:
            json.dump(spec, fh, ensure_ascii=False)
        p = subprocess.run([PY, "-I", os.path.join(SCRIPTS, script + ".py"), sp], capture_output=True, env=self.env, timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr.decode()[-1500:])
        return json.loads(p.stdout), sp

    def validate(self, path, spec_path=None):
        p = subprocess.run([PY, "-I", os.path.join(SCRIPTS, "validate_output.py"), path] + (["--spec", spec_path] if spec_path else []),
                           capture_output=True, env=self.env, timeout=200)
        r = json.loads(p.stdout)
        self.assertEqual(p.returncode, 0 if r["ok"] else 1)
        return r

    def failed(self, r):
        return {c["check"].split(":")[0] for c in r["checks"] if not c["ok"]}

    def test_create_and_validate_all_three(self):
        import sys
        sys.path.insert(0, SCRIPTS)
        from office_common import FILE_MARKER
        for script, spec in (("make_xlsx", XLSX), ("make_docx", DOCX), ("make_pptx", PPTX)):
            out, sp = self.make(script, spec)
            self.assertRegex(out["relpath"], r"^outbox/\d{4}-\d{2}/[a-z0-9-]+\.(xlsx|docx|pptx)$")
            self.assertEqual(out["marker"], FILE_MARKER.format(relpath=out["relpath"]))
            r = self.validate(out["path"], sp)
            self.assertTrue(r["ok"], [c for c in r["checks"] if not c["ok"]])
        self.assertEqual(out["marker"][:8], "[[file: ")

    def test_cached_total_is_the_exact_sum_never_rounded_to_cents(self):
        """Codex P2 (PR #3): the cache is what the SUM formula evaluates to. 0.001 + 0.002 caches 0.003 (not 0.0); two values of 1.005 cache 2.01 (summed exactly,
        not rounded value by value); the validator agrees and still catches a wrong figure."""
        sub = {"id": "subcent-number", "sheets": [{"name": "S", "columns": [{"header": "a"}, {"header": "b", "type": "number"}, {"header": "c", "type": "percent"}],
               "rows": [["x", 0.001, 0.125], ["y", 0.002, 0.25]], "totals": {"label": "T", "label_column": 0, "sum": [1, 2]}}]}
        out0, sp0 = self.make("make_xlsx", sub)
        self.assertEqual(sorted(out0["totals"].values()), [0.003, 0.375])
        self.assertTrue(self.validate(out0["path"], sp0)["ok"])
        wrong = json.loads(json.dumps(sub))
        wrong["sheets"][0]["rows"][0][1] = 0.5
        with open(sp0, "w") as fh:
            json.dump(wrong, fh)
        self.assertIn("total", self.failed(self.validate(out0["path"], sp0)))
        spec = {"id": "subcent", "sheets": [{"name": "ورقة", "columns": [{"header": "البند", "type": "text"}, {"header": "المبلغ", "type": "money"}],
                "rows": [["أ", 1.005], ["ب", 1.005]], "totals": {"label": "الإجمالي", "label_column": 0, "sum": [1]}}]}
        out, sp = self.make("make_xlsx", spec)
        self.assertEqual(list(out["totals"].values()), [2.01])
        r = self.validate(out["path"], sp)
        self.assertTrue(r["ok"], [c for c in r["checks"] if not c["ok"]])

    def test_total_is_cached_from_the_numeric_cells_actually_written(self):
        """Codex P2 (PR #3): numbers in a column of type text are written as text, which SUM ignores (Excel recalculates 0). The total over such a column is refused,
        and in a numeric column a stray string adds nothing to the cache (it is a text cell) while the validator agrees."""
        bad = {"id": "text-total", "sheets": [{"name": "S", "columns": [{"header": "a"}, {"header": "b"}],
               "rows": [["x", 100], ["y", 200]], "totals": {"label": "T", "label_column": 0, "sum": [1]}}]}
        with self.assertRaisesRegex(AssertionError, "must have type money, number, int or percent"):
            self.make("make_xlsx", bad)
        mixed = {"id": "mixed-total", "sheets": [{"name": "S", "columns": [{"header": "a"}, {"header": "b", "type": "money"}],
                 "rows": [["x", 100], ["y", "200"], ["z", 50.5]], "totals": {"label": "T", "label_column": 0, "sum": [1]}}]}
        out, sp = self.make("make_xlsx", mixed)
        self.assertEqual(list(out["totals"].values()), [150.5], "the string '200' is a text cell: not in the total")
        from openpyxl import load_workbook
        self.assertEqual(load_workbook(out["path"]).active["B2"].data_type, "n")
        r = self.validate(out["path"], sp)
        self.assertTrue(r["ok"], [c for c in r["checks"] if not c["ok"]])

    def test_xlsx_totals_cached_and_text_stays_text(self):
        out, _ = self.make("make_xlsx", XLSX)
        self.assertEqual(out["totals"], {"ميزان المراجعة!C6": 1250.805, "ميزان المراجعة!D6": 300.2})
        from openpyxl import load_workbook
        ws = load_workbook(out["path"]).active
        self.assertEqual(ws["B4"].value, "=cmd|' /C calc'!A0")
        self.assertEqual(ws["B4"].data_type, "s", "formula-looking text is written as text")
        self.assertTrue(ws.sheet_view.rightToLeft)
        self.assertEqual(ws.freeze_panes, "A3")

    def test_validator_catches_totals_mismatch_and_uncached_formula(self):
        out, sp = self.make("make_xlsx", XLSX)
        bad = json.loads(json.dumps(XLSX))
        bad["sheets"][0]["rows"][0][2] = 9999
        with open(sp, "w") as fh:
            json.dump(bad, fh, ensure_ascii=False)
        self.assertIn("total", self.failed(self.validate(out["path"], sp)))
        # strip the cached value of the totals formula (what openpyxl-written files look like)
        tmp = out["path"] + ".tmp"
        with zipfile.ZipFile(out["path"]) as zi, zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zo:
            for i in zi.infolist():
                d = zi.read(i)
                if i.filename == "xl/worksheets/sheet1.xml":
                    import re
                    d = re.sub(rb"(<f>SUM\([^<]*\)</f>)<v>[^<]*</v>", rb"\1", d)
                zo.writestr(i, d)
        os.replace(tmp, out["path"])
        self.assertIn("formulas_have_cached_values", self.failed(self.validate(out["path"])))

    def test_validator_refuses_outside_outbox_and_missing_rtl(self):
        out, _ = self.make("make_docx", DOCX)
        elsewhere = os.path.join(self.tmp, "ws", "report.docx")
        shutil.copy(out["path"], elsewhere)
        self.assertIn("in_outbox", self.failed(self.validate(elsewhere)))
        from docx import Document
        d = Document()
        d.add_paragraph("فقرة عربية بلا اتجاه")
        d.save(out["path"])
        self.assertIn("rtl_paragraphs", self.failed(self.validate(out["path"])))

    def test_validator_refuses_macro_parts(self):
        out, _ = self.make("make_docx", DOCX)
        with zipfile.ZipFile(out["path"], "a") as z:
            z.writestr("word/vbaProject.bin", b"\xd0\xcf\x11\xe0")
        f = self.failed(self.validate(out["path"]))
        self.assertTrue({"no_macros_or_activex", "extractor_reads_it"} <= f, f)

    def test_ids_are_ascii_and_names_never_reused(self):
        p = subprocess.run([PY, "-I", os.path.join(SCRIPTS, "make_docx.py"), "-"], input=json.dumps(dict(DOCX, id="تقرير")).encode(),
                           capture_output=True, env=self.env, timeout=60)
        self.assertNotEqual(p.returncode, 0)
        a, _ = self.make("make_docx", DOCX)
        b, _ = self.make("make_docx", DOCX)
        self.assertNotEqual(a["path"], b["path"])

    def test_office_read_reports_coverage(self):
        out, _ = self.make("make_pptx", PPTX)
        p = subprocess.run([PY, "-I", os.path.join(SCRIPTS, "office_read.py"), out["path"]], capture_output=True, env=self.env,
                           timeout=120)
        r = json.loads(p.stdout)
        self.assertTrue(r["ok"])
        self.assertEqual(r["coverage_ar"], "قرأت 4 من 4 شريحة (مع ملاحظات المتحدث)")

    def test_extractor_env_forwards_the_required_isolation(self):
        """Codex P2 (PR #3): the helpers' extractor parent gets the owner's OFFICE_REQUIRE_SANDBOX (validated), nothing else from the environment."""
        import importlib
        import sys
        sys.path.insert(0, SCRIPTS)
        oc = importlib.import_module("office_common")
        keep = os.environ.get("OFFICE_REQUIRE_SANDBOX")
        try:
            for val, want in (("seccomp", "seccomp"), ("audit-hook-only", "audit-hook-only"), ("kernel", "kernel"), ("bogus", None), ("", None)):
                os.environ["OFFICE_REQUIRE_SANDBOX"] = val
                env = oc.extractor_env()
                self.assertEqual(env.get("OFFICE_REQUIRE_SANDBOX"), want, val)
                self.assertEqual(set(env) - {"OFFICE_REQUIRE_SANDBOX"}, {"LANG", "PATH"})
        finally:
            if keep is None:
                os.environ.pop("OFFICE_REQUIRE_SANDBOX", None)
            else:
                os.environ["OFFICE_REQUIRE_SANDBOX"] = keep


if __name__ == "__main__":
    unittest.main()
