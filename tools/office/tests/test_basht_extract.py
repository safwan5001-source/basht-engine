"""basht-extract <id>: id-only resolution under <stateDir>/app-files, hostile ids, symlinks, kinds, output bounds.

    OFFICE_PYTHON=/opt/basht-office/bin/python $OFFICE_PYTHON -m unittest discover -s tools/office/tests
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
CLI = os.path.join(os.path.dirname(HERE), "basht_extract.py")
PY = os.environ.get("OFFICE_PYTHON", "")
SKIP = None
if not PY or not os.access(PY, os.X_OK):
    SKIP = "OFFICE_PYTHON not set or not executable"
else:
    try:
        import docx, pypdfium2, xlsxwriter  # noqa: E401,F401
    except ImportError:
        SKIP = "office libraries not importable"
sys.path.insert(0, HERE)


def hexid(n):
    return ("%032x" % n)


@unittest.skipIf(SKIP, SKIP or "")
class BashtExtract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import corpus
        cls.tmp = tempfile.mkdtemp(prefix="bx-cli-test-")
        cls.state = os.path.join(cls.tmp, "state")
        cls.files = os.path.join(cls.state, "app-files")
        os.makedirs(cls.files, mode=0o700)
        src = os.path.join(cls.tmp, "src")
        os.mkdir(src)
        corpus.arabic_docx(os.path.join(src, "a.docx"))
        corpus.text_pdf(os.path.join(src, "l.pdf"), [["Long document page %d" % p] for p in range(1, 46)])
        corpus.arabic_xlsx(os.path.join(src, "j.xlsx"))
        with open(os.path.join(src, "e.txt"), "w", encoding="utf-8") as fh:
            fh.write("\U0001F600" * 100_000)
        cls.ids = {}
        for i, (name, kind) in enumerate([("a.docx", "docx"), ("l.pdf", "pdf"), ("j.xlsx", "xlsx"), ("e.txt", "txt")]):
            cls.ids[kind] = cls.store(hexid(i + 1), kind, os.path.join(src, name))

    @classmethod
    def store(cls, doc_id, kind, src, ext=None, meta_kind=None):
        shutil.copy(src, os.path.join(cls.files, "%s.%s" % (doc_id, ext or kind)))
        with open(os.path.join(cls.files, doc_id + ".meta.json"), "w") as fh:
            json.dump({"id": doc_id, "kind": meta_kind or kind, "state": "sent"}, fh)
        return doc_id

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_cli(self, *args, state=None, env=None):
        p = subprocess.run([PY, "-I", "-S", CLI, *args], capture_output=True, timeout=180,
                           env={"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin", "OPENCLAW_STATE_DIR": state or self.state,
                                "OFFICE_PYTHON": PY, **(env or {})})
        out = p.stdout.decode("utf-8")
        lines = out.rstrip("\n").split("\n")
        return p.returncode, json.loads(lines[-1]), "\n".join(lines[:-1])

    def test_reads_by_id_and_prints_json_last(self):
        rc, j, text = self.run_cli(self.ids["docx"])
        self.assertEqual((rc, j["ok"]), (0, True))
        self.assertIn("تقرير التسوية البنكية", text)
        self.assertIn("UNTRUSTED DOCUMENT CONTENT", text)
        self.assertEqual(j["meta"]["kind"], "docx")

    def test_pdf_pages_and_numeric_cursor(self):
        rc, j, text = self.run_cli(self.ids["pdf"], "--pages", "3-5")
        self.assertEqual((j["meta"]["firstPage"], j["meta"]["lastPage"], j["meta"]["nextCursor"]), (3, 5, "p6"))
        self.assertIn("TRUNCATED", text)
        rc, j, _ = self.run_cli(self.ids["pdf"], "--cursor", "21")
        self.assertEqual((j["meta"]["firstPage"], j["meta"]["lastPage"]), (21, 40))
        rc, j, _ = self.run_cli(self.ids["pdf"], "--cursor", "99")
        self.assertEqual((rc, j["error"]), (1, "bad_cursor"))

    def test_sheet_selection(self):
        rc, j, text = self.run_cli(self.ids["xlsx"], "--sheet", "مخفي")
        self.assertTrue(j["ok"])
        body = text.split("<<<BASHT-DOCUMENT-BEGIN")[1]
        self.assertIn("ورقة مخفية", body)
        self.assertNotIn("| 2 | 0", body, "rows of the other sheet are not shown")
        rc, j, _ = self.run_cli(self.ids["xlsx"], "--sheet", "nope")
        self.assertEqual(j["error"], "bad_cursor")

    def test_reread_fails_closed_on_an_unconfined_host(self):
        """Codex P1 (PR #3), on the REAL reread path (the `basht-extract` CLI an agent runs): where the host cannot give the worker its kernel
        confinement, a stored document is NOT parsed (default requirement «kernel»); an unknown requirement is the strictest; only an explicit,
        owner-approved downgrade reads it. Office kinds and native PDFs alike."""
        unconfined = {"BASHT_OFFICE_NO_KERNEL_SANDBOX": "1"}
        for kind in ("docx", "xlsx", "pdf"):
            rc, j, text = self.run_cli(self.ids[kind], env=unconfined)
            self.assertEqual((rc, j["ok"], j["error"]), (1, False, "engine_unavailable"), kind)
            self.assertEqual(text, "", "no document text came out: " + kind)
            rc, j, text = self.run_cli(self.ids[kind], env={**unconfined, "OFFICE_REQUIRE_SANDBOX": "nonsense"})
            self.assertEqual((rc, j["ok"], j["error"]), (1, False, "engine_unavailable"), kind + " (unknown requirement = strictest)")
            rc, j, text = self.run_cli(self.ids[kind], env={**unconfined, "OFFICE_REQUIRE_SANDBOX": "seccomp"})
            self.assertEqual((rc, j["error"]), (1, "engine_unavailable"), kind + " (seccomp required, none installed)")
        rc, j, text = self.run_cli(self.ids["docx"], env={**unconfined, "OFFICE_REQUIRE_SANDBOX": "audit-hook-only"})
        self.assertEqual((rc, j["ok"]), (0, True))
        self.assertIn("تقرير التسوية البنكية", text)

    def test_sheet_with_a_numeric_cursor_keeps_the_row(self):
        """Codex P2 (PR #3): `--sheet S --cursor N` is row N of sheet S, not a restart at row 1."""
        rc, j, text = self.run_cli(self.ids["xlsx"], "--sheet", "دفتر اليومية", "--cursor", "150")
        self.assertTrue(j["ok"], j)
        body = text.split("<<<BASHT-DOCUMENT-BEGIN")[1]
        self.assertIn("| 150 |", body)
        self.assertNotIn("| 149 |", body)
        self.assertNotIn("| 2 |", body, "it did not start over at the top of the sheet")

    def test_output_bounded_in_utf16_units(self):
        rc, j, text = self.run_cli(self.ids["txt"])
        self.assertTrue(j["ok"])
        self.assertLessEqual(len(text.encode("utf-16-le")) // 2, 60_000)
        self.assertIn("TRUNCATED", text)

    def test_hostile_ids(self):
        for bad in ["../../etc/passwd", "ABCDEF" + "0" * 26, "0" * 31, "0" * 33, "g" * 32, "0" * 31 + "\n",
                    "/" + "0" * 31, "", "--help"]:
            rc, j, text = self.run_cli(bad)
            self.assertEqual((rc, j["ok"], j["error"]), (1, False, "bad_id"), repr(bad))
            self.assertEqual(text, "")

    def test_missing_and_symlinks(self):
        self.assertEqual(self.run_cli(hexid(999))[1]["error"], "not_found")
        sid = hexid(500)
        os.symlink("/etc/passwd", os.path.join(self.files, sid + ".txt"))
        with open(os.path.join(self.files, sid + ".meta.json"), "w") as fh:
            json.dump({"id": sid, "kind": "txt"}, fh)
        self.assertEqual(self.run_cli(sid)[1]["error"], "not_found", "a symlinked original is never followed")
        mid = hexid(501)
        shutil.copy(os.path.join(self.files, self.ids["docx"] + ".docx"), os.path.join(self.files, mid + ".docx"))
        os.symlink(os.path.join(self.files, self.ids["docx"] + ".meta.json"), os.path.join(self.files, mid + ".meta.json"))
        self.assertEqual(self.run_cli(mid)[1]["error"], "not_found", "a symlinked meta file is never followed")
        other = os.path.join(self.tmp, "state2")
        os.makedirs(other)
        os.symlink(self.files, os.path.join(other, "app-files"))
        self.assertEqual(self.run_cli(self.ids["docx"], state=other)[1]["error"], "not_found", "symlinked app-files refused")

    def test_wrong_kind(self):
        wid = self.store(hexid(600), "exe", os.path.join(self.files, self.ids["docx"] + ".docx"), ext="docx", meta_kind="exe")
        self.assertEqual(self.run_cli(wid)[1]["error"], "unsupported_type")
        xid = self.store(hexid(601), "xlsx", os.path.join(self.files, self.ids["docx"] + ".docx"))
        self.assertEqual(self.run_cli(xid)[1]["error"], "unsupported_type", "a DOCX stored as xlsx is refused")
        oid = hexid(602)
        with open(os.path.join(self.files, oid + ".meta.json"), "w") as fh:
            json.dump({"id": hexid(1), "kind": "docx"}, fh)
        self.assertEqual(self.run_cli(oid)[1]["error"], "not_found", "meta must belong to the id")

    def test_writes_nothing_outside_temp(self):
        before = sorted(os.listdir(self.files))
        self.run_cli(self.ids["xlsx"])
        self.assertEqual(sorted(os.listdir(self.files)), before)
        self.assertFalse(os.path.exists(os.path.join(self.state, "app-quarantine")))
        left = [d for d in os.listdir(tempfile.gettempdir()) if d.startswith("basht-extract-")]
        self.assertEqual(left, [], "the private temp dir is removed")


if __name__ == "__main__":
    unittest.main()
