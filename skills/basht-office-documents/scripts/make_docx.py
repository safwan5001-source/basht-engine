"""Create an Arabic/RTL DOCX with python-docx (A4, RTL section, RTL paragraphs/runs/tables, Arabic complex-script font).

    /opt/basht-office/bin/python -I {baseDir}/scripts/make_docx.py spec.json      (or '-' for stdin)

spec = {
  "id": "claim-letter-2026-12", "rtl": true,                  # rtl default true
  "page": {"size": "A4", "landscape": false, "margin_cm": 2},
  "header": "شركة نبراس للنقل — الإدارة المالية", "footer": "سري", "page_numbers": true,
  "blocks": [
    {"heading": "خطاب مطالبة مالية", "level": 1},
    {"paragraph": "السادة / ...", "bold": false, "align": "start|center|end"},
    {"bullets": ["...", "..."]}, {"numbered": ["...", "..."]},
    {"table": {"header": ["رقم الفاتورة", "المبلغ"], "rows": [["2026-0457", "21,160.00"]]}},
    {"page_break": true}
  ]
}
Prints {ok, path, relpath, marker}. Then run validate_output.py on it.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from office_common import AR_FONT, LATIN_FONT, has_arabic, load_spec, new_output, report  # noqa: E402


# ---------------------------------------------------------------- RTL helper (reusable)
def _el(tag, **attrs):
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    e = OxmlElement(tag)
    for k, v in attrs.items():
        e.set(qn(k), v)
    return e


def rtl_run(run, size_pt=None, bold=False):
    from docx.oxml.ns import qn
    rpr = run._r.get_or_add_rPr()
    fonts = rpr.find(qn("w:rFonts"))
    if fonts is None:
        fonts = _el("w:rFonts")
        rpr.insert(0, fonts)
    fonts.set(qn("w:ascii"), LATIN_FONT)
    fonts.set(qn("w:hAnsi"), LATIN_FONT)
    fonts.set(qn("w:cs"), AR_FONT)
    if has_arabic(run.text) and rpr.find(qn("w:rtl")) is None:
        rpr.append(_el("w:rtl", **{"w:val": "1"}))
    if bold:
        run.bold = True
        if rpr.find(qn("w:bCs")) is None:
            rpr.append(_el("w:bCs"))
    if size_pt:
        from docx.shared import Pt
        run.font.size = Pt(size_pt)
        rpr.append(_el("w:szCs", **{"w:val": str(int(size_pt * 2))}))
    return run


def rtl_paragraph(p, align="start", size_pt=None, bold=False):
    """Right-to-left paragraph: w:bidi, start alignment (= right in RTL), RTL runs with the Arabic cs font."""
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml.ns import qn
    ppr = p._p.get_or_add_pPr()
    if ppr.find(qn("w:bidi")) is None:
        ppr.insert(0, _el("w:bidi", **{"w:val": "1"}))
    if align == "center":
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    elif align == "justify":
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    for r in p.runs:
        rtl_run(r, size_pt, bold)
    return p


def rtl_table(t):
    from docx.oxml.ns import qn
    tblpr = t._tbl.tblPr
    if tblpr.find(qn("w:bidiVisual")) is None:
        tblpr.append(_el("w:bidiVisual"))
    return t


def rtl_section(section):
    from docx.oxml.ns import qn
    sp = section._sectPr
    if sp.find(qn("w:bidi")) is None:
        sp.append(_el("w:bidi"))
    return section


def page_number_field(p):
    """A PAGE field (Word fills in the number; '1' is the cached text)."""
    fld = _el("w:fldSimple", **{"w:instr": "PAGE"})
    run = _el("w:r")
    t = _el("w:t")
    t.text = "1"
    run.append(t)
    fld.append(run)
    p._p.append(fld)
    return p


# ---------------------------------------------------------------- builder
def build(spec, path):
    from docx import Document
    from docx.enum.section import WD_ORIENT
    from docx.shared import Cm, RGBColor
    rtl = spec.get("rtl", True)
    fix = rtl_paragraph if rtl else (lambda p, *a, **k: p)
    doc = Document()
    st = doc.styles["Normal"]
    st.font.name = LATIN_FONT
    page = spec.get("page", {})
    sec = doc.sections[0]
    sec.page_height, sec.page_width = Cm(29.7), Cm(21.0)
    if page.get("landscape"):
        sec.orientation = WD_ORIENT.LANDSCAPE
        sec.page_height, sec.page_width = sec.page_width, sec.page_height
    m = Cm(float(page.get("margin_cm", 2)))
    sec.left_margin = sec.right_margin = sec.top_margin = sec.bottom_margin = m
    if rtl:
        rtl_section(sec)
    if spec.get("header"):
        hp = sec.header.paragraphs[0]
        hp.add_run(str(spec["header"]))
        fix(hp, "center", 10)
    if spec.get("footer") or spec.get("page_numbers", True):
        fp = sec.footer.paragraphs[0]
        if spec.get("footer"):
            fp.add_run(str(spec["footer"]) + "   ")
        if spec.get("page_numbers", True):
            page_number_field(fp)
        fix(fp, "center", 9)
    for b in spec.get("blocks", []):
        if "heading" in b:
            level = max(0, min(int(b.get("level", 1)), 4))
            p = doc.add_heading(str(b["heading"]), level=level)
            for r in p.runs:
                r.font.color.rgb = RGBColor(0x1F, 0x4E, 0x78)
            fix(p, b.get("align", "start"), None, True)
        elif "paragraph" in b:
            p = doc.add_paragraph()
            p.add_run(str(b["paragraph"]))
            fix(p, b.get("align", "start"), b.get("size"), bool(b.get("bold")))
        elif "bullets" in b or "numbered" in b:
            style = "List Bullet" if "bullets" in b else "List Number"
            for item in b.get("bullets") or b.get("numbered"):
                p = doc.add_paragraph(style=style)
                p.add_run(str(item))
                fix(p)
        elif "table" in b:
            tb = b["table"]
            header = [str(x) for x in tb.get("header", [])]
            rows = tb.get("rows", [])
            ncols = max([len(header)] + [len(r) for r in rows] + [1])
            t = doc.add_table(rows=1 if header else 0, cols=ncols)
            t.style = "Table Grid"
            if rtl:
                rtl_table(t)
            if header:
                for c, txt in zip(t.rows[0].cells, header):
                    c.text = txt
                    fix(c.paragraphs[0], "center", None, True)
                    shd = _el("w:shd", **{"w:fill": "D9E2F3", "w:val": "clear"})
                    c._tc.get_or_add_tcPr().append(shd)
            for row in rows:
                cells = t.add_row().cells
                for c, v in zip(cells, row):
                    c.text = "" if v is None else str(v)
                    fix(c.paragraphs[0])
            doc.add_paragraph()
        elif b.get("page_break"):
            doc.add_page_break()
    doc.core_properties.title = str(spec.get("title", ""))
    doc.core_properties.author = "BASHT"
    doc.save(path)


def main(argv):
    spec = load_spec(argv)
    path, rel = new_output("docx", spec.get("id", "document"))
    try:
        build(spec, path)
    except BaseException:
        os.unlink(path)
        raise
    report(path, rel)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
