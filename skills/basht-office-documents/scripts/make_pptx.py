"""Create a 16:9 right-to-left PPTX with python-pptx (blank layout + own text boxes, so nothing is placed for 4:3).

    /opt/basht-office/bin/python -I {baseDir}/scripts/make_pptx.py spec.json      (or '-' for stdin)

spec = {
  "id": "q3-results-2026", "rtl": true,
  "slides": [
    {"title": "النتائج المالية للربع الثالث 2026", "subtitle": "إعداد: باشت", "notes": "..."},
    {"title": "أبرز النقاط", "bullets": ["...", "..."]},
    {"title": "المصروفات", "table": {"header": ["البند", "المبلغ"], "rows": [["الرواتب", "95,000"]]}},
    {"title": "الإيرادات حسب الفرع", "chart": {"type": "column|bar|line|pie", "categories": ["الرياض", "جدة"],
                                              "series": [{"name": "الإيرادات", "values": [420000, 310000]}]}}
  ]
}
Prints {ok, path, relpath, marker}. Then run validate_output.py on it.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from office_common import AR_FONT, LATIN_FONT, has_arabic, load_spec, new_output, report  # noqa: E402

DARK = (0x1F, 0x4E, 0x78)
GREY = (0x59, 0x59, 0x59)


def rtl_text_frame(tf, size, bold=False, color=GREY, rtl=True, align=None):
    from pptx.dml.color import RGBColor
    from pptx.enum.text import PP_ALIGN
    from pptx.oxml.ns import qn
    from pptx.util import Pt
    for para in tf.paragraphs:
        if rtl:
            para._p.get_or_add_pPr().set("rtl", "1")
        para.alignment = align if align is not None else (PP_ALIGN.RIGHT if rtl else PP_ALIGN.LEFT)
        for r in para.runs:
            r.font.size = Pt(size)
            r.font.bold = bold
            r.font.name = LATIN_FONT
            r.font.color.rgb = RGBColor(*color)
            rpr = r._r.get_or_add_rPr()
            for old in rpr.findall(qn("a:cs")):
                rpr.remove(old)
            rpr.append(rpr.makeelement(qn("a:cs"), {"typeface": AR_FONT}))


def textbox(slide, x, y, w, h, lines, size, bold=False, color=GREY, rtl=True, align=None, bullet=False):
    from pptx.util import Inches
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    for i, line in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.text = ("• " + line) if bullet else line
    rtl_text_frame(tf, size, bold, color, rtl, align)
    return tb


def build(spec, path):
    from pptx import Presentation
    from pptx.chart.data import CategoryChartData
    from pptx.dml.color import RGBColor
    from pptx.enum.chart import XL_CHART_TYPE
    from pptx.enum.text import PP_ALIGN
    from pptx.util import Emu, Inches, Pt
    prs = Presentation()
    prs.slide_width, prs.slide_height = Emu(12192000), Emu(6858000)     # exactly 16:9 (13.333 x 7.5 in)
    blank = prs.slide_layouts[6]
    slides = spec.get("slides") or []
    if not slides:
        raise SystemExit("spec has no slides")
    for i, s in enumerate(slides):
        rtl = spec.get("rtl", True) if "rtl" not in s else s["rtl"]
        sl = prs.slides.add_slide(blank)
        title = str(s.get("title", ""))
        if i == 0 and not any(k in s for k in ("bullets", "table", "chart")):
            textbox(sl, 0.8, 2.4, 11.7, 1.4, [title], 40, True, DARK, rtl, PP_ALIGN.CENTER)
            if s.get("subtitle"):
                textbox(sl, 0.8, 3.9, 11.7, 0.9, [str(s["subtitle"])], 22, False, GREY, rtl, PP_ALIGN.CENTER)
        else:
            textbox(sl, 0.6, 0.35, 12.1, 0.95, [title], 30, True, DARK, rtl)
            bar = sl.shapes.add_shape(1, Inches(0.6), Inches(1.3), Inches(12.1), Inches(0.05))
            bar.fill.solid()
            bar.fill.fore_color.rgb = RGBColor(*DARK)
            bar.line.fill.background()
            if s.get("bullets"):
                textbox(sl, 0.8, 1.6, 11.7, 5.4, [str(b) for b in s["bullets"]], 22, False, GREY, rtl, bullet=True)
            if s.get("table"):
                header = [str(x) for x in s["table"].get("header", [])]
                rows = [[("" if v is None else str(v)) for v in r] for r in s["table"].get("rows", [])]
                ncols = max([len(header)] + [len(r) for r in rows] + [1])
                order = list(range(ncols))[::-1] if rtl else list(range(ncols))   # first column on the right
                allrows = ([header] if header else []) + rows
                t = sl.shapes.add_table(len(allrows), ncols, Inches(0.8), Inches(1.7), Inches(11.7),
                                        Inches(min(5.2, 0.45 * len(allrows)))).table
                for r, row in enumerate(allrows):
                    for c in range(ncols):
                        cell = t.cell(r, order[c])
                        cell.text = row[c] if c < len(row) else ""
                        rtl_text_frame(cell.text_frame, 16, r == 0 and bool(header),
                                       (0xFF, 0xFF, 0xFF) if r == 0 and header else GREY, rtl)
            if s.get("chart"):
                ch = s["chart"]
                cd = CategoryChartData()
                cd.categories = [str(c) for c in ch.get("categories", [])]
                for ser in ch.get("series", []):
                    cd.add_series(str(ser.get("name", "")), [float(v) for v in ser.get("values", [])])
                kind = {"column": XL_CHART_TYPE.COLUMN_CLUSTERED, "bar": XL_CHART_TYPE.BAR_CLUSTERED,
                        "line": XL_CHART_TYPE.LINE_MARKERS, "pie": XL_CHART_TYPE.PIE}.get(ch.get("type", "column"),
                                                                                         XL_CHART_TYPE.COLUMN_CLUSTERED)
                gf = sl.shapes.add_chart(kind, Inches(0.8), Inches(1.6), Inches(11.7), Inches(5.5), cd)
                chart = gf.chart
                chart.has_legend = len(ch.get("series", [])) > 1 or kind == XL_CHART_TYPE.PIE
                chart.font.size = Pt(14)
                chart.font.name = LATIN_FONT
        if s.get("notes"):
            sl.notes_slide.notes_text_frame.text = str(s["notes"])
            rtl_text_frame(sl.notes_slide.notes_text_frame, 12, rtl=rtl or has_arabic(s["notes"]))
    prs.core_properties.title = str(spec.get("title", slides[0].get("title", "")))
    prs.core_properties.author = "BASHT"
    prs.save(path)


def main(argv):
    spec = load_spec(argv)
    path, rel = new_output("pptx", spec.get("id", "deck"))
    try:
        build(spec, path)
    except BaseException:
        os.unlink(path)
        raise
    report(path, rel)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
