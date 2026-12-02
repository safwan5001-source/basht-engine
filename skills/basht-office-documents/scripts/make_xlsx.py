"""Create an Arabic/RTL-ready XLSX with XlsxWriter: typed columns, number formats, totals as formulas WITH their
computed values cached (so Quick Look, WhatsApp and the app show the numbers), frozen header, filter, print setup.

    /opt/basht-office/bin/python -I {baseDir}/scripts/make_xlsx.py spec.json      (or '-' for stdin)

spec = {
  "id": "trial-balance-2026-11",                 # ASCII; the file becomes outbox/<yyyy-mm>/<id>-<date>-<rand>.xlsx
  "title": "ميزان المراجعة", "author": "BASHT",  # document properties (optional)
  "sheets": [{
    "name": "ميزان المراجعة",                   # <= 31 chars, none of []:*?/\
    "rtl": true,                                # default: true when the sheet has Arabic text
    "title": "ميزان المراجعة — نوفمبر 2026",    # optional merged title row above the header
    "columns": [{"header": "رمز الحساب", "type": "text", "width": 12},
                {"header": "مدين", "type": "money"}],   # text|number|int|money|percent|date
    "rows": [["0101", 1250.5], ...],
    "totals": {"label": "الإجمالي", "sum": [1]},          # optional: SUM rows for these column indexes
    "freeze": true, "autofilter": true,
    "print": {"landscape": true, "fit_width": true, "repeat_header": true, "paper": "A4"}
  }]
}
Prints {ok, path, relpath, marker, totals:{"<sheet>!<cell>": value}}. Then run validate_output.py on it.
"""
import datetime as dt
import os
import sys
from decimal import Decimal

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from office_common import (AR_FONT, DATE_FORMAT, INT_FORMAT, LATIN_FONT, MONEY_FORMAT, PERCENT_FORMAT, has_arabic,  # noqa: E402
                           load_spec, new_output, report)

BAD_SHEET = set('[]:*?/\\')


def col_letter(i):
    s = ""
    i += 1
    while i:
        i, r = divmod(i - 1, 26)
        s = chr(65 + r) + s
    return s


NUMERIC_TYPES = ("money", "number", "int", "percent")


def dec(v):
    return Decimal(str(v)) if isinstance(v, (int, float)) and not isinstance(v, bool) else Decimal(0)


def numeric_cell(col_type, v):
    """True when build() writes `v` as a NUMBER cell (what SUM adds): a numeric column type and a JSON number. Anything else is text."""
    return col_type in NUMERIC_TYPES and isinstance(v, (int, float)) and not isinstance(v, bool)


def build(spec, path):
    import xlsxwriter
    wb = xlsxwriter.Workbook(path, {"strings_to_formulas": False, "strings_to_urls": False, "strings_to_numbers": False,
                                    "default_date_format": DATE_FORMAT})
    wb.set_properties({"title": spec.get("title", ""), "author": spec.get("author", "BASHT"), "comments": "BASHT"})
    base = {"font_name": LATIN_FONT, "font_size": 11, "valign": "vcenter"}
    fmt = {
        "title": wb.add_format(dict(base, bold=True, font_size=14, align="center", reading_order=2)),
        "header": wb.add_format(dict(base, bold=True, font_color="#FFFFFF", bg_color="#1F4E78", border=1, align="center",
                                     text_wrap=True, reading_order=2)),
        "text": wb.add_format(dict(base, border=1, num_format="@", reading_order=2)),
        "number": wb.add_format(dict(base, border=1, num_format="#,##0.##")),
        "int": wb.add_format(dict(base, border=1, num_format=INT_FORMAT)),
        "money": wb.add_format(dict(base, border=1, num_format=MONEY_FORMAT)),
        "percent": wb.add_format(dict(base, border=1, num_format=PERCENT_FORMAT)),
        "date": wb.add_format(dict(base, border=1, num_format=DATE_FORMAT)),
        "total_label": wb.add_format(dict(base, bold=True, top=2, bottom=6, reading_order=2)),
        "total": wb.add_format(dict(base, bold=True, top=2, bottom=6, num_format=MONEY_FORMAT)),
    }
    totals_out = {}
    for sh in spec.get("sheets", []):
        name = str(sh.get("name") or "Sheet1")[:31]
        if BAD_SHEET & set(name):
            raise SystemExit("sheet name may not contain any of []:*?/\\")
        cols = sh.get("columns") or []
        rows = sh.get("rows") or []
        ws = wb.add_worksheet(name)
        arabic = has_arabic(name) or any(has_arabic(c.get("header")) for c in cols) or \
            any(has_arabic(v) for r in rows[:200] for v in r)
        if sh.get("rtl", arabic):
            ws.right_to_left()
        r0 = 0
        if sh.get("title"):
            ws.merge_range(0, 0, 0, max(0, len(cols) - 1), str(sh["title"]), fmt["title"])
            ws.set_row(0, 26)
            r0 = 1
        for c, col in enumerate(cols):
            ws.write_string(r0, c, str(col.get("header", "")), fmt["header"])
            ws.set_column(c, c, col.get("width") or (14 if col.get("type") in ("money", "number", "int") else 18))
        for i, row in enumerate(rows):
            r = r0 + 1 + i
            for c, v in enumerate(row):
                t = cols[c].get("type", "text") if c < len(cols) else "text"
                if v is None or v == "":
                    ws.write_blank(r, c, None, fmt.get(t, fmt["text"]))
                elif numeric_cell(t, v):
                    ws.write_number(r, c, v, fmt[t])
                elif t == "date" and isinstance(v, str):
                    try:
                        ws.write_datetime(r, c, dt.datetime.strptime(v[:10], "%Y-%m-%d"), fmt["date"])
                    except ValueError:
                        ws.write_string(r, c, v, fmt["text"])
                else:
                    ws.write_string(r, c, str(v), fmt["text"])     # text stays text: never a formula, never a URL
        last = r0 + len(rows)
        tot = sh.get("totals")
        if tot and rows:
            tr = last + 1
            label_col = int(tot.get("label_column", 0))
            ws.write_string(tr, label_col, str(tot.get("label", "الإجمالي")), fmt["total_label"])
            for c in tot.get("sum", []):
                c = int(c)
                # SUM adds only NUMBER cells: a total over a text column would cache a figure Excel recalculates to 0 (Codex P2)
                if c >= len(cols) or cols[c].get("type", "text") not in NUMERIC_TYPES:
                    raise SystemExit("totals.sum column %d must have type money, number, int or percent" % c)
                value = sum((dec(row[c]) for row in rows if c < len(row) and numeric_cell(cols[c].get("type", "text"), row[c])), Decimal(0))
                value = float(value)          # the cache is what the formula evaluates to: the exact sum, NEVER rounded to cents (Codex P2; display rounding is the number format's job)
                cell = "%s%d" % (col_letter(c), tr + 1)
                ws.write_formula(tr, c, "=SUM(%s%d:%s%d)" % (col_letter(c), r0 + 2, col_letter(c), last + 1),
                                 fmt["total"], value)
                totals_out["%s!%s" % (name, cell)] = value
        if sh.get("freeze", True):
            ws.freeze_panes(r0 + 1, 0)
        if sh.get("autofilter", True) and cols:
            ws.autofilter(r0, 0, max(r0, last), len(cols) - 1)
        pr = sh.get("print", {})
        if pr.get("landscape", len(cols) > 6):
            ws.set_landscape()
        ws.set_paper(9 if pr.get("paper", "A4") == "A4" else 1)
        if pr.get("fit_width", True):
            ws.fit_to_pages(1, 0)
        if pr.get("repeat_header", True):
            ws.repeat_rows(r0)
        ws.set_margins(0.4, 0.4, 0.6, 0.6)
        ws.set_footer("&C&P / &N")
    if not spec.get("sheets"):
        raise SystemExit("spec has no sheets")
    wb.close()
    return totals_out


def main(argv):
    spec = load_spec(argv)
    path, rel = new_output("xlsx", spec.get("id", "workbook"))
    try:
        totals = build(spec, path)
    except BaseException:
        os.unlink(path)
        raise
    report(path, rel, {"totals": totals, "fonts": {"latin": LATIN_FONT, "arabic": AR_FONT}})
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
