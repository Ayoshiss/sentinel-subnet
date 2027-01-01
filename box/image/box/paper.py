#!/usr/bin/env python3
"""paper: turns a plain text file into a neat PDF and a Word file with the same words.

  paper cv.md               makes cv.pdf and cv.docx next to it
  paper cv.md --one-page    makes the letters smaller until the PDF fits one page

How to write the text file:
  # Sita Example            the big name or title. Plain lines right under it are the subtitle and contact line
  ## Experience             a section
  ### ICU Nurse || 2020 to now      a line with something on the right side
  - monitored patients      a point
  | Nationality | Nepali |  facts in rows; two or more columns. A first row followed by |---|---| becomes a header
  **bold** and *italic* work inside a line. [Things in brackets] are shown in orange, as gaps to fill in.
"""
import re, sys
from pathlib import Path

INK, SOFT, LINE, GAP = "17212B", "5B6670", "D5DADF", "B45F06"

def read(text):
    """The file as a list of (kind, value)."""
    out, top = [], False
    for raw in text.replace("\r", "").split("\n"):
        s = raw.strip()
        if not s: top = top and not any(k == "sub" for k, _ in out); out.append(("space", "")); continue
        m = re.match(r"(#{1,3})\s+(.*)", s)
        if m: k = ("title", "head", "item")[len(m[1]) - 1]; out.append((k, m[2])); top = k == "title"; continue
        if s.startswith("|") and s.endswith("|"):
            row = [c.strip() for c in s[1:-1].split("|")]
            if all(re.fullmatch(r":?-{2,}:?", c) for c in row):
                if out and out[-1][0] == "rows": out[-1][1]["header"] = True
                continue
            if out and out[-1][0] == "rows": out[-1][1]["rows"].append(row)
            else: out.append(("rows", {"rows": [row], "header": False}))
            top = False; continue
        if re.fullmatch(r"-{3,}|\*{3,}", s): continue
        m = re.match(r"([-*•]|\d+[.)])\s+(.*)", s)
        if m: out.append(("point", (m[1] if m[1][0].isdigit() else "•", m[2]))); top = False; continue
        if top: out.append(("sub", s)); continue
        if out and out[-1][0] == "text": out[-1] = ("text", out[-1][1] + " " + s)
        else: out.append(("text", s))
    return [x for x in out if x[0] != "space"]

def pieces(s):
    """A line as (words, bold, italic, gap)."""
    out = []
    for part in re.split(r"(\*\*.+?\*\*|(?<!\*)\*[^*\s][^*]*\*(?!\*))", s):
        b, i = part.startswith("**") and len(part) > 4, False
        if b: part = part[2:-2]
        elif len(part) > 2 and part[0] == part[-1] == "*": part, i = part[1:-1], True
        for q in re.split(r"(\[[^\]]+\])", part):
            if q: out.append((q, b, i, q[0] == "[" and q[-1] == "]"))
    return out

def sides(s):
    a, _, b = s.partition("||"); return a.strip(), b.strip()

def pdf(doc, path, k=1.0):
    from reportlab.lib.colors import HexColor
    from reportlab.lib.enums import TA_RIGHT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import HRFlowable, KeepTogether, Paragraph, SimpleDocTemplate, Table, TableStyle
    from xml.sax.saxutils import escape
    name, bold, ital = "Helvetica", "Helvetica-Bold", "Helvetica-Oblique"
    try: repr(doc).encode("cp1252")
    except UnicodeEncodeError:
        d = "/usr/share/fonts/truetype/dejavu/"; pdfmetrics.registerFont(TTFont("D", d + "DejaVuSans.ttf")); pdfmetrics.registerFont(TTFont("DB", d + "DejaVuSans-Bold.ttf")); name, bold, ital = "D", "DB", "D"
        lost = sorted({c for c in repr(doc) if ord(c) > 32 and ord(c) not in pdfmetrics.getFont("D").face.charToGlyph})
        if lost and k == 1: print("The PDF cannot show these letters: " + "".join(lost[:40]) + "\nThe Word file has them. Tell the person, or write those words in Latin letters.")
    def st(size, font=name, color=INK, before=0.0, after=0.0, lead=1.4, **kw): return ParagraphStyle("x", fontName=font, fontSize=size * k, leading=size * lead * k, textColor=HexColor("#" + color), spaceBefore=before * k, spaceAfter=after * k, **kw)
    def rich(s):
        r = ""
        for w, b, i, gap in pieces(s):
            w = escape(w)
            if b: w = f'<font name="{bold}">{w}</font>'
            elif i: w = f'<font name="{ital}">{w}</font>'
            r += f'<font color="#{GAP}">{w}</font>' if gap else w
        return r
    W = A4[0] - 104; body, right = st(10, after=4), st(9.5, color=SOFT, alignment=TA_RIGHT)
    flat = [("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0), ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0), ("VALIGN", (0, 0), (-1, -1), "TOP")]
    f = []
    for kind, v in doc:
        if kind == "title": f.append(Paragraph(rich(v), st(24, bold, after=4, lead=1.15)))
        elif kind == "sub": f.append(Paragraph(rich(v), st(10.5, color=SOFT, after=1)))
        elif kind == "head": f.append(("head", [Paragraph(rich(v), st(12, bold, before=13, after=3)), HRFlowable(width="100%", thickness=.8, color=HexColor("#" + LINE), spaceBefore=0, spaceAfter=6 * k)]))
        elif kind == "item":
            a, b = sides(v); left = Paragraph(rich(a), st(10.5, bold))
            f.append(Table([[left, Paragraph(rich(b), right)]], colWidths=[W * .66, W * .34], style=TableStyle(flat), spaceBefore=4 * k, spaceAfter=2 * k) if b else Paragraph(rich(a), st(10.5, bold, before=4, after=2)))
        elif kind == "point": f.append(Paragraph(rich(v[1]), st(10, after=2.5, leftIndent=(13 if v[0] == "•" else 18) * k, bulletIndent=2 * k, bulletFontName=name, bulletFontSize=10 * k), bulletText=v[0]))
        elif kind == "text": f.append(Paragraph(rich(v), body))
        elif kind == "rows":
            n = max(len(r) for r in v["rows"]); long = [max(max((max((pdfmetrics.stringWidth(w, bold, 9.5 * k) for w in (r[c] if c < len(r) else "").split()), default=0)) for r in v["rows"]), 1) for c in range(n)]
            want = [min(max(pdfmetrics.stringWidth(r[c] if c < len(r) else "", bold, 9.5 * k) for r in v["rows"]) + 14, W * .6) for c in range(n)]
            wide = [max(a + 14, b) for a, b in zip(long, want)]; wide = [x * W / sum(wide) for x in wide] if n > 2 or sum(wide) > W else [wide[0]] + [W - wide[0]] * (n - 1)
            nums = [v["header"] and len(v["rows"]) > 1 and all(re.fullmatch(r"[-+]?[\d,. %]+", r[c].replace("*", "") if c < len(r) else "") for r in v["rows"][1:]) for c in range(n)]
            cell = lambda r, c, i: Paragraph(rich(r[c] if c < len(r) else ""), st(9.5, bold if (v["header"] and i == 0) else name, SOFT if (n == 2 and c == 0 and not v["header"]) else INK, alignment=TA_RIGHT if nums[c] else 0))
            f.append(Table([[cell(r, c, i) for c in range(n)] for i, r in enumerate(v["rows"])], colWidths=wide, repeatRows=int(v["header"]), spaceAfter=6 * k,
                           style=TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 10), ("TOPPADDING", (0, 0), (-1, -1), 3 * k), ("BOTTOMPADDING", (0, 0), (-1, -1), 3 * k), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), .5, HexColor("#" + LINE))])))
    flow, i = [], 0
    while i < len(f):  # a heading never stands alone at the foot of a page
        if isinstance(f[i], tuple): nxt = [f[i + 1]] if i + 1 < len(f) and not isinstance(f[i + 1], tuple) else []; flow.append(KeepTogether(f[i][1] + nxt)); i += 1 + len(nxt)
        else: flow.append(f[i]); i += 1
    title = next((v for t, v in doc if t == "title"), path.stem)
    d = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=46, rightMargin=46, topMargin=46, bottomMargin=42, title=title); d.build(flow); return d.page

def word(doc, path):
    from docx import Document
    from docx.enum.text import WD_TAB_ALIGNMENT
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Cm, Pt, RGBColor
    d = Document(); s = d.sections[0]; s.page_width, s.page_height = Cm(21), Cm(29.7); s.left_margin = s.right_margin = Cm(1.9); s.top_margin = s.bottom_margin = Cm(1.6)
    d.styles["Normal"].font.name = "Arial"; d.styles["Normal"].font.size = Pt(10)
    def put(p, text, size=10, color=INK, bold=False):
        for w, b, i, gap in pieces(text): r = p.add_run(w); r.bold = b or bold; r.italic = i; r.font.size = Pt(size); r.font.color.rgb = RGBColor.from_string(GAP if gap else color)
    def para(text, size=10, color=INK, bold=False, before=0, after=4, style=None): p = d.add_paragraph(style=style); p.paragraph_format.space_before, p.paragraph_format.space_after = Pt(before), Pt(after); put(p, text, size, color, bold); return p
    for kind, v in doc:
        if kind == "title": para(v, 24, bold=True, after=2)
        elif kind == "sub": para(v, 10.5, SOFT, after=1)
        elif kind == "head":
            p = para(v, 12, bold=True, before=12, after=5); p.paragraph_format.keep_with_next = True; e = OxmlElement("w:pBdr"); b = OxmlElement("w:bottom")
            for a, x in (("val", "single"), ("sz", "6"), ("space", "2"), ("color", LINE)): b.set(qn("w:" + a), x)
            e.append(b); p._p.get_or_add_pPr().insert_element_before(e, "w:shd", "w:tabs", "w:suppressAutoHyphens", "w:spacing", "w:ind", "w:jc", "w:rPr")
        elif kind == "item":
            a, b = sides(v); p = para(a, 10.5, bold=True, before=4, after=2); p.paragraph_format.keep_with_next = True
            if b: p.paragraph_format.tab_stops.add_tab_stop(Cm(17.2), WD_TAB_ALIGNMENT.RIGHT); p.add_run("\t"); put(p, b, 9.5, SOFT)
        elif kind == "point": para(v[1], after=2, style="List Bullet") if v[0] == "•" else para(v[0] + " " + v[1], after=2)
        elif kind == "text": para(v)
        elif kind == "rows":
            n = max(len(r) for r in v["rows"]); t = d.add_table(rows=0, cols=n); t.style = "Table Grid" if v["header"] else "Normal Table"
            for i, r in enumerate(v["rows"]):
                for c, box in enumerate(t.add_row().cells): put(box.paragraphs[0], r[c] if c < len(r) else "", 9.5, bold=v["header"] and i == 0)
            d.add_paragraph().paragraph_format.space_after = Pt(2)
    d.save(str(path))

def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) != 1 or "--help" in sys.argv: print(__doc__); return 0 if "--help" in sys.argv else 2
    src = Path(args[0]); doc = read(src.read_text(encoding="utf-8")); out = src.with_suffix(".pdf")
    if not doc: print("The file is empty."); return 1
    pages = pdf(doc, out)
    if "--one-page" in sys.argv:
        for k in (.95, .9, .86, .82, .78, .74, .7):
            if pages <= 1: break
            pages = pdf(doc, out, k)
        if pages > 1: print("Too long for one page even with small letters. Shorten the text.")
    word(doc, src.with_suffix(".docx")); print(f"Made {out.name} ({pages} page{'s' * (pages != 1)}) and {src.with_suffix('.docx').name}. The layout is done; no need to check it."); return 0

if __name__ == "__main__": sys.exit(main())
