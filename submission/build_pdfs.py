"""Build both submissions from Markdown and verify rendered dimensions and type.

Run: uv run --no-project --with reportlab --with pdfplumber submission/build_pdfs.py
"""

import re
from pathlib import Path
from xml.sax.saxutils import escape

import pdfplumber
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

HERE = Path(__file__).resolve().parent
INK = colors.HexColor("#163648")
BODY = ParagraphStyle("Body", fontName="Helvetica", fontSize=11, leading=15, spaceAfter=7)
TITLE = ParagraphStyle("Title", parent=BODY, fontName="Helvetica-Bold", fontSize=23, leading=28, spaceAfter=12)
HEADING = ParagraphStyle(
    "Heading",
    parent=BODY,
    fontName="Helvetica-Bold",
    fontSize=14,
    leading=18,
    textColor=INK,
    spaceBefore=6,
    keepWithNext=True,
)


def make_table(lines):
    rows = []
    for line in lines:
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if all(re.fullmatch(r"-+", cell) for cell in cells):
            continue
        rows.append([Paragraph(escape(cell), BODY) for cell in cells])
    table = Table(rows, colWidths=[135, 95, A4[0] - 326], repeatRows=1, hAlign="LEFT")
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#DDECF0")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LINEBELOW", (0, 0), (-1, -1), 0.35, colors.lightgrey),
            ]
        )
    )
    return table


def build(stem):
    story = []
    source = (HERE / f"{stem}.md").read_text(encoding="utf-8")
    for block in re.split(r"\n\s*\n", source.strip()):
        if block.startswith("|"):
            story.extend([make_table(block.splitlines()), Spacer(1, 8)])
        elif block.startswith("## "):
            story.append(Paragraph(escape(block[3:]), HEADING))
        elif block.startswith("# "):
            story.append(Paragraph(escape(block[2:]), TITLE))
        else:
            story.append(Paragraph(escape(block), BODY))
    path = HERE / f"{stem}.pdf"
    doc = SimpleDocTemplate(
        str(path),
        pagesize=A4,
        leftMargin=42,
        rightMargin=42,
        topMargin=42,
        bottomMargin=42,
        title=source.splitlines()[0][2:],
    )
    doc.build(story)
    with pdfplumber.open(path) as pdf:
        if not 1 <= len(pdf.pages) <= 5:
            raise ValueError(f"{path.name}: {len(pdf.pages)} pages")
        for number, page in enumerate(pdf.pages, 1):
            if abs(page.width - A4[0]) > 0.1 or abs(page.height - A4[1]) > 0.1:
                raise ValueError(f"{path.name} page {number}: expected A4")
            if not page.chars or min(char["size"] for char in page.chars) < 10.99:
                raise ValueError(f"{path.name} page {number}: blank or below 11 pt")
        print(f"{path.name}: {len(pdf.pages)} A4 pages, all text at least 11 pt")


if __name__ == "__main__":
    for name in ("proposal", "evaluation_report"):
        build(name)
