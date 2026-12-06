"""Build submission PDFs from Markdown and verify A4 size, <=5 page limit, and >=11 pt text.

Run: uv run --no-project --with reportlab --with pdfplumber submission/build_pdfs.py
"""

import re
from pathlib import Path
from xml.sax.saxutils import escape

import pdfplumber
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Image, Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle

HERE = Path(__file__).resolve().parent
CONTENT_W = A4[0] - 84.0
INK = colors.HexColor("#163648")
ACCENT = colors.HexColor("#E8F2F6")

BODY = ParagraphStyle("Body", fontName="Helvetica", fontSize=11, leading=14.5, spaceAfter=6)
BULLET = ParagraphStyle("Bullet", parent=BODY, leftIndent=14, firstLineIndent=-8, spaceAfter=4)
TITLE = ParagraphStyle("Title", parent=BODY, fontName="Helvetica-Bold", fontSize=20, leading=24, spaceAfter=10)
H2 = ParagraphStyle(
    "H2",
    parent=BODY,
    fontName="Helvetica-Bold",
    fontSize=13.5,
    leading=17,
    textColor=INK,
    spaceBefore=7,
    spaceAfter=4,
    keepWithNext=True,
)
H3 = ParagraphStyle(
    "H3",
    parent=BODY,
    fontName="Helvetica-Bold",
    fontSize=11.5,
    leading=15,
    textColor=INK,
    spaceBefore=4,
    spaceAfter=3,
    keepWithNext=True,
)
CODE_BLOCK = ParagraphStyle(
    "CodeBlock",
    fontName="Courier",
    fontSize=11,
    leading=13.5,
    backColor=colors.HexColor("#F4F6F8"),
    leftIndent=6,
    rightIndent=6,
    spaceAfter=6,
)
TABLE_CELL = ParagraphStyle("TableCell", fontName="Helvetica", fontSize=11, leading=13.5)
TABLE_HEAD = ParagraphStyle("TableHead", fontName="Helvetica-Bold", fontSize=11, leading=13.5, textColor=INK)


def inline_md(text: str) -> str:
    """Convert inline **bold**, `code`, and markdown links cleanly into ReportLab XML."""
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r"\1 (\2)", text)
    parts = re.split(r"(`[^`]+`|\*\*[^*]+\*\*)", text)
    out: list[str] = []
    for part in parts:
        if not part:
            continue
        if part.startswith("**") and part.endswith("**") and len(part) > 4:
            out.append(f"<b>{escape(part[2:-2])}</b>")
        elif part.startswith("`") and part.endswith("`") and len(part) > 2:
            out.append(f"<font name='Courier'>{escape(part[1:-1])}</font>")
        else:
            out.append(escape(part))
    return "".join(out)


def make_table(lines: list[str]) -> Table:
    rows: list[list[Paragraph]] = []
    for line in lines:
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if all(re.fullmatch(r":?-{2,}:?", cell.strip()) for cell in cells):
            continue
        style = TABLE_HEAD if not rows else TABLE_CELL
        rows.append([Paragraph(inline_md(cell), style) for cell in cells])
    ncols = max(len(r) for r in rows)
    for r in rows:
        while len(r) < ncols:
            r.append(Paragraph("", TABLE_CELL))

    if ncols == 2:
        col_widths = [CONTENT_W * 0.36, CONTENT_W * 0.64]
    elif ncols == 3:
        col_widths = [CONTENT_W * 0.28, CONTENT_W * 0.22, CONTENT_W * 0.50]
    elif ncols == 4:
        col_widths = [CONTENT_W * 0.20, CONTENT_W * 0.16, CONTENT_W * 0.32, CONTENT_W * 0.32]
    elif ncols == 5:
        col_widths = [CONTENT_W * 0.26, CONTENT_W * 0.13, CONTENT_W * 0.17, CONTENT_W * 0.22, CONTENT_W * 0.22]
    elif ncols >= 6:
        w_first = CONTENT_W * 0.25
        w_rest = (CONTENT_W - w_first) / (ncols - 1)
        col_widths = [w_first, *([w_rest] * (ncols - 1))]
    else:
        col_widths = [CONTENT_W / ncols] * ncols

    table = Table(rows, colWidths=col_widths, repeatRows=1, hAlign="LEFT")
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), ACCENT),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LINEBELOW", (0, 0), (-1, -1), 0.4, colors.lightgrey),
            ]
        )
    )
    return table


def parse_blocks(source: str) -> list:
    story: list = []
    lines = source.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            i += 1
            continue

        # Fenced code block
        if stripped.startswith("```"):
            i += 1
            code_lines: list[str] = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            i += 1
            story.append(Preformatted("\n".join(code_lines), CODE_BLOCK))
            continue

        # Image embed ![alt](path)
        img_m = re.fullmatch(r"!\[([^\]]*)\]\(([^)]+)\)", stripped)
        if img_m:
            img_path = (HERE / img_m.group(2)).resolve()
            if img_path.exists():
                from PIL import Image as PilImage

                with PilImage.open(img_path) as pim:
                    iw, ih = pim.size
                scale = min(1.0, CONTENT_W / iw)
                rw, rh = iw * scale, ih * scale
                if rh > 260:
                    rw *= 260 / rh
                    rh = 260
                story.append(Image(str(img_path), width=rw, height=rh))
                story.append(Spacer(1, 6))
            i += 1
            continue

        # Markdown table
        if stripped.startswith("|"):
            tbl_lines: list[str] = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                tbl_lines.append(lines[i])
                i += 1
            story.extend([make_table(tbl_lines), Spacer(1, 6)])
            continue

        # Headings
        if stripped.startswith("# "):
            story.append(Paragraph(inline_md(stripped[2:].strip()), TITLE))
            i += 1
            continue
        if stripped.startswith("## "):
            story.append(Paragraph(inline_md(stripped[3:].strip()), H2))
            i += 1
            continue
        if stripped.startswith("### "):
            story.append(Paragraph(inline_md(stripped[4:].strip()), H3))
            i += 1
            continue

        # Bullet / numbered list items
        if re.match(r"^(?:[-*]|\d+\.)\s+", stripped):
            while i < len(lines) and re.match(r"^(?:[-*]|\d+\.)\s+", lines[i].strip()):
                item_text = lines[i].strip()
                item_lines = [re.sub(r"^(?:[-*]|\d+\.)\s+", "", item_text)]
                i += 1
                while i < len(lines) and lines[i].strip() and not re.match(r"^(?:[-*]|\d+\.)\s+|^[#|`!]", lines[i].strip()):
                    item_lines.append(lines[i].strip())
                    i += 1
                story.append(Paragraph(f"&bull; {inline_md(' '.join(item_lines))}", BULLET))
            continue

        # Plain paragraph
        para_lines: list[str] = [stripped]
        i += 1
        while i < len(lines) and lines[i].strip() and not re.match(r"^(?:[-*]|\d+\.)\s+|^[#|`!]", lines[i].strip()):
            para_lines.append(lines[i].strip())
            i += 1
        story.append(Paragraph(inline_md(" ".join(para_lines)), BODY))
    return story


def build(stem: str) -> None:
    md_path = HERE / f"{stem}.md"
    source = md_path.read_text(encoding="utf-8")
    story = parse_blocks(source)
    path = HERE / f"{stem}.pdf"
    first_heading = next((ln[2:].strip() for ln in source.splitlines() if ln.startswith("# ")), stem)
    doc = SimpleDocTemplate(
        str(path),
        pagesize=A4,
        leftMargin=42,
        rightMargin=42,
        topMargin=42,
        bottomMargin=42,
        title=first_heading,
    )
    doc.build(story)
    with pdfplumber.open(path) as pdf:
        if not 1 <= len(pdf.pages) <= 5:
            raise ValueError(f"{path.name}: {len(pdf.pages)} pages (must be 1..5)")
        for number, page in enumerate(pdf.pages, 1):
            if abs(page.width - A4[0]) > 0.5 or abs(page.height - A4[1]) > 0.5:
                raise ValueError(f"{path.name} page {number}: expected A4, got {page.width}x{page.height}")
            if not page.chars or min(char["size"] for char in page.chars) < 10.99:
                min_sz = min((char["size"] for char in page.chars), default=0.0)
                raise ValueError(f"{path.name} page {number}: blank or below 11 pt (min={min_sz:.2f})")
        min_overall = min(min(c["size"] for c in p.chars) for p in pdf.pages)
        print(f"{path.name}: {len(pdf.pages)} A4 pages, min font={min_overall:.2f} pt (>= 11 pt OK)")


if __name__ == "__main__":
    for name in ("proposal", "evaluation_report", "supplementary_index"):
        build(name)
