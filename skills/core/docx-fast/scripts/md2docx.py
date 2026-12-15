#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fast Markdown -> styled DOCX for Chinese business / security reports.

One command turns a compact Markdown file into a print-ready DOCX with the
department house style: A4, Songti body, 1.3 line spacing, 2-char indent,
blue heading hierarchy, cover page, TOC placeholders, headers/footers,
repeatable table headers, callouts, code blocks and figure captions.

The point is speed: the authoring model writes 5-15 KB of Markdown instead of
20-50 KB of python-docx code, and no per-task npm/Node install is required.

Usage:
    python md2docx.py report.md -o report.docx
    python md2docx.py report.md -o report.docx --json
    python md2docx.py report.md -o report.docx --no-toc --no-cover
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor
from PIL import Image

# ---------------------------------------------------------------- palette
PRIMARY = RGBColor(0x1F, 0x3B, 0x63)
MID = RGBColor(0x2E, 0x5C, 0x8A)
DARK = RGBColor(0x26, 0x26, 0x26)
GRAY = RGBColor(0x59, 0x59, 0x59)
RED = RGBColor(0xC0, 0x00, 0x00)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)

HEX_PRIMARY = "1F3B63"
HEX_ZEBRA = "F2F5F9"
HEX_CALLOUT = "EAF2FB"
HEX_CODE = "F5F5F5"
HEX_BORDER = "BFBFBF"

BODY_FONT = "宋体"
HEAD_FONT = "微软雅黑"
MONO_FONT = "Consolas"
BODY_SIZE = 10.5

TEXT_WIDTH_CM = 15.6
PAGE_MARGINS_CM = (2.4, 2.2, 2.6, 2.6)  # top, bottom, left, right


# ---------------------------------------------------------------- low level
def set_font(run, name=BODY_FONT, size=BODY_SIZE, bold=False,
             color=DARK, italic=False):
    run.font.name = name
    rPr = run._element.get_or_add_rPr()
    rFonts = rPr.find(qn("w:rFonts"))
    if rFonts is None:
        rFonts = OxmlElement("w:rFonts")
        rPr.insert(0, rFonts)
    rFonts.set(qn("w:ascii"), name)
    rFonts.set(qn("w:hAnsi"), name)
    rFonts.set(qn("w:eastAsia"), name)
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.italic = italic
    if color is not None:
        run.font.color.rgb = color


def keep_xml_space(run):
    t = run._r.find(qn("w:t"))
    if t is not None:
        t.set(qn("xml:space"), "preserve")


def add_bottom_border(paragraph, color=HEX_PRIMARY, sz=8, space=3):
    pPr = paragraph._p.get_or_add_pPr()
    pBdr = OxmlElement("w:pBdr")
    bottom = OxmlElement("w:bottom")
    bottom.set(qn("w:val"), "single")
    bottom.set(qn("w:sz"), str(sz))
    bottom.set(qn("w:space"), str(space))
    bottom.set(qn("w:color"), color)
    pBdr.append(bottom)
    pPr.insert_element_before(
        pBdr, "w:shd", "w:tabs", "w:suppressAutoHyphens", "w:kinsoku",
        "w:wordWrap", "w:overflowPunct", "w:topLinePunct", "w:autoSpaceDE",
        "w:autoSpaceDN", "w:bidi", "w:adjustRightInd", "w:snapToGrid",
        "w:spacing", "w:ind", "w:contextualSpacing", "w:mirrorIndents",
        "w:suppressOverlap", "w:jc", "w:textDirection", "w:textAlignment",
        "w:textboxTightWrap", "w:outlineLvl", "w:divId", "w:cnfStyle",
        "w:rPr", "w:sectPr", "w:pPrChange",
    )


def set_first_line_chars(paragraph, chars=200, fallback_twips=420):
    pPr = paragraph._p.get_or_add_pPr()
    ind = pPr.find(qn("w:ind"))
    if ind is None:
        ind = OxmlElement("w:ind")
        pPr.append(ind)
    ind.set(qn("w:firstLine"), str(fallback_twips))
    ind.set(qn("w:firstLineChars"), str(chars))


TC_AFTER_SHD = ("w:noWrap", "w:tcMar", "w:textDirection", "w:tcFitText",
                "w:vAlign", "w:hideMark", "w:headers", "w:cellIns",
                "w:cellDel", "w:cellMerge", "w:tcPrChange")
TBL_AFTER_BORDERS = ("w:shd", "w:tblLayout", "w:tblCellMar", "w:tblLook",
                     "w:tblCaption", "w:tblDescription", "w:tblPrChange")


def shade_cell(cell, fill):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    tcPr.insert_element_before(shd, *TC_AFTER_SHD)


def cell_margins(cell, top=60, bottom=60, left=90, right=90):
    tcPr = cell._tc.get_or_add_tcPr()
    mar = OxmlElement("w:tcMar")
    for key, val in (("top", top), ("left", left),
                     ("bottom", bottom), ("right", right)):
        el = OxmlElement(f"w:{key}")
        el.set(qn("w:w"), str(val))
        el.set(qn("w:type"), "dxa")
        mar.append(el)
    tcPr.insert_element_before(
        mar, "w:textDirection", "w:tcFitText", "w:vAlign", "w:hideMark",
        "w:headers", "w:cellIns", "w:cellDel", "w:cellMerge", "w:tcPrChange",
    )


def table_borders(table, color=HEX_BORDER, sz=4):
    tblPr = table._tbl.tblPr
    borders = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), str(sz))
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), color)
        borders.append(el)
    tblPr.insert_element_before(borders, *TBL_AFTER_BORDERS)


def table_fixed_width(table, widths_cm):
    tblPr = table._tbl.tblPr
    layout = OxmlElement("w:tblLayout")
    layout.set(qn("w:type"), "fixed")
    tblPr.insert_element_before(
        layout, "w:tblCellMar", "w:tblLook", "w:tblCaption",
        "w:tblDescription", "w:tblPrChange",
    )
    tblW = OxmlElement("w:tblW")
    tblW.set(qn("w:type"), "dxa")
    tblW.set(qn("w:w"), str(int(sum(widths_cm) * 567)))
    tblPr.insert_element_before(
        tblW, "w:jc", "w:tblCellSpacing", "w:tblInd", "w:tblBorders",
        "w:shd", "w:tblLayout", "w:tblCellMar", "w:tblLook",
        "w:tblCaption", "w:tblDescription", "w:tblPrChange",
    )
    for i, width in enumerate(widths_cm):
        table.columns[i].width = Cm(width)
        for cell in table.columns[i].cells:
            cell.width = Cm(width)


def row_props(row, header=False, cant_split=True):
    trPr = row._tr.get_or_add_trPr()
    if cant_split:
        cant = OxmlElement("w:cantSplit")
        cant.set(qn("w:val"), "true")
        trPr.append(cant)
    if header:
        th = OxmlElement("w:tblHeader")
        th.set(qn("w:val"), "true")
        trPr.append(th)


def add_field(paragraph, instr, placeholder="1", size=8, color=GRAY):
    """Insert a Word field as five sibling runs (begin/instr/separate/text/end)."""
    r1 = paragraph.add_run()
    fc = OxmlElement("w:fldChar")
    fc.set(qn("w:fldCharType"), "begin")
    r1._r.append(fc)

    r2 = paragraph.add_run()
    it = OxmlElement("w:instrText")
    it.set(qn("xml:space"), "preserve")
    it.text = f" {instr} "
    r2._r.append(it)

    r3 = paragraph.add_run()
    fc = OxmlElement("w:fldChar")
    fc.set(qn("w:fldCharType"), "separate")
    r3._r.append(fc)

    r4 = paragraph.add_run(placeholder)

    r5 = paragraph.add_run()
    fc = OxmlElement("w:fldChar")
    fc.set(qn("w:fldCharType"), "end")
    r5._r.append(fc)

    for run in (r1, r2, r3, r4, r5):
        set_font(run, BODY_FONT, size, color=color)


def set_pg_num_type(section, fmt="decimal", start=1):
    sectPr = section._sectPr
    for old in sectPr.findall(qn("w:pgNumType")):
        sectPr.remove(old)
    pg = OxmlElement("w:pgNumType")
    pg.set(qn("w:fmt"), fmt)
    pg.set(qn("w:start"), str(start))
    cols = sectPr.find(qn("w:cols"))
    if cols is not None:
        cols.addprevious(pg)
    else:
        sectPr.append(pg)


def page_setup(section):
    section.page_width = Cm(21.0)
    section.page_height = Cm(29.7)
    top, bottom, left, right = PAGE_MARGINS_CM
    section.top_margin = Cm(top)
    section.bottom_margin = Cm(bottom)
    section.left_margin = Cm(left)
    section.right_margin = Cm(right)
    section.header_distance = Cm(1.2)
    section.footer_distance = Cm(1.2)


# ---------------------------------------------------------------- inline text
INLINE_RE = re.compile(r"(\*\*.+?\*\*|__.+?__|`.+?`|\*[^*\n]+?\*)")


def add_inline_runs(paragraph, text, font=BODY_FONT, size=BODY_SIZE,
                    color=DARK, bold=False):
    text = text.replace("\\n", "\n")
    for part in INLINE_RE.split(text):
        if not part:
            continue
        if (part.startswith("**") and part.endswith("**")) or \
           (part.startswith("__") and part.endswith("__")):
            run = paragraph.add_run(part[2:-2])
            set_font(run, font, size, bold=True, color=color)
        elif part.startswith("`") and part.endswith("`"):
            run = paragraph.add_run(part[1:-1])
            set_font(run, MONO_FONT, max(size - 1.0, 7.0), bold=bold, color=color)
        elif part.startswith("*") and part.endswith("*") and len(part) > 2:
            run = paragraph.add_run(part[1:-1])
            set_font(run, font, size, bold=bold, color=color, italic=True)
        else:
            run = paragraph.add_run(part)
            set_font(run, font, size, bold=bold, color=color)
        keep_xml_space(run)


# ---------------------------------------------------------------- markdown parse
def parse_front_matter(text):
    meta = {}
    if not text.startswith("---"):
        return meta, text
    lines = text.splitlines()
    end = None
    for i in range(1, len(lines)):
        if lines[i].strip() in ("---", "..."):
            end = i
            break
    if end is None:
        return meta, text
    meta_lines = lines[1:end]
    key = None
    for raw in meta_lines:
        if not raw.strip():
            continue
        if raw.lstrip().startswith("- ") and key == "meta":
            item = raw.lstrip()[2:]
            if ":" in item:
                k, v = item.split(":", 1)
                meta.setdefault("_meta_items", []).append(
                    (k.strip(), v.strip().strip('"')))
            continue
        if ":" in raw and not raw.startswith(" "):
            key, val = raw.split(":", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key == "meta":
                meta["_meta_items"] = []
            else:
                meta[key] = val
    return meta, "\n".join(lines[end + 1:])


def as_bool(value, default=False):
    if value is None:
        return default
    return str(value).strip().lower() in ("1", "true", "yes", "on", "是")


def is_table_sep(line):
    s = line.strip()
    if "|" not in s:
        return False
    cells = split_row(s)
    return bool(cells) and all(re.fullmatch(r":?-{2,}:?", c.strip()) for c in cells)


def split_row(line):
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    return [c.strip() for c in s.split("|")]


def smart_join(parts):
    out = ""
    for part in parts:
        if not out:
            out = part
            continue
        if re.search(r"[\u4e00-\u9fff]$", out) and re.match(r"[\u4e00-\u9fff]", part):
            out += part
        else:
            out += " " + part
    return out


def parse_blocks(body):
    lines = body.splitlines()
    blocks = []
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        if not line.strip():
            i += 1
            continue

        # fenced code
        m = re.match(r"^\s*```(\w*)\s*$", line)
        if m:
            lang = m.group(1)
            code = []
            i += 1
            while i < n and not re.match(r"^\s*```\s*$", lines[i]):
                code.append(lines[i])
                i += 1
            i += 1
            blocks.append(("code", lang, "\n".join(code)))
            continue

        # page break
        if re.match(r"^\s*<!--\s*pagebreak\s*-->\s*$", line, re.I):
            blocks.append(("pagebreak",))
            i += 1
            continue

        # heading
        m = re.match(r"^(#{1,4})\s+(.*)$", line)
        if m:
            blocks.append(("heading", len(m.group(1)), m.group(2).strip()))
            i += 1
            continue

        # horizontal rule
        if re.match(r"^\s*(---+|\*\*\*+)\s*$", line):
            blocks.append(("hr",))
            i += 1
            continue

        # image
        m = re.match(r"^\s*!\[([^\]]*)\]\(([^)]+)\)\s*(?:\{([^}]*)\})?\s*$", line)
        if m:
            blocks.append(("image", m.group(1).strip(), m.group(2).strip(),
                           (m.group(3) or "").strip()))
            i += 1
            continue

        # blockquote / callout
        if line.lstrip().startswith(">"):
            quote = []
            while i < n and lines[i].lstrip().startswith(">"):
                quote.append(re.sub(r"^\s*>\s?", "", lines[i]).rstrip())
                i += 1
            blocks.append(("quote", "\n".join(quote)))
            continue

        # table
        if "|" in line and i + 1 < n and is_table_sep(lines[i + 1]):
            headers = split_row(line)
            sep = split_row(lines[i + 1])
            weights = []
            for cell in sep:
                cell = cell.strip().strip(":")
                weights.append(max(len(cell), 3))
            rows = []
            i += 2
            while i < n and lines[i].strip() and "|" in lines[i]:
                rows.append(split_row(lines[i]))
                i += 1
            blocks.append(("table", headers, rows, weights))
            continue

        # bullets
        m = re.match(r"^(\s*)[-*+]\s+(.*)$", line)
        if m:
            items = []
            while i < n:
                m2 = re.match(r"^(\s*)[-*+]\s+(.*)$", lines[i])
                if not m2:
                    break
                indent = len(m2.group(1).expandtabs(2))
                items.append((2 if indent >= 2 else 1, m2.group(2).strip()))
                i += 1
            blocks.append(("bullets", items))
            continue

        # ordered list
        m = re.match(r"^(\s*)\d+[.)]\s+(.*)$", line)
        if m:
            items = []
            while i < n:
                m2 = re.match(r"^(\s*)\d+[.)]\s+(.*)$", lines[i])
                if not m2:
                    break
                items.append(m2.group(2).strip())
                i += 1
            blocks.append(("ordered", items))
            continue

        # paragraph
        para = [line.strip()]
        i += 1
        while i < n and lines[i].strip():
            nxt = lines[i]
            if (re.match(r"^(#{1,4})\s+", nxt) or nxt.lstrip().startswith("```")
                    or nxt.lstrip().startswith(">") or nxt.lstrip().startswith("![")
                    or re.match(r"^\s*<!--\s*pagebreak", nxt, re.I)
                    or re.match(r"^\s*(---+|\*\*\*+)\s*$", nxt)
                    or re.match(r"^(\s*)[-*+]\s+", nxt)
                    or re.match(r"^(\s*)\d+[.)]\s+", nxt)
                    or ("|" in nxt and i + 1 < n and is_table_sep(lines[i + 1]))):
                break
            para.append(nxt.strip())
            i += 1
        blocks.append(("paragraph", smart_join(para)))
    return blocks


# ---------------------------------------------------------------- docx builders
def add_body_paragraph(doc, text, indent=True, bold=False, size=BODY_SIZE):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    pf = p.paragraph_format
    pf.line_spacing = 1.3
    pf.space_before = Pt(0)
    pf.space_after = Pt(4)
    if indent:
        set_first_line_chars(p)
    add_inline_runs(p, text, size=size, bold=bold)
    return p


def add_heading(doc, text, level):
    p = doc.add_paragraph(style=f"Heading {level}")
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    pf = p.paragraph_format
    pf.keep_with_next = True
    if level == 1:
        pf.space_before = Pt(12)
        pf.space_after = Pt(5)
        run = p.add_run(text)
        set_font(run, HEAD_FONT, 15, bold=True, color=PRIMARY)
        add_bottom_border(p, HEX_PRIMARY, 8, 3)
    elif level == 2:
        pf.space_before = Pt(8)
        pf.space_after = Pt(3)
        run = p.add_run(text)
        set_font(run, HEAD_FONT, 11.5, bold=True, color=MID)
    else:
        pf.space_before = Pt(6)
        pf.space_after = Pt(2)
        run = p.add_run(text)
        set_font(run, HEAD_FONT, 10.5, bold=True, color=DARK)
    return p


def add_bullet(doc, text, level=1):
    style = "List Bullet 2" if level >= 2 else "List Bullet"
    try:
        p = doc.add_paragraph(style=style)
    except KeyError:
        p = doc.add_paragraph()
        text = ("    • " if level >= 2 else "• ") + text
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    pf = p.paragraph_format
    pf.line_spacing = 1.3
    pf.space_after = Pt(3)
    if level >= 2:
        pf.left_indent = Cm(1.5)
    add_inline_runs(p, text)
    return p


def add_ordered_item(doc, number, text):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    pf = p.paragraph_format
    pf.line_spacing = 1.3
    pf.space_after = Pt(3)
    pf.left_indent = Cm(0.74)
    pf.first_line_indent = Cm(-0.4)
    add_inline_runs(p, f"{number}. {text}")
    return p


def add_table(doc, headers, rows, weights):
    ncols = len(headers)
    if ncols == 0:
        return
    for row in rows:
        while len(row) < ncols:
            row.append("")
    # widths: dash weights when they differ, otherwise text length
    if len(set(weights)) > 1:
        wts = [max(w, 3) for w in weights]
    else:
        lengths = []
        for c in range(ncols):
            vals = [headers[c]] + [r[c] for r in rows]
            lengths.append(max(sum(2 if ord(ch) > 127 else 1 for ch in v) for v in vals))
        wts = [max(v, 6) for v in lengths]
    total = sum(wts)
    widths = [max(2.2, TEXT_WIDTH_CM * w / total) for w in wts]
    scale = TEXT_WIDTH_CM / sum(widths)
    widths = [w * scale for w in widths]

    table = doc.add_table(rows=1 + len(rows), cols=ncols)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    table.style = "Table Grid"
    table_borders(table)
    table_fixed_width(table, widths)

    header_row = table.rows[0]
    row_props(header_row, header=True, cant_split=True)
    for i, text in enumerate(headers):
        cell = header_row.cells[i]
        cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        cell_margins(cell)
        shade_cell(cell, HEX_PRIMARY)
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.line_spacing = 1.15
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.keep_with_next = True
        add_inline_runs(p, text, size=9, bold=True, color=WHITE)

    for r_idx, row in enumerate(rows):
        tr = table.rows[r_idx + 1]
        row_props(tr, cant_split=True)
        for c_idx, text in enumerate(row):
            cell = tr.cells[c_idx]
            cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            cell_margins(cell)
            if r_idx % 2 == 1:
                shade_cell(cell, HEX_ZEBRA)
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.line_spacing = 1.15
            p.paragraph_format.space_after = Pt(0)
            add_inline_runs(p, text, size=9)

    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_after = Pt(0)
    spacer.paragraph_format.line_spacing = 1.0
    run = spacer.add_run("")
    set_font(run, BODY_FONT, 2)
    return table


def add_callout(doc, text):
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return
    title = None
    body = lines
    m = re.match(r"^\*\*(.+?)\*\*\s*[:：]?\s*(.*)$", lines[0])
    if m:
        title = m.group(1).strip()
        body = ([m.group(2)] if m.group(2).strip() else []) + lines[1:]
    elif len(lines[0]) <= 30 and lines[0].rstrip().endswith(("：", ":")):
        title = lines[0].rstrip("：:")
        body = lines[1:]

    table = doc.add_table(rows=1, cols=1)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    row_props(table.rows[0], cant_split=True)
    cell = table.rows[0].cells[0]
    cell.width = Cm(TEXT_WIDTH_CM)
    shade_cell(cell, HEX_CALLOUT)
    cell_margins(cell, 110, 110, 150, 150)
    tcPr = cell._tc.get_or_add_tcPr()
    borders = OxmlElement("w:tcBorders")
    for edge, sz in (("top", "4"), ("left", "18"),
                     ("bottom", "4"), ("right", "4")):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), sz)
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), HEX_PRIMARY)
        borders.append(el)
    tcPr.insert_element_before(borders, *TC_AFTER_SHD)

    first = True
    if title:
        p = cell.paragraphs[0]
        first = False
        p.paragraph_format.space_after = Pt(2)
        add_inline_runs(p, title, font=HEAD_FONT, size=10.5, bold=True, color=PRIMARY)
    for line in body:
        p = cell.paragraphs[0] if first else cell.add_paragraph()
        first = False
        p.paragraph_format.line_spacing = 1.35
        p.paragraph_format.space_after = Pt(0)
        add_inline_runs(p, line)

    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_after = Pt(0)
    spacer.paragraph_format.line_spacing = 1.0
    set_font(spacer.add_run(""), BODY_FONT, 2)


def add_code_block(doc, code):
    table = doc.add_table(rows=1, cols=1)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    row_props(table.rows[0], cant_split=True)
    cell = table.rows[0].cells[0]
    cell.width = Cm(TEXT_WIDTH_CM)
    shade_cell(cell, HEX_CODE)
    cell_margins(cell, 100, 100, 150, 150)
    tcPr = cell._tc.get_or_add_tcPr()
    borders = OxmlElement("w:tcBorders")
    for edge in ("top", "left", "bottom", "right"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), "4")
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), "D0D0D0")
        borders.append(el)
    tcPr.insert_element_before(
        borders, "w:shd", *TC_AFTER_SHD)

    for idx, line in enumerate(code.splitlines()):
        p = cell.paragraphs[0] if idx == 0 else cell.add_paragraph()
        p.paragraph_format.line_spacing = 1.1
        p.paragraph_format.space_after = Pt(0)
        run = p.add_run(line if line else " ")
        set_font(run, MONO_FONT, 8.2, color=RGBColor(0x33, 0x33, 0x33))
        keep_xml_space(run)

    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_after = Pt(0)
    spacer.paragraph_format.line_spacing = 1.0
    set_font(spacer.add_run(""), BODY_FONT, 2)


def add_image(doc, md_path, alt, target, options, fig_no):
    raw = target
    if raw.startswith("<") and raw.endswith(">"):
        raw = raw[1:-1]
    img_path = Path(raw)
    if not img_path.is_absolute():
        img_path = (md_path.parent / img_path).resolve()
    if not img_path.exists():
        add_body_paragraph(doc, f"[图片缺失：{target}]", indent=False)
        return fig_no

    width_cm = None
    m = re.search(r"width\s*=\s*([\d.]+)\s*(cm|px|%)?", options or "")
    if m:
        val = float(m.group(1))
        unit = m.group(2) or "cm"
        if unit == "px":
            width_cm = val / 96 * 2.54
        elif unit == "%":
            width_cm = TEXT_WIDTH_CM * val / 100
        else:
            width_cm = val

    with Image.open(img_path) as im:
        px_w, px_h = im.size
    natural_cm = px_w / 96 * 2.54
    if width_cm is None:
        width_cm = min(TEXT_WIDTH_CM, natural_cm)
    width_cm = min(width_cm, TEXT_WIDTH_CM)
    height_cm = width_cm * px_h / px_w
    if height_cm > 20.0:
        width_cm *= 20.0 / height_cm

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(4)
    p.paragraph_format.space_after = Pt(2)
    p.paragraph_format.keep_with_next = True
    p.add_run().add_picture(str(img_path), width=Cm(width_cm))

    cap = doc.add_paragraph()
    cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    cap.paragraph_format.space_after = Pt(6)
    r = cap.add_run(f"图 {fig_no}：{alt}" if alt else f"图 {fig_no}")
    set_font(r, BODY_FONT, 9, color=GRAY)
    return fig_no + 1


def add_hr(doc):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(6)
    add_bottom_border(p, HEX_PRIMARY, 8, 1)


# ---------------------------------------------------------------- cover / toc
def build_cover(doc, meta):
    title = meta.get("title", "")
    subtitle = meta.get("subtitle", "")
    tagline = meta.get("tagline", "")
    label = meta.get("doc_label", "分析报告 · REPORT")
    meta_items = meta.get("_meta_items") or []
    classification = meta.get("classification", "")
    note = meta.get("classification_note", "")

    top = doc.add_table(rows=1, cols=1)
    top.alignment = WD_TABLE_ALIGNMENT.CENTER
    top.autofit = False
    cell = top.rows[0].cells[0]
    cell.width = Cm(15.8)
    shade_cell(cell, HEX_PRIMARY)
    cell_margins(cell, 80, 80, 160, 160)
    p = cell.paragraphs[0]
    p.paragraph_format.space_after = Pt(0)
    r = p.add_run(label)
    set_font(r, HEAD_FONT, 9, bold=True, color=WHITE)

    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_before = Pt(90)
    spacer.paragraph_format.space_after = Pt(0)

    title_size = 26 if len(title) <= 18 else 22
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(0)
    r = p.add_run(title)
    set_font(r, HEAD_FONT, title_size, bold=True, color=PRIMARY)

    if subtitle:
        p = doc.add_paragraph()
        p.paragraph_format.space_before = Pt(2)
        p.paragraph_format.space_after = Pt(4)
        r = p.add_run(subtitle)
        set_font(r, HEAD_FONT, 22 if len(subtitle) <= 18 else 16, bold=True, color=DARK)

    if tagline:
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(10)
        r = p.add_run(tagline)
        set_font(r, HEAD_FONT, 11, color=GRAY)

    add_hr(doc)

    for key, val in meta_items:
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(3)
        r = p.add_run(f"{key}：")
        set_font(r, BODY_FONT, 10.5, bold=True, color=DARK)
        r = p.add_run(val)
        set_font(r, BODY_FONT, 10.5, color=DARK)

    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_before = Pt(110)
    spacer.paragraph_format.space_after = Pt(0)

    if classification:
        p = doc.add_paragraph()
        r = p.add_run(f"密级：{classification}")
        set_font(r, BODY_FONT, 9, bold=True, color=RED)
    if note:
        p = doc.add_paragraph()
        r = p.add_run(note)
        set_font(r, BODY_FONT, 8.5, color=GRAY)


def add_toc(doc, meta):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(12)
    r = p.add_run("目  录")
    set_font(r, HEAD_FONT, 16, bold=True, color=PRIMARY)

    # The field must span paragraphs: separate in one paragraph, end in another.
    # The official add_toc_placeholders.py replaces everything between them.
    p1 = doc.add_paragraph()
    p1.paragraph_format.space_after = Pt(6)
    r1 = p1.add_run()
    fc = OxmlElement("w:fldChar")
    fc.set(qn("w:fldCharType"), "begin")
    r1._r.append(fc)

    r2 = p1.add_run()
    it = OxmlElement("w:instrText")
    it.set(qn("xml:space"), "preserve")
    it.text = ' TOC \\o "1-3" \\h \\z \\u '
    r2._r.append(it)

    r3 = p1.add_run()
    fc = OxmlElement("w:fldChar")
    fc.set(qn("w:fldCharType"), "separate")
    r3._r.append(fc)

    p2 = doc.add_paragraph()
    r4 = p2.add_run("（目录将在打开文档后自动更新）")
    set_font(r4, BODY_FONT, 9, color=GRAY)

    p3 = doc.add_paragraph()
    r5 = p3.add_run()
    fc = OxmlElement("w:fldChar")
    fc.set(qn("w:fldCharType"), "end")
    r5._r.append(fc)

    hint = doc.add_paragraph()
    hint.alignment = WD_ALIGN_PARAGRAPH.LEFT
    hint.paragraph_format.space_after = Pt(2)
    r = hint.add_run("提示：如页码未刷新，请右键点击目录 → “更新域” → “更新整个目录”。")
    set_font(r, BODY_FONT, 8.5, italic=True, color=GRAY)


def setup_header_footer(section, header_text, roman=False):
    section.header.is_linked_to_previous = False
    section.footer.is_linked_to_previous = False

    hp = section.header.paragraphs[0]
    hp.text = ""
    hp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    if header_text:
        r = hp.add_run(header_text)
        set_font(r, BODY_FONT, 8, color=GRAY)
        add_bottom_border(hp, HEX_BORDER, 4, 1)

    fp = section.footer.paragraphs[0]
    fp.text = ""
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = fp.add_run("第 ")
    set_font(r, BODY_FONT, 8, color=GRAY)
    add_field(fp, "PAGE \\* ROMAN \\* MERGEFORMAT" if roman else
              "PAGE \\* arabic \\* MERGEFORMAT", "1", 8)
    r = fp.add_run(" 页 / 共 ")
    set_font(r, BODY_FONT, 8, color=GRAY)
    add_field(fp, ("SECTIONPAGES \\* ROMAN \\* MERGEFORMAT" if roman else
                   "SECTIONPAGES \\* arabic \\* MERGEFORMAT"), "1", 8)
    r = fp.add_run(" 页")
    set_font(r, BODY_FONT, 8, color=GRAY)


# ---------------------------------------------------------------- main
def build(md_path, out_path, meta, body, cover, toc, header_text):
    doc = Document()

    # Normal style
    normal = doc.styles["Normal"]
    normal.font.name = BODY_FONT
    normal.font.size = Pt(BODY_SIZE)
    normal_rPr = normal.element.get_or_add_rPr()
    normal_rFonts = normal_rPr.find(qn("w:rFonts"))
    if normal_rFonts is None:
        normal_rFonts = OxmlElement("w:rFonts")
        normal_rPr.insert(0, normal_rFonts)
    normal_rFonts.set(qn("w:eastAsia"), BODY_FONT)
    normal.paragraph_format.line_spacing = 1.3
    normal.paragraph_format.space_after = Pt(4)

    for level, size in ((1, 15), (2, 11.5), (3, 10.5)):
        try:
            st = doc.styles[f"Heading {level}"]
            st.font.name = HEAD_FONT
            st.font.size = Pt(size)
            st.font.bold = True
            st.font.color.rgb = PRIMARY if level == 1 else (MID if level == 2 else DARK)
            st_rPr = st.element.get_or_add_rPr()
            st_rFonts = st_rPr.find(qn("w:rFonts"))
            if st_rFonts is None:
                st_rFonts = OxmlElement("w:rFonts")
                st_rPr.insert(0, st_rFonts)
            st_rFonts.set(qn("w:eastAsia"), HEAD_FONT)
            st.paragraph_format.keep_with_next = True
        except KeyError:
            pass

    first = doc.sections[0]
    page_setup(first)
    if cover:
        build_cover(doc, meta)
        current = doc.add_section(WD_SECTION.NEW_PAGE)
        page_setup(current)
    else:
        current = first

    # TOC section (Roman numerals), if requested
    if toc:
        set_pg_num_type(current, "lowerRoman", 1)
        setup_header_footer(current, header_text, roman=True)
        add_toc(doc, meta)
        current = doc.add_section(WD_SECTION.NEW_PAGE)
        page_setup(current)

    # Body section (Arabic numerals, restart at 1)
    set_pg_num_type(current, "decimal", 1)
    setup_header_footer(current, header_text, roman=False)

    fig_no = 1
    doc_blocks = parse_blocks(body)
    keep_next_kinds = {"code", "table", "quote", "image"}
    last_para = None
    for idx, block in enumerate(doc_blocks):
        kind = block[0]
        if kind == "heading":
            last_para = add_heading(doc, block[2], block[1])
        elif kind == "paragraph":
            last_para = add_body_paragraph(doc, block[1])
        elif kind == "bullets":
            last_para = None
            for level, text in block[1]:
                last_para = add_bullet(doc, text, level)
        elif kind == "ordered":
            last_para = None
            for num, text in enumerate(block[1], 1):
                last_para = add_ordered_item(doc, num, text)
        elif kind == "table":
            add_table(doc, block[1], block[2], block[3])
            last_para = None
        elif kind == "quote":
            add_callout(doc, block[1])
            last_para = None
        elif kind == "code":
            add_code_block(doc, block[2])
            last_para = None
        elif kind == "image":
            fig_no = add_image(doc, md_path, block[1], block[2],
                               block[3], fig_no)
            last_para = None
        elif kind == "pagebreak":
            doc.add_page_break()
            last_para = None
        elif kind == "hr":
            add_hr(doc)
            last_para = None

        if (last_para is not None and idx + 1 < len(doc_blocks)
                and doc_blocks[idx + 1][0] in keep_next_kinds):
            last_para.paragraph_format.keep_with_next = True

    cp = doc.core_properties
    cp.title = meta.get("title", out_path.stem)
    cp.author = meta.get("author", "亚信智能")
    cp.subject = meta.get("subject", "")
    cp.category = meta.get("classification", "")
    cp.comments = meta.get("comments", "")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(out_path))
    return doc_blocks


def find_toc_script():
    root = Path.home() / ".zcode/cli/plugins/cache/zcode-plugins-official/documents"
    if not root.exists():
        return None
    cands = list(root.glob("*/skills/docx/scripts/add_toc_placeholders.py"))
    if not cands:
        return None
    return str(max(cands, key=lambda p: p.stat().st_mtime))


def main():
    ap = argparse.ArgumentParser(description="Markdown -> styled DOCX (fast lane)")
    ap.add_argument("input", help="input .md file")
    ap.add_argument("-o", "--output", help="output .docx (default <stem>.docx)")
    ap.add_argument("--no-cover", action="store_true")
    ap.add_argument("--no-toc", action="store_true")
    ap.add_argument("--no-update-fields", action="store_true",
                    help="skip Word COM field update (TOC keeps placeholder page numbers)")
    ap.add_argument("--json", action="store_true", help="print JSON summary only")
    ap.add_argument("--quiet", action="store_true", help="print output path only")
    args = ap.parse_args()

    md_path = Path(args.input).resolve()
    if not md_path.exists():
        print(json.dumps({"error": f"not found: {md_path}"}, ensure_ascii=False))
        return 2
    text = md_path.read_text(encoding="utf-8-sig")
    meta, body = parse_front_matter(text)

    if not meta.get("title"):
        for block in parse_blocks(body):
            if block[0] == "heading" and block[1] == 1:
                meta["title"] = block[2]
                break
    if not meta.get("header"):
        meta["header"] = meta.get("title", "")

    cover = (not args.no_cover) and as_bool(meta.get("cover"), default=bool(meta.get("title")))
    h1_count = len(re.findall(r"^#\s+\S", body, re.M))
    toc = (not args.no_toc) and as_bool(meta.get("toc"), default=h1_count >= 3)

    out_path = Path(args.output).resolve() if args.output else md_path.with_suffix(".docx")
    blocks = build(md_path, out_path, meta, body, cover, toc, meta.get("header", ""))

    # Native Word mode (not compat 14) and zh-CN East Asian language, before
    # Word COM touches the file: otherwise Word opens it as "[兼容模式]".
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from word_settings import normalize as _normalize_settings

        _normalize_settings(out_path)
    except Exception:
        pass

    toc_status = "disabled"
    if toc:
        script = find_toc_script()
        if script:
            try:
                cp = subprocess.run(
                    [sys.executable, script, str(out_path), "--auto"],
                    capture_output=True, text=True, encoding="utf-8",
                    errors="replace", timeout=60,
                )
                toc_status = "ok" if cp.returncode == 0 else f"failed: {(cp.stderr or cp.stdout)[:200]}"
            except subprocess.TimeoutExpired:
                toc_status = "timeout"
        else:
            toc_status = "script-not-found"

        if toc_status == "ok" and not args.no_update_fields:
            updater = Path(__file__).with_name("update_fields.py")
            if updater.exists():
                try:
                    cp = subprocess.run(
                        [sys.executable, str(updater), str(out_path)],
                        capture_output=True, text=True, encoding="utf-8",
                        errors="replace", timeout=90,
                    )
                    if cp.returncode == 0:
                        toc_status = "ok+updated"
                except subprocess.TimeoutExpired:
                    toc_status = "ok+update-timeout"

    summary = {
        "output": str(out_path),
        "bytes": out_path.stat().st_size,
        "blocks": len(blocks),
        "tables": sum(1 for b in blocks if b[0] == "table"),
        "figures": sum(1 for b in blocks if b[0] == "image"),
        "cover": cover,
        "toc": toc_status,
        "fonts": [BODY_FONT, HEAD_FONT, MONO_FONT],
    }
    if args.json:
        print(json.dumps(summary, ensure_ascii=False))
    elif args.quiet:
        print(summary["output"])
    else:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
