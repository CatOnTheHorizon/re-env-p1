# -*- coding: utf-8 -*-
"""build_docx.py — 把 SHS-详细分析报告.md 构建为 DOCX（标题/表格/图片/代码块/列表）。
用法: python build_docx.py <in.md> <out.docx> <图片基目录>
"""
import sys, os, re
from docx import Document
from docx.shared import Pt, Inches, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

def set_cjk(style_or_run, name="微软雅黑"):
    rpr = style_or_run.font.element.rPr if hasattr(style_or_run, "font") else None
    r = style_or_run._element if hasattr(style_or_run, "_element") else None

def cjk_font(run, name="微软雅黑", size=10.5, bold=None, color=None, mono=False):
    run.font.name = "Consolas" if mono else name
    run.font.size = Pt(size if not mono else 8.5)
    if bold is not None: run.font.bold = bold
    if color: run.font.color.rgb = RGBColor(*color)
    rpr = run._element.get_or_add_rPr()
    rf = rpr.find(qn("w:rFonts"))
    if rf is None:
        rf = rpr.makeelement(qn("w:rFonts"), {}); rpr.append(rf)
    rf.set(qn("w:eastAsia"), name)

def add_runs(par, text, base_size=10.5, mono=False, code_size=9):
    """处理 **bold** 与 `code` 内联标记。"""
    pos = 0
    for m in re.finditer(r"\*\*(.+?)\*\*|`([^`]+)`", text):
        if m.start() > pos:
            cjk_font(par.add_run(text[pos:m.start()]), size=base_size, mono=False)
        if m.group(1) is not None:
            cjk_font(par.add_run(m.group(1)), size=base_size, bold=True)
        else:
            cjk_font(par.add_run(m.group(2)), size=code_size, mono=True, color=(0x33, 0x33, 0x99))
        pos = m.end()
    if pos < len(text):
        cjk_font(par.add_run(text[pos:]), size=base_size, mono=mono)

def _visual_len(text):
    """CJK 字符按 2 个宽度单位计，ASCII 按 1 个；用于表格列宽估算。"""
    return sum(2 if ord(ch) > 0x2E80 else 1 for ch in text)


def _set_table_widths(doc, table, rows):
    """按内容长度比例分配列宽并固定表格布局，避免窄列把中文挤成竖排。"""
    sec = doc.sections[0]
    usable_in = (sec.page_width - sec.left_margin - sec.right_margin) / 914400.0
    ncol = len(rows[0])
    weights = []
    for j in range(ncol):
        m = max((_visual_len(str(r[j])) if j < len(r) else 0) for r in rows)
        weights.append(min(max(m, 6), 90))
    total = sum(weights) or 1
    # 四列以上的来源列需要容纳 [CAPE][Suricata] 这类组合标签
    min_in = 1.15 if ncol >= 4 else 0.55
    # 首列放宽（标签列），其余列按内容权重分配剩余宽度
    first_min = 1.80 if ncol <= 3 else 1.0
    widths = [0.0] * ncol
    widths[0] = max(first_min, usable_in * weights[0] / total)
    remaining = max(usable_in - widths[0], min_in * max(ncol - 1, 1))
    other_total = sum(weights[1:]) or 1
    for j in range(1, ncol):
        widths[j] = max(min_in, remaining * weights[j] / other_total)
    width_sum = sum(widths)
    if width_sum > usable_in and width_sum > 0:
        widths = [w * usable_in / width_sum for w in widths]
    table.autofit = False
    table.allow_autofit = False
    tblPr = table._tbl.tblPr
    layout = OxmlElement("w:tblLayout")
    layout.set(qn("w:type"), "fixed")
    tblPr.append(layout)
    for idx, col in enumerate(table.columns):
        if idx < len(widths):
            col.width = Inches(widths[idx])
    for row in table.rows:
        # 行内不跨页，避免表头/数据行被拆成孤立碎片
        trPr = row._tr.get_or_add_trPr()
        cant_split = OxmlElement("w:cantSplit")
        trPr.append(cant_split)
        for idx, cell in enumerate(row.cells):
            if idx < len(widths):
                cell.width = Inches(widths[idx])
    # 首行为重复表头
    trPr = table.rows[0]._tr.get_or_add_trPr()
    tbl_header = OxmlElement("w:tblHeader")
    tbl_header.set(qn("w:val"), "true")
    trPr.append(tbl_header)


def add_table(doc, rows):
    ncol = len(rows[0])
    t = doc.add_table(rows=len(rows), cols=ncol)
    t.style = "Table Grid"
    for i, row in enumerate(rows):
        for j, cell in enumerate(row):
            if j >= ncol: break
            c = t.cell(i, j)
            c.text = ""
            p = c.paragraphs[0]
            add_runs(p, cell.strip(), base_size=8.5, code_size=7.5)
            if i == 0:
                for r in p.runs: r.font.bold = True
    _set_table_widths(doc, t, rows)
    doc.add_paragraph()

def main():
    md_path, out_path, img_base = sys.argv[1], sys.argv[2], sys.argv[3]
    doc = Document()
    st = doc.styles["Normal"]
    st.font.name = "微软雅黑"; st.font.size = Pt(10.5)
    st.element.rPr.rFonts.set(qn("w:eastAsia"), "微软雅黑")

    lines = open(md_path, encoding="utf-8").read().splitlines()
    i, in_code, code_buf = 0, False, []
    table_buf = []
    def flush_table():
        nonlocal table_buf
        if table_buf:
            rows = [[c.strip() for c in r.strip().strip("|").split("|")] for r in table_buf]
            rows = [r for r in rows if not all(re.fullmatch(r":?-{2,}:?", c or "---") for c in r)]
            if rows: add_table(doc, rows)
            table_buf = []
    while i < len(lines):
        line = lines[i]
        if line.strip().startswith("```"):
            flush_table()
            if in_code:
                for cl in code_buf:
                    p = doc.add_paragraph(); p.paragraph_format.space_after = Pt(0)
                    cjk_font(p.add_run(cl if cl else " "), size=8.5, mono=True, color=(0x40, 0x40, 0x40))
                doc.add_paragraph()
                code_buf = []
            in_code = not in_code
            i += 1; continue
        if in_code:
            code_buf.append(line); i += 1; continue
        if line.strip().startswith("|"):
            table_buf.append(line); i += 1; continue
        flush_table()
        m_img = re.match(r"!\[([^\]]*)\]\(([^)]+)\)", line.strip())
        if m_img:
            img = os.path.join(img_base, m_img.group(2).replace("/", os.sep))
            if os.path.isfile(img):
                doc.add_picture(img, width=Inches(6.3))
                doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
            else:
                doc.add_paragraph("[缺图 %s]" % img)
            i += 1; continue
        m_h = re.match(r"^(#{1,3})\s+(.*)", line)
        if m_h:
            lvl = len(m_h.group(1))
            h = doc.add_heading("", level=lvl)
            h.paragraph_format.keep_with_next = True
            add_runs(h, m_h.group(2), base_size={1: 16, 2: 13, 3: 11.5}[lvl])
            for r in h.runs:
                r.font.color.rgb = RGBColor(0x1F, 0x3B, 0x63)
                r._element.rPr.rFonts.set(qn("w:eastAsia"), "微软雅黑")
            i += 1; continue
        if line.strip().startswith("- "):
            p = doc.add_paragraph(style="List Bullet")
            add_runs(p, line.strip()[2:]); i += 1; continue
        if line.strip().startswith("> "):
            p = doc.add_paragraph(); add_runs(p, line.strip()[2:], base_size=9)
            for r in p.runs: r.font.color.rgb = RGBColor(0x80, 0x80, 0x80)
            i += 1; continue
        if re.fullmatch(r"-{3,}", line.strip()) or not line.strip():
            i += 1; continue
        p = doc.add_paragraph(); add_runs(p, line)
        i += 1
    flush_table()
    doc.save(out_path)
    print("saved", out_path)

if __name__ == "__main__":
    main()
