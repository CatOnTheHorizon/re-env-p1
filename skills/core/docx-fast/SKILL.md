---
name: docx-fast
description: "Fast lane for routine Chinese DOCX reports: write compact Markdown (5–15 KB) and render it with the department house style in ~3 seconds, with cover, TOC, headings, tables, callouts, code blocks, images, headers and page numbers. Use this as the default for new reports, briefings, analyses, incident reports and summaries. For user-supplied template replication, tracked revisions, comments, equations, complex cover recipes (R1–R7), or editing an existing DOCX, use documents:docx instead."
---

# DOCX Fast Lane

## Why this exists

The full `documents:docx` route requires loading ~3,000 lines of reference docs and
writing a 20–50 KB python-docx/docx-js builder per report. That is the stable
source of slowness. This skill replaces the builder with a fixed renderer:

- **Write content, not code.** Markdown is 3–5× smaller than the equivalent builder.
- **No per-task install.** `python-docx` is already installed; there is no `npm install`
  and no Node startup.
- **One render path.** Generate → run `report-render-qc` once → one visual-judge pass.
- **House style is centralized.** Fonts, spacing, colors, table headers, cover and
  page numbering stay consistent across reports without re-specifying them.

Typical timings on this machine: render **3–10 s** (the extra time is the Word COM
field update that makes TOC page numbers real), QC/render **~10 s**. The remaining
time is content generation and the single visual acceptance pass.

## When to use

Use for new, routine documents with a standard layout:

- customer/analysis/incident/security reports, briefings, summaries, plans
- 3+ sections where a cover and TOC are appropriate
- documents built from text, bullet lists, pipe tables, callouts, code blocks, images

Do **not** use when:

- the user supplied a DOCX/PDF template that must be replicated exactly
- the task needs tracked changes, comments, or revision handling
- the document needs equations, complex multi-column layouts, or an R1–R7 recipe cover
- you must edit an existing DOCX in place

Route those to `documents:docx` (`routes/edit.md`, `routes/format.md`,
`references/math-formulas.md`, `references/design-system.md`).

## Quick start

```bash
SKILL_DIR="skills/docx-fast"
python "$SKILL_DIR/scripts/md2docx.py" report.md -o report.docx --json
```

Output JSON is deliberately small (path, bytes, block/table/figure counts) so it
does not bloat the main context.

Then verify once:

```bash
python "skills/report-render-qc/scripts/report_qc.py" report.docx --brief
```

If `verdict` is `pass`, hand `page_pngs` to `documents:visual-judge` once. Fix only
evidence-backed failures, re-render, and re-check only the changed pages.

## Authoring format

### Front matter (optional but recommended for reports)

```yaml
---
title: 主机 WebShell 事件分析报告
subtitle: 客户版
tagline: JSP 命令执行型 WebShell 的代码、流量与处置建议
doc_label: 样本分析报告 · SAMPLE ANALYSIS
classification: 客户专用
classification_note: 本报告仅供客户内部使用，请勿对外转发。
author: 亚信智能应急响应中心
header: 客户专用  |  WebShell 事件分析报告
toc: true
cover: true
meta:
  - 报告编号: SR-208109-AR-20261117
  - 关联工单: SR-208109
  - 客户名称: 示例客户单位
  - 涉及产品: 云主机安全 DeepSecurity
  - 编制单位: 亚信智能应急响应中心
  - 报告日期: 2026 年 11 月 17 日
---
```

`cover` defaults to true when `title` exists; `toc` defaults to true when the body
has 3+ H1 headings. Disable with `--no-cover` / `--no-toc` or `cover: false` /
`toc: false`.

### Body syntax

| Syntax | Result |
|--------|--------|
| `# 一、事件概述` | Heading 1 (blue, bottom border, in TOC) |
| `## （一）样本来源` | Heading 2 |
| `### 1. 代码结构` | Heading 3 |
| plain line / wrapped lines | Justified body, 宋体 10.5 pt, 1.3 line spacing, 2-char indent |
| `- item` / `  - sub item` | Bullet list (2 levels) |
| `1. item` | Manually numbered item (stable numbering) |
| `**bold**`, `*italic*`, `` `code` `` | Inline formatting |
| pipe table + separator | Table with blue header, zebra rows, repeat header, no row split |
| `> **标题**` + `> 内容` | Callout box (light blue, left accent bar) |
| fenced code block | Monospace shaded block, preserved indentation |
| `![图注](path.png)` | Centered image + auto-numbered caption |
| `![图注](path.png){width=12cm}` | Explicit width (`cm`, `px`, or `%`) |
| `<!-- pagebreak -->` | Page break |
| `---` on its own line | Horizontal rule |

Table column widths follow the separator dash counts when they differ; otherwise
they are estimated from cell text length. Example:

```markdown
| 项目 | 内容 | 说明 |
|:-----|:-----|:-----|
| 文件名 | virus.txt | 样本原始名称 |
```

## House style (fixed)

- A4; margins 2.4/2.2/2.6/2.6 cm; body 宋体 10.5 pt; line 1.3; justified; 2-char indent
- H1 微软雅黑 15 pt bold `#1F3B63` with bottom rule; H2 11.5 pt `#2E5C8A`; H3 10.5 pt
- Tables 9 pt, header `#1F3B63` white bold, zebra `#F2F5F9`, cell margins set
- Cover: dark blue top band, 26 pt title, metadata block, classification footer
- Cover section has no header/footer; TOC section uses Roman numerals; body restarts at 1
- Header 8 pt gray right-aligned; footer “第 X 页 / 共 Y 页”

If a report needs a different palette or an R1–R7 cover, do not fork this renderer —
use `documents:docx` with `design-system.md`.

## Rules that keep it fast

1. Do **not** load `design-system.md`, `common-rules.md`, or a scene file just to use
   this skill. The house style is already in the renderer.
2. Do **not** dump source documents, full logs, or long PDF text into the main
   context. Write findings to a file and reference key facts only.
3. Draft the whole report as one Markdown file, then render once. Avoid
   generate → inspect → regenerate loops.
4. Fix only what `report_qc.py` or `visual-judge` flags. Cosmetic preferences are
   not a reason for another render pass.
5. Keep the cover metadata to 4–6 lines; longer covers overflow.
6. **Customer-facing DOCX: strip `updateFields` after rendering.** Word prompts
   "该文档包含的域可能引用了其他文件。是否更新该文档中的这些域？" whenever
   `word/settings.xml` carries `<w:updateFields w:val="true"/>`. Cached TOC page
   numbers are already refreshed by Word COM, so run
   `python scripts/strip_update_fields.py report.docx` after `md2docx.py`.
   QC will then report `TOC_UPDATE_DISABLED` as an expected warning, not a failure.
7. **Never put internal circulation markings on a customer deliverable.** No
   "客户版", "客户专用", "密级", or "仅供客户内部使用/请勿外传" on the cover or
   header unless the user explicitly asks for them.

## Example

`examples/sample-report.md` is a complete 6-page report (cover, TOC, 3 tables,
callout, code block). Copy it as a starting point.

## TOC note

The renderer inserts TOC placeholder entries, then uses Word COM (`update_fields.py`)
to turn them into real page numbers and re-sets `updateFields` so Word/WPS refreshes
them on open. The delivered DOCX and the PDF export therefore carry accurate TOC page
numbers; no manual “更新域” is required. Use `--no-update-fields` only if Word COM is
unavailable (the placeholders then use rough page estimates).
