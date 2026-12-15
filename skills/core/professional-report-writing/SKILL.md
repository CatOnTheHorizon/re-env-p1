---
name: professional-report-writing
description: Write, restructure, review, redact, and publish professional Chinese reports for internal leadership, customers, external/public-account audiences, incident response, malware or technical analysis, threat intelligence, vulnerability analysis, security inspection, project retrospectives, and research. Use when a report must meet department publication standards, preserve technical depth, align figures with narrative, or be iteratively reviewed in Feishu or another document system.
---

# Professional Report Writing

Produce a report for its actual reader and release channel. Treat structure, facts, visuals, redaction, and delivery as one workflow.

## Core Workflow

1. Determine the report type, audience, decision to support, release channel, confidentiality level, and required artifact.
2. Collect source artifacts and separate facts, observations, analysis, external intelligence, and unresolved points. Never invent missing data.
3. Read the current department knowledge base before substantial security-report work: `https://asiainfo-sec.feishu.cn/docx/QQBkdR5GOoqobmxJJJbcbVKPnXc`.
4. Select a scenario profile from [scenario-profiles.md](references/scenario-profiles.md), then fix the audience grade (客户侧 / 公众号 / L3 内部 / 周报) and its taboos per [report-grading.md](references/report-grading.md) before drafting. Use [security-technical-reports.md](references/security-technical-reports.md) for malware, incident, vulnerability, intelligence, or inspection work.
5. Build one non-overlapping outline. Put the result readers need first, then the chain of analysis that explains it.
6. Draft long reports section by section. Make each paragraph perform one function: state a result, explain a mechanism, quantify an effect, or prescribe an action.
7. Integrate tables, diagrams, screenshots, and code only where they explain information better than prose. Apply [visuals-and-captions.md](references/visuals-and-captions.md).
8. Apply audience-specific redaction across text, tables, images, captions, metadata, links, and attachments.
9. Review the whole artifact with [release-checklist.md](references/release-checklist.md). When one issue is found, audit all comparable sections and figures.
10. Deliver in the requested system and refetch or reopen the final artifact to verify structure, media count, image placement, links, encoding, and title.

## 长报告的执行纪律

- **分析与写作分会话**：分析阶段结束时把 IOC、时间线、结论、限制、待确认项写成 `findings.md`（≤10k tokens，模板见 `~/.agents/skills/sample-full-analysis-report/references/findings-handoff.md`）；报告阶段新开会话，只以 findings、目标模板和必要截图入场，不要 fork 或延续数小时的分析上下文。
- **控制主上下文**：单会话目标 <200k tokens；到 300k 先落盘摘要再新开。原始日志、整包目录、逐页截图不进主上下文。
- **一次渲染验收**：DOCX 生成后运行一次 `report-render-qc`（`python skills\report-render-qc\scripts\report_qc.py <docx>`），一次拿到 postcheck、PDF、逐页 PNG、空白/越界页；只修它报的页，再把 `page_pngs` 一次性交给 `documents:visual-judge`。禁止"渲染→逐页 Read→改→再渲染"的循环。
- 视觉验收每份报告只做一轮；修复后只复验改动页，轻微版面调整不重跑全量。

## Writing Rules

- Use formal, objective Chinese. Prefer precise verbs and standard terminology.
- Lead sections with their key result. Preserve transitions so the document reads as a coherent analysis, not a collection of blocks.
- Use one numbering system throughout. Follow the target template when supplied; otherwise use `1 / 1.1 / 1.1.1` for technical reports and `一、/（一）/1./（1）` for formal administrative material.
- Quantify time, scope, frequency, affected objects, and impact when data exists. Label estimates and explain their basis.
- Keep terminology stable. Define an acronym on first use when the audience may not know it.
- Make recommendations executable: action, owner, target time, verification method, and expected effect when applicable.
- Do not force every report into the same modules. Omit irrelevant sections instead of filling them with generic language.
- Do not place review commentary, confidence grading, local paths, internal task IDs, platform names, credentials, or authoring instructions in an external report.
- 溯源/归属结论必须落在证据阶梯内（假设 → 嫌疑 → 指向 → 实锤）：候选结论（"高度指向/倾向"）不得写成"就是/实锤"，并附坐实路径与排除条件；证据升档需用户确认。（2026-11-10 SR-206178 固化）
- 公司名/编制单位统一写「亚信智能」或「亚信智能应急响应中心」（2026-11-13 品牌改名，2026-11-18 再次确认）；对外报告中不得再出现旧称「亚信安全」，包括「亚信安全 智能应急响应中心」这类拼接写法；域名、邮箱、外部账户字段与历史产品名除外。口径详见 [report-grading.md](references/report-grading.md)。
- 对外文档中机器/资产一律用客户可对应的名称（机器名+IP+使用者/角色），禁止"工作站一/二"类自造编号；内部代号不得外流。（2026-11-10 SR-206178 固化）

## Analysis Voice

For technical analysis, describe what components and functions read, transform, create, download, execute, and pass onward. Follow execution or event order. Avoid courtroom phrasing such as `坐实`, `证明`, `补证`, or repeated claims about certainty. State a local limitation only where it changes the interpretation or next step.

## Review Loop

Perform at least two distinct passes for high-stakes or externally published reports:

1. Technical pass: facts, chronology, mechanisms, data, terminology, and recommendation feasibility.
2. Editorial pass: audience fit, title, opening, hierarchy, transitions, repetition, figures, captions, redaction, and conclusion.

When an external reviewer or document assistant is available, give it the complete artifact and ask for actionable edits by section. Apply accepted edits, then rerun the release checklist yourself; do not paste reviewer evaluation language into the report.

## Tool Routing

- Use `lark-doc` for Feishu cloud documents and preserve existing media during local edits.
- For `.docx` output: routine reports default to `docx-fast` (Markdown → styled DOCX, cover/TOC/tables built in); use `documents:docx` only for user-supplied template replication, tracked revisions/comments, equations, or R1–R7 covers. In codex/dsh sessions without those skills, generate with python-docx or pandoc.
- For PDF output: in zcode sessions use the `pdf:pdf` plugin; in codex/dsh sessions export from the generated document, then render pages for visual verification.
- Use `malware-publication-report` for public-account malware narrative details.
- Use `ida-window-screenshot` for real IDA screenshot preparation and whole-report screenshot review.

## References

- [scenario-profiles.md](references/scenario-profiles.md): audience and report-type structures.
- [security-technical-reports.md](references/security-technical-reports.md): security-analysis depth and terminology.
- [visuals-and-captions.md](references/visuals-and-captions.md): screenshot, chart, table, and caption rules.
- [release-checklist.md](references/release-checklist.md): final quality and publication checks.

