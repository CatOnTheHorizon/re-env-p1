# Visuals and Captions

## Selection

Use a visual only when it carries concrete information: a process or architecture, chronological data, comparable fields, exact runtime behavior, or code that explains implementation. Do not add generic product pages, unrelated detections, decorative screenshots, or authoring UI.

## Form Selection

Choose the form that explains the point with the least reader effort. An IDA screenshot is not mandatory in every section.

| 要说明的内容 | 首选形式 | 说明 |
| --- | --- | --- |
| 代码级证据：具体 API、参数、分支、常量 | 真实 IDA 伪代码（默认）/ 反汇编（声明区过多或伪代码不可用时） | 必须重命名函数、写中文行注释；红框默认不加，仅像素级精确时可选 |
| 跨函数调用链、协议握手、状态机、多阶段加载 | 流程图 / 时序图 / 状态机图 | 比多张代码截图更能说明顺序与条件；标注为示意图 |
| 时间顺序、进程/文件/注册表事件 | 时间线图或表格 | 保留时间、来源、对象 |
| 配置、IOC、规则命中、对比 | 表格 | 不用截图 |
| 动态行为：服务、计划任务、注册表、网络 | 真实系统/沙箱截图 | 画面要能对应具体对象和状态 |

- 代码图必须是真实 IDA/调试器渲染，禁止生成“假代码卡”。
- 中文说明优先写进 IDB（伪代码行注释/汇编注释）；截图默认只做裁剪，不叠加红框、编号标签或右侧说明栏。红框/标签仅在像素级精确对齐且确实提升理解时才可加，否则省略。
- 图必须紧跟描述该行为的段落或小节；**禁止在文末或单独章节集中放截图**（如“关键代码证据”“截图汇总”“证据图集”）。每张图前先用一段文字说明它要证明的行为，图后不重复同一段说明。
- 流程图、示意图不得伪装成 IDA 截图或真实日志；标注“示意图”时不要写具体地址/哈希。
- 同一事实只选一种形式，不要用流程图和正文重复讲一遍。
- 图注统一为 `对象/函数 + 关键动作 + 行为含义`，代码图与流程图都适用。

## Screenshots

- Crop menus, toolbars, side panels, blank margins, and unrelated windows.
- Keep enough context to understand the behavior; split producer and consumer into ordered images when one frame becomes dense.
- Ensure visible names, comments, highlights, and caption describe the same action.
- For IDA, use real disassembly or pseudocode. Rename the displayed function and important visible callees, and add concise Chinese comments at exact lines.
- Integrate identifiable user runtime screenshots into the corresponding behavior section.
- When one screenshot issue is found, review the full screenshot set for the same defect.

## Captions

Write captions as `object or function + key action + behavioral meaning`. Do not describe the authoring tool, screenshot operation, UI version, or editing status. Put searchable analysis before the image so the report remains useful without image OCR.

## Tables and Diagrams

Use tables only for true row-and-column data. Use a flowchart for execution order or architecture when it is clearer than prose. Verify diagrams render as graphics rather than source code. Keep labels readable and consistent with body terminology.

## Final Visual Audit

Check media count, order, dimensions, resolution, caption correspondence, redaction, and absence of duplicate or orphan images. Reopen or refetch the delivered document after media operations.

