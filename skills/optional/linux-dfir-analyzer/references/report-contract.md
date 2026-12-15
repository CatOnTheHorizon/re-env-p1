# 人读报告契约

报告是给应急响应人员、客户和复核人员阅读的中文文档。除非用户明确要求英文或中英双语，否则 `report.md` 默认使用中文输出。

必需的人读报告只有一个文件：

```text
report.md
```

人读报告仍只有一份。启用报告回传时，必须生成 `support/report_data.json` 作为来源与复核校验附件；它不是第二份人读报告。其他机器文件仍为可选附属产物，统一放在 `support/` 下：

```text
support/report_data.json
support/timeline.jsonl
support/findings.json
support/entity_graph.json
support/collector_quality.json
support/evidence_refs.jsonl
```

不要修改 collector 原始输出。报告和附属产物应写入独立分析目录。

## report.md

默认中文输出。面向应急响应人员和客户编写，避免堆砌原始 JSON。优先使用摘要、表格、短 finding 卡片、时间线和证据引用。

默认章节顺序：

1. 执行摘要
2. 范围与采集质量
3. 关键发现
4. 时间线摘要
5. 账号与登录活动
6. 进程与命令执行
7. 网络暴露与外联
8. 持久化
9. 文件与软件包完整性
10. 内核与 Rootkit 线索
11. 容器上下文
12. 场景化分析
13. 证据附录
14. 建议后续动作

每个 finding 或关键判断都应使用 `[E:<line>]` 引用证据。如果尚未抽取精确证据行，应在报告中标记为草稿。

“范围与采集质量”必须区分可用来源、部分可用来源与未取得内容。ESXi 原生包的单个成员损坏或诊断超时，不代表其他独立来源不能分析；应继续出具有证据支持的发现，并逐项列出受影响来源、失败阶段和证据引用。使用 analysis pack 的 `source_availability` 辅助定位，不把 `ready_with_gaps` 解释为全量成功。部分正文可以证明已观察到的事件，不能用于排除未采到部分的活动。外层包损坏或来源引用完整性失败须单独说明，不得冒称完整导入。

## Finding 卡片

### ESXi 专项要求

按 `platform_routing.json` 和每条事实的 `analysis_route` 选取 Linux 或 ESXi 分析路线。
混合输入分别分析，保留 host/session 标识；未知或冲突来源列为未验证，不默认套用任何平台。
ESXi 不把未采集的 systemd、procfs 或容器信息写成正常。必须包含认证/管理、执行/持久化、
VM 生命周期/配置、存储影响、权限/网络覆盖表，逐项列来源、实际窗口、全流检索范围和部分/缺失原因。

关键判断标注 `confirmed`（已确认）、`inferred`（推断）、`unverified`（未验证）或
`blocked`（当前无法核实），状态与置信度分开。命令请求、返回结果、实际变化分别引用证据。
VM 影响表列稳定 VM/磁盘标识、停止/删除/配置/加密观察与未知项，不用停止数量替代加密数量。
对加密、入口、家族、C2、外传和归属分别建立证据链。

时间线保留原始事件时间、时区/年份不确定性及采集时间，说明标准化方法；关联列注明
账号、会话、opID/task、VM/object ID 和缺失的连接条件。仅时间相邻应标为推断。
未分析二进制或磁盘内容时直接说明，不能用文件名或日志缺失替代加密证据。

在 `report.md` 中使用下面的中文结构：

```text
### F-001 发现标题

- 类别：登录会话 | 持久化 | 网络 | 进程 | 文件/软件包 | 内核 | 容器 | 关联分析
- 置信度：低 | 中 | 高
- 摘要：一段简短说明
- 证据：[E:1201], [E:1686]
- 关联实体：可用时列出 user / process / file / package / socket / unit / container
- 反证或限制：削弱结论或限制判断的事实
- 建议验证：下一步可执行的复核动作
```

## 证据附录

在 `report.md` 末尾用紧凑表格列出被引用的证据：

```text
| 证据 | Stream | Collector | 来源 | 说明 |
|---|---|---|---|---|
| [E:1201] | facts/process_lineage | process | /proc/1/stat | 进程谱系上下文 |
```

需要审计级复核时，使用 `scripts/extract_evidence_lines.py` 生成 `support/evidence_refs.jsonl`。

## 可选附属产物

这些文件可用于自动化、复核或 UI 展示，但不能替代人读报告。

### support/report_data.json

由 `scripts/report_bundle.py seal` 生成的 `linux-dfir-report/v1` 来源校验附件，
不是 AI 重新撰写的发现镜像。绑定原始 `ai/evidence.jsonl` 的 SHA-256、Markdown
哈希、证据物理行引用、全流计数、平台范围与完成复核声明。不要手写或随意扩展其字段。
`report.md` 的范围章节必须同时标明这个原始 JSONL 哈希。

`success` / `partial` 描述报告完成情况，不是主机安全判定。存在采集或分析缺口时使用
`partial`，并在正文解释。工具校验来源和引用关系，不证明 AI 结论正确，也不能自动证明
已完成所有分析。只有 AI/分析人员完成实际复核后才能使用 `--review-complete`。

回传流程及 `feedback_receipt.json` 的含义见 [feedback.md](feedback.md)。回执放在
报告旁，不回写进已封存的报告，以免改变待去重报告的哈希。

### support/findings.json

给下游工具使用的结构化 finding 卡片。

### support/timeline.jsonl

`report.md` 引用的规范化时间线事件。

### support/entity_graph.json

用于解释报告中实体关系的节点和边。

### support/collector_quality.json

复制或整理 analysis pack 中的采集质量事实。采集限制必须与安全结论分开。

### support/evidence_refs.jsonl

finding 使用到的精确原始证据行。每行应包含 `_evidence_line`、原始 envelope 字段和原始 `data`。
