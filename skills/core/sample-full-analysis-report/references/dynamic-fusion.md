# 双通道动态分析与融合规范

## 通道 A：TIP 云沙箱（主通道）

按 `tip-sample-analysis` 执行（API-only、不走代理、TIP-KEY 头、密码压缩包）。**2026-10-29 实测验证的 API 语义**（详见 ai-brain decisions/2026-10-28 决策更新）：

- 上传 multipart 字段：`source=ANALYSIS_WEB`、`password=<压缩密码>`、`engine_options=static,dynamic,ioa,cape,local_cloud,machine`、`file=<加密zip>`；响应回显 config 开关与 inner_files_sha256
- **task_id = 上传压缩包 SHA256**（不是独立生成的 ID）
- 轮询 `GET /api/tip/analysis/get/task/result?task_id=`：HTTP 400 + `status=PROCESSING` 属正常中间态，45s 间隔重试；完成时 HTTP 200 + data[]（每文件 ~~last_analysis_stats / last_analysis_report / error_analysis_msg~~）
- **完成判据（2026-12-08 实测修正）**：返回字段是 `last_analysis_date`，**`last_analysis_time` 恒为 null**（13/13 历史 task_result.json 全部如此）。旧脚本只判 `last_analysis_time`，完成检测永不命中，只能等满轮询窗口——这是"等 TIP 很久"的直接成因。现以 `last_analysis_date or last_analysis_time` 为判据，完成即秒退。
- 产物：`GET /api/tip/analysis/artifact/download?type=cape_report|ioa_report|static_strings&sha256=<文件sha256>`
- AI 引擎"token 缺失"（error_code 20001）为平台侧常态 → 记录为限制，不是 clean 依据
- **云端 0 检出 ≠ clean**（实例：16MB Delphi 样本云端 0 检出，CAPE 却暴露反分析 + 裸 IP 直连 + 内存 shellcode）

产物：

| TIP 产物 | 内容 | 报告去向 |
| --- | --- | --- |
| task result JSON | 逐引擎检出（云查杀）、last_analysis_stats、错误、报告 URL | 执行摘要"威胁等级"、静态章"沙箱静态 AV 检出"；错误记录为限制 |
| cape_report | CAPE 行为：进程树、API 调用、文件/注册表/网络事件、行为签名、hosts/dns/tcp/http | 第 4 章进程/文件/注册表/网络表；signatures 的 marks 是证据细节源 |
| ioa_report | IOA 告警（攻击指标） | 第 4 章行为分析 + ATT&CK 映射 |
| static_strings | 云端字符串提取 | 第 3 章字符串分析（与本地交叉比对） |

规范化汇总用 `scripts/tip_result_summary.py`。

**提交与轮询分离（2026-12-08 固化）**：

```bash
# 1) 压缩包就绪即提交，秒级返回
python scripts/tip_submit_and_poll.py artifacts/raw-tip <加密zip> --submit-only
# 2) 立刻后台托管轮询（run_in_background），不要前台 while 等
python scripts/tip_poll.py <task_id> artifacts/raw-tip/task_result.json \
  --window 1800 --task-file artifacts/raw-tip/tip-task.json
# 3) 并行推进静态/逆向/规则；TIP 结果到达后写第 3c 动态章节
```

- `tip-task.json` 是幂等键与状态机（status: submitted/processing/done/task_file_missing），同一压缩包重复提交会跳过上传。
- 一个 task_id 只允许一个轮询者；`<out.json>.lock` 守护，陈旧锁 >1h 可 `--force` 接管。
- 后台窗口 1800s 可反复续查（退出码 2 = 仍在处理）；前台 540s 轮询仅为兼容旧调用。
- 汇合点未到：先完成其余章节并在动态章写明"待 TIP 结果补充"，给出 task_id 与 tip-task.json 路径；不得用单通道结果冒充。
- 原始 JSON 永远保留在 `artifacts/raw-tip/`。

## 通道 B：本地 VMware Debug VM（兜底 / 深度通道）

按 `vmware-dynamic-analysis`（VM 控制、快照、隔离检查）+ `guest-malware-dynamic-analysis`（VM 内监控、抓包、dump）。产物 → 报告映射：

| VM 产物 | 处理方式 | 报告去向 |
| --- | --- | --- |
| Procmon CSV | 过滤 WriteProcessMemory/进程/文件/注册表事件 | 第 4 章文件系统/注册表/进程表 |
| Sysmon evtx（event 1/3/5/11/13/22） | python-evtx 或 VM 内导出 | 进程/网络/文件删除/注册表/DNS 事件 |
| pcap | `scripts/pcap_triage.py`（tshark 统计 + 启发式告警） | 第 4 章网络活动表 |
| PE-sieve / HollowsHunter dump | `validate_rules.py --scan` 回测；dump 本体送静态/逆向 | 转储 YARA 结果；二阶段载荷分析 |
| x64dbg + ret-sync 记录 | 调试结论（OEP、注入点、解密函数） | 第 10 章技术详情 |

## 报告表格统一 schema

第 4 章五张表（进程活动 / 文件系统 / 注册表 / 网络 / 系统变更）每行含：动作、对象（路径/进程/键/端点）、来源标签、说明。来源标签固定词表：

`[云查杀] [CAPE] [IOA] [TIP情报] [VM] [pcap] [Sysmon] [Procmon] [dump-YARA] [逆向] [WHOIS] [公开情报] [推断]`

- `[推断]` 只允许出现在"基于行为链的合理推断"且说明推断依据的场景，不得用于编造观察事实。
- ATT&CK 映射表（第 8 章）证据列必须用同样的标签组合，如 `[VM][Sysmon][逆向]`。

## 融合规则

1. **同一事实双源**：两通道都观测到时，正文写一次，证据标签并列（如 `[CAPE][VM]`），若细节有差异（PID 不同等）以括注说明。
2. **结论冲突**：不得悄悄择一。正文名并列表述，差异写入该章"通道差异"小节，通常源于沙箱镜像差异、反沙箱门、网络模拟差异——差异本身就是分析结论。
3. **通道不可用**：TIP 不可达或 VM 快照异常时，报告在动态章开头写明"本节基于 X 通道，Y 通道不可用（原因）"。绝不允许用单通道结果冒充双源。
4. **反沙箱样本**：VM 通道样本拒绝执行时（分辨率/GPU/进程门），这是重要行为结论，写进第 4 章；可配合 VM 内环境调整重试，重试次数与改动记录进附录时间线。
5. **执行授权**：通道 B 每次执行样本前必须有明确授权动作（vmware skill 的安全门继续生效）。
