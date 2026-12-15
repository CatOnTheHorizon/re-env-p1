---
name: ircollection-analyze
description: "分析 IRCollectorC（IRCollection-*）Windows应急响应采集包：Live快照关联、模块落点筛查、伪装持久化审计（计划任务/服务/WMI）、EVTX快速分诊（Hayabusa Sigma 时间线）、Defender检出解码、Metadata落盘簇定位与家族归因，产出证据分级溯源报告。区别于ATTK XML包。触发词：\"/ircollection-analyze\"、\"分析IRCollection采集包\"、\"应急溯源\"、\"分析这个IR采集包\"。"
---

# IRCollection 取证与溯源分析（ZCode 版）

分析 IRCollectorC 的 Windows 采集产物，回答"采集到了什么、恶意文件如何到达并执行、驻留与影响有多深、上游还缺什么证据"。默认中文报告。

本 skill 由两套实战流程合并而成：Codex 版 `ircollection-analyzer` 的证据分级框架 + SR-205197（银狐 NSec 工具链）实战中验证的快速分诊脚本。两类的差异见 [references/skill-notes.md](references/skill-notes.md)。

## 先识别真实包结构

读取包根的 `case_info.json`、`summary.json`、`manifest.csv` 表头、`Evidence/` 一级目录。以 `tool`、`version` 为准，不要凭 `IRCollection-*` 名称推定 schema，也不要误用 ATTK 的 assessreport/detectreport 解析器。

若输入是压缩包，先解压到新工作目录；不运行包内 `Collector/ircollect.exe`。多包按主机分别处理，在汇总时关联；不要把集中告警截图中的全部主机当成当前单包主机。

首次处理某种布局时阅读 [references/bundle-schema.md](references/bundle-schema.md)。**特别注意**：SR-205197 实战中 `Evidence/Standard/` 实际包含 `Metadata/ files.jsonl`（全盘文件元数据，39 万行）与 `WER/`——只看目录名容易漏掉它们，而 Metadata 恰恰是定位落盘载荷簇（如 `vulkan-1.bin`、恶意软件自有日志目录 `C:\NSEC\Debug\Log\`）的关键。

## 保全与盘点

原始证据只读，输出目录放在包外；脚本默认拒绝覆盖同名输出。不自动访问证据内 URL，未获授权时不上传文件或哈希，不运行样本。

```bash
python "$skillPath/scripts/inspect_bundle.py" inventory "$casePath" --output "$outPath/inventory" --verify control
```

读取 `bundle_summary.json` 与 `collection_issues.jsonl`；`--verify all` 完整校验 manifest 中有 SHA-256 的文件。**失败的 FILEINFO 规则也可能留下大量有效记录**。对大清单流式查询：

```bash
python "$skillPath/scripts/inspect_bundle.py" metadata "$metadataPath" --output "$outPath/metadata" --term '样本名' --since '2026-01-01T00:00:00+08:00'
```

命中是文件**元数据**，不等于本体已采集。命中数、截断、坏行都要记录。

## 快速分诊（先跑，再定向）

**首选入口（2026-11-25 起）：一条命令并发跑完结构审计。** 不再逐个脚本串行，也不依赖分析师先回忆历史案件：

```bash
# 0) 结构化并发审计（两阶段并行，全部完成约 3-10 秒）
#    servicedll : 每个 ServiceDll 是否为 winsxs 组件（不看路径——堵住"在 System32 就放过"的漏检）
#    masquerade : 系统目录下非 winsxs 文件 + 形近系统进程名（dllhostex↔dllhost 类），按风险分排序
#    trio       : 非 winsxs 服务 DLL 人工复核清单
#    live/tasks : 原有 Live 与计划任务审计
#    vtsc       : 对结构命中项自动批量查 VT
#    history    : 从本包证据自动派生 token（CamelCase 服务名、非标准 %windir% 目录），
#                 原生扫描 ~/ai-brain 找同家族历史案件——不用人工想关键词
python "$skillPath/scripts/parallel_audit.py" "$casePath" --output "$outPath/firstpass"
# 输出 firstpass/report.md（按风险分排序）+ merged.json + 各任务原始文件
```

单面复核：

```bash
python "$skillPath/scripts/deep_audit.py" servicedll "$casePath" --output "$outPath/deep"
python "$skillPath/scripts/deep_audit.py" masquerade "$casePath" --output "$outPath/deep"
```

三条与家族无关的通用判据（任何采集包都适用）：
- **签名即出处**：`deep_audit.py signature` 读取采集包 `Live/Signatures.csv`（取证 bat 的 `sig_collect.ps1` 产出）。Valid+Microsoft=系统件；Valid+厂商=产品件（须与其目录/产品声明一致）；NotSigned/HashMismatch/NotTrusted=高优复核，UnknownError 按目录签名的 Win7 系统件复核。签名数据缺失时该检查报 `not_collected`，不得以"无签名数据"推断可信。
- **组件归属 > 文件路径**：ServiceDll / 系统目录可执行文件，只要文件名不在 winsxs 清单就必须人工定性。恶意样本最爱放 System32（SR-206238、SR-208499 两次漏检同根）。
- **名字相似 > 名字本身**：exe 名与系统进程名编辑距离 ≤1（长度≥9 时 ≤2）即列入重点，核对 image_path 与组件归属，不要凭名字扫过进程表。

实战验证的顺序：先 Live 快照与持久化审计拿到"现在有什么在跑、藏在哪里"，再用锚点时间回溯事件日志与 Metadata。以下脚本均为只读、纯标准库（evtx_triage.py 需 `pip install python-evtx`）。

```bash
# 1) Live 关联：非标准路径进程/LOLBin命令行/服务/对外连接/可疑位置已加载模块（含SHA1，可直通vtsc）
python "$skillPath/scripts/live_triage.py" summary "$casePath/Evidence/Standard/Live" --output "$outPath/live" --hash-lookup

# 2) 持久化审计：全量任务XML解码（含 Microsoft 目录伪装）、Defender检出记录、WMI订阅、USBSTOR、Metadata关键词簇
python "$skillPath/scripts/persistence_audit.py" tasks "$casePath" --output "$outPath/persist"
python "$skillPath/scripts/persistence_audit.py" metadata "$casePath" --output "$outPath/persist" --term '恶意文件名' --term 'vulkan'

# 3) EVTX 全量分诊——首选 Hayabusa（5020 条 Sigma 规则 + 优先级时间线，全核并行；2026-11-17 接入）
#    4.x 子命令是 dfir-timeline（旧 csv-timeline 已废）；非终端环境必须 --no-wizard；覆盖输出 -C
E:/hayabusa/hayabusa-4.4.0-win-x64.exe dfir-timeline -d "$casePath/Evidence/Standard/EventLogs/Files/Windows/System32/winevt/Logs" -o "$outPath/events/hayabusa_timeline.csv" -C --no-wizard -q
#    兜底（Hayabusa 不可用时）：python-evtx，分钟级扫完20MB×3
python "$skillPath/scripts/evtx_triage.py" all "$casePath/Evidence/Standard/EventLogs/Files/Windows/System32/winevt/Logs" --output "$outPath/events"
```

读各输出目录的 `*_summary.json`，再按需读 JSONL 明细。要点：

- `live_triage.py modules` 输出**可疑位置已加载模块及其 SHA1**——这是 SR-205197 抓到 Chrome 目录冒充组件（NSecRpter.exe/TSMgrSvc.exe）的直接手段；`--hash-lookup` 用本机 `vtsc` 查 VT，`0/76` 或 `无记录` 都不是阴性证据。
- `persistence_audit.py tasks` 会**深入 `\Microsoft\Windows\` 子目录**解码全部任务 XML（UTF-16），标记"微软目录+非系统命令""双空格伪装名""BootTrigger+SYSTEM+Parallel"等信号；非微软目录的显眼任务往往只是烟雾弹。
- `persistence_audit.py metadata` 用已确认的恶意路径做关键词，能在全盘元数据里挖出**同秒创建的载荷簇**（loader + `vulkan-1.bin` + 隐藏 `.hlp` 窃密文件 + 自有日志目录）。
- `hayabusa_timeline.csv` 按 Level 分层读：critical/high 逐条研判，medium 聚合看 Top 计数，informational 只当关联背景；大 CSV（可到数百 MB）用 `python tools/hayabusa_triage_summary.py <csv> --out <md>` 聚合，不要整读。
- **一次扫描纪律（2026-11-21 SR-208615 J1121-6 教训）**：一个 evtx 文件只允许一次全量扫描。多 EventID 用 `tools\evtx_fast\evtx_oneshot.ps1`（内部 `FilterHashtable` 一次查询）导出 JSONL，再 `evtx_flatten.py` 展平；已知时间点优先用 `evtx_oneshot.ps1 -StartTime/-EndTime`（1 GiB/1.5 小时窗口实测约 1m45s），需要反复换窗或日志稀疏时才用 `evtx_window.py` 只解析重叠 chunk。禁止逐 EventID 循环 `Get-WinEvent -Path`、禁止 `$all = Get-WinEvent ...` 后 PowerShell 过滤；1 GiB 文件每多扫一遍就是几分钟。后台任务预计 >2 分钟必须分片，轮询用 `TaskOutput(block=false)`。

## 定向解析与关联

先从告警提取主机、时区、检测时间、路径、威胁名、文件哈希、进程及处置结果。检测时间不等于落地或首次执行时间。详细命令见 [references/artifact-analysis.md](references/artifact-analysis.md)。

### Windows 事件（精确查询走 PowerShell；全量分诊首选 Hayabusa，兜底 python-evtx）

```powershell
& "$skillPath/scripts/query_evtx.ps1" -InputPath "$eventLogPath" -OutputDirectory "$outPath/events" -Start '2026-09-23T12:00:00+08:00' -End '2026-09-23T14:00:00+08:00'
```

覆盖 MSI 事务、服务、账号/认证、进程创建、共享访问、PowerShell、Defender、WMI、任务、远程会话及 BITS；解析无 Name 的 Data、UserData、SID、record_id，保留 MSI Binary GUID。`-FilePattern/-Provider/-EventId/-Term/-IncludeMessage` 用于深入查询。未匹配、缺失、解析错误、截断必须分开呈现。UTC 只换算一次。

> 精确查询只用于命中行复核，不要拿 `query_evtx.ps1` / `Get-WinEvent` 按 EventID 循环扫整份日志；大文件（>100 MB）先走「一次扫描纪律」导出 JSONL，再在产物上查。

### Prefetch 与注册表

```bash
python "$skillPath/scripts/artifact_search.py" prefetch "$prefetchPath" --output "$outPath/prefetch" --term '样本名'
python "$skillPath/scripts/artifact_search.py" registry "$amcacheHive" --output "$outPath/amcache" --key 'Root\InventoryApplicationFile' --recurse --term '样本名'
python "$skillPath/scripts/artifact_search.py" registry "$runHivePath" --output "$outPath/runkeys" --recurse   # 预提取局部hive（HKLM-Run.hiv等）直接--recurse全量转储
```

离线注册表用 `python-registry`，不挂载、不重放日志。局部 hive 根名不固定，先看真实根。Amcache 新版是 `InventoryApplicationFile` 键；`FileId` 去掉前导 `0000` 后是**可能截断的 SHA-1 标识**（>31,457,280 字节不可直接当完整 SHA-1）。

### 浏览器与用户活动

```bash
python "$skillPath/scripts/browser_history.py" "$browserPath" --output "$outPath/browser" --since '...' --until '...'
```

Chromium 查询在工作副本上进行。LNK/JumpList、SRUM、WMI 仓库等按需选成熟解析器；未解析的不要当阴性结果。

按 PID 关联 `Live/Processes.csv`、`Network.csv`、`Services.csv`，核对创建时间防 PID 重用。快照仅证明采集时状态。

## 结论门槛

必须遵守 [references/evidence-judgment.md](references/evidence-judgment.md)。尤其：

- Prefetch 支持执行/引用，不能单独证明父子关系；Amcache 是库存证据，Publisher 不是签名验证。
- MSI 1033 要读返回码；快照未命中只适用于快照与解析范围。
- **家族归因门槛**：文件名/体积/版本资源/编译时间一致只支持"同系列"，字节一致必须完整哈希比对（SHA1/SHA256 至少一项逐位相同）。私有构建家族（银狐等）每批重新编译，"VT 0/76 或无记录"不是阴性；归因依据写明是"哈希逐位一致"还是"结构/手法同源"。
- **伪装持久化清单**（发现即高危，逐项核实）：微软任务目录里的非微软命令；任务/服务名与产品名相似但双空格/单复数变体；BootTrigger+SYSTEM+HighestAvailable；Parallel 多实例开机并行；服务二进制落在应用目录而非系统目录；进程产品名（vulkan runtime/NVIDIA helper 等）与实际厂商不符。
- 远程线程/注入类结论按 attk-win-analyze 4.8 的边界执行：包内无 Sysmon/ETW 遥测时列线索与缺口，不写"已确认注入"。

## 家族归因与情报比对

1. `vtsc` 查 hash（stdin 逐行传 SHA1/SHA256）：输出 `<hash>:<verdict>:[names]`；`unknown`=VT 无记录。
2. WebSearch 检索文件名 + 特征路径（如 `NSecRpter.exe "Chrome\Application"`），关注 tria.ge/沙箱公开报告；比对**提交样本的 hash 与体积**。
3. 先查 `~/ai-brain/cases/` 与 `~/.codex/sessions/`（grep 文件名/hash）——团队历史案件往往已有同族样本与还原结论。
4. 归因结论区分三档：**同批次**（hash 逐位一致）/ **同系列不同批次**（工具链结构一致、hash 不同）/ **仅手法相似**。写报告时对应使用。

## 持久化锚点前溯

当服务键、Run 项、计划任务、WMI 绑定提供最后写入时间时，把它作为调查锚点而非"首次感染时间"。默认查询锚点前 30 分钟至后 10 分钟。前溯时关联：Metadata 文件簇（秒级创建时间归簇）、浏览器下载链、LNK/JumpList、Amcache/BAM/Shimcache/Prefetch、4688/Sysmon/EDR、Defender 5007 与 1116-1119（排除项变化）、投递→落地→执行→持久化→规避的证据边拆分。详见 [references/persistence-anchor-tracing.md](references/persistence-anchor-tracing.md)。

已知家族直接对照 [references/silver-fox-toolkit.md](references/silver-fox-toolkit.md) 的组件清单与指纹。

## 交付

按 [references/report-template.md](references/report-template.md) 写可独立阅读的 Markdown 溯源报告。先给实际能证明的入口层级、执行/驻留状态和置信度，再给统一时间线、证据位置、IOC、正常项排除与缺口。IOC 区分本机实物哈希、取证标识、参考情报。完成前校验引用的记录 ID/行号/时区、截断与错误、关键证据哈希。
