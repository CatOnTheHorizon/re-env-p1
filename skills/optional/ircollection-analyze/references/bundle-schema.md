# IRCollectorC 产物识别

## 已验证布局与版本适配

IRCollectorC 0.17 的原始输出通常包含：

```text
IRCollection-时间戳/
  case_info.json
  summary.json
  size_report.json
  checksums.sha256
  manifest.csv
  collection.log
  progress.jsonl
  Targets/*.irt
  Collector/ircollect.exe
  Evidence/<采集级别>/...
```

`Standard` 等级名、目录大小写、用户名和尾部原始路径可变。先枚举再定位；不能复制上一个案件的绝对路径。若存在解析产物 `ir.local.record/1.0`、`ir.local.bundle/1.0`，先取样检查真实字段，保留对原始证据的定位，不假设与 raw 格式一致。

| 控制文件 | 关键字段 / 用途 |
|---|---|
| case_info | tool、version、computer、source_root、live、targets、time_zone、time_offset、hashing_enabled、output_format |
| summary | collection_exit_code、rules_completed/total、copied/skipped/failed、retries、parsed_records、parse_failures |
| size_report | evidence_files/bytes、assessment；与实际枚举比较 |
| manifest | target、rule_type、source、destination、size、created_utc/accessed_utc/modified_utc、attributes、volume_serial、file_id、sha256、status、error_code/error_message |
| checksums | 通常覆盖控制文件及采集器/目标快照，不意味着已经校验全部证据 |
| Targets/*.irt | `类型|源匹配式|目标` 的文本采集定义，反映请求范围；规则匹配为空不一定逐一记入 manifest |
| progress / collection.log | 失败/重试、VSS、采集阶段与时间边界；按问题定向读，不整体回显 |

字段带 `_utc` 也可能保存 `+08:00` 字符串；尊重字符串实际偏移。分析机文件 `CreationTime` 可能是复制/解压时间；优先采集 manifest、原始内部时间戳。VSS 来源的 hive 在文件最后写入时间之后仍可能含更晚的键值，不能仅按外层 LastWriteTime 把内容归为陈旧。

## manifest 状态

- `collected` / `collected_from_vss`：检查映射文件确实存在，再校验已有 SHA-256。
- `failed` / `failed_enumeration`：查看错误和规则目的地；**已有的 JSONL 可能完整或部分有效**，先解析有效行，并保留坏行位置与完整性限制。
- `skipped_reparse_point`：采集器为重解析点跳过的记录，不能自动解释为攻击者反取证。
- `skipped_not_found`：仅说明当时该查找未命中；不能跨到“从未存在”。

`error_code` 来自 CSV 时是字符串，`'0'` 在 PowerShell 条件中为真；不能用 `if ($row.error_code)` 判断失败。判断明确的状态或转换为数值后比较。

原 `destination` 可能是现场 E 盘而包已复制到分析机 D 盘。`inspect_bundle.py` 将单一 `Evidence` 路径后缀映射到实际包根；拒绝路径穿越/歧义，而不是尝试访问历史现场盘符。

## Evidence 产物地图

| 相对分类 | 典型内容 | 调查价值 |
|---|---|---|
| Metadata | files.jsonl | 全盘目录/文件元数据，查最早落地、缓存、隔离备份、部署 DAT；不是 MFT/USN 的等价替代 |
| EventLogs/Files | Windows/System32/winevt/Logs/*.evtx | 认证、执行、服务/任务、MSI 事务、日志覆盖 |
| Execution/Prefetch | *.pf | 运行时间、原始完整引用路径；EXE 头部名可能截断 |
| Execution/Amcache | Amcache.hve + LOG 文件 | 文件路径、大小、文件标识、版本、编译时间 |
| Execution/SRUM | SRUDB.dat* | 应用资源/流量统计；通常不能直接提供每次连接的远端 IP |
| Registry | 完整系统/用户 hive，Run/Services/BAM/UserAssist 等局部 .hiv | 注册表状态、产品配置、持久化与历史执行旁证 |
| Persistence | ScheduledTasks、LegacyTasks、Startup、WMI Repository | 当前任务和 WMI 定义；必须解码动作而非只判断名字 |
| Browser | Chrome/Edge History*、Firefox places.sqlite* | 下载 URL/来源链、访问记录；保留 sidecar |
| UserActivity | LNK、JumpLists、ActivitiesCache.db* | 打开路径、共享/磁盘来源、交互活动 |
| PowerShell | PSReadLine/ConsoleHost_history.txt | 命令历史通常没有逐条时间戳，不能编造时间 |
| Network | hosts、Firewall、USB/setupapi.dev.log | 名称解析改动、防火墙文本、设备安装旁证 |
| RemoteAccess | AnyDesk、TeamViewer、RealVNC、ScreenConnect、RDP 文件/缓存 | 工具连接/传输线索；是否采到取决于安装/日志路径 |
| Defender | 支持日志、检测历史 | 检测/处置；第三方杀软需另查事件、注册表、隔离元数据与产品日志 |
| WER | *.wer | 故障应用路径、版本、FILETIME；故障不等于入侵 |
| Live | System.json、Processes/Network/Services/NetworkConfig/Accounts/Shares/Environment.csv | 采集时状态，可按 PID 关联 |

## FILEINFO 流式记录

已观察原始结构：

```json
{"path":"Windows\\Temp\\example.msi","name":"example.msi","creation_time":"2026-01-01T10:00:00+08:00","modified_time":"2026-01-01T10:00:00+08:00","access_time":"2026-01-01T10:00:01+08:00","size":12345,"attributes":32}
```

`path` 可能相对 `source_root`；不能相对分析工作目录拼接。本工具流式保留原记录与行号，过滤使用大小/路径/时间等已观测线索。未知 schema 先取样再适配。若名单里只有 `.qtn` 或部署 DAT，要明确它是元数据记录，原件本体需要另外保全，不尝试把保护格式直接执行或安装。

## Live 快照 JSONL/CSV（0.17 实测字段）

| 文件 | 关键字段 | 用途 |
|---|---|---|
| Live/Processes.csv | pid, parent_pid, executable, image_path, created_utc/china, command_line, command_line_source | 进程清单与命令行；command_line 可能为 unavailable（access_denied） |
| Live/ProcessModules.jsonl | pid, module_name, **reported_path**, base_address, target_architecture | 每进程已加载模块；查"加载了不该在的位置的模块" |
| Live/ModuleFiles.jsonl | reported_path, file_size, **module_file_sha1**, last_write_time, hash_status | 上述模块的磁盘文件哈希（SHA1）；与 ProcessModules 用 reported_path 关联 |
| Live/Network.csv | protocol, state, local/remote_address+port, pid | 与 Processes 按 pid 关联得"哪个进程在连哪里"；仅快照 |
| Live/Services.csv | service_name, state, start_type, pid, binary_path, account_name | binary_path 不在系统目录的服务逐个核实 |
| Live/Accounts.csv、Shares.csv、System.json、NetworkConfig.csv、Environment.csv | — | 账户/共享/主机信息/网络配置基线 |

注意：ProcessModules/ModuleFiles 的路径字段是 `reported_path`（不是 module_path）。`sha1_changed` 等计数在 ProcessCollectionSummary.json。采集器自述局限：protected processes、manual mappings、unlinked modules、disk hash≠memory hash。

## 预提取局部 hive（Registry/ 目录）

除完整 SYSTEM/SOFTWARE/SAM 等外，常见预提取局部 hive：`HKLM-Run.hiv`、`HKLM-RunOnce.hiv`、`HKCU-Run.hiv`、`IFEO.hiv`、`Winlogon.hiv`、`BAM.hiv`、`Services.hiv`、`BHO.hiv`、`ShellExecuteHooks.hiv`、`Shimcache.hiv`、`UserAssist.hiv`、`MuiCache.hiv`、`USBSTOR.hiv`、`RecentDocs.hiv`、`RunMRU.hiv`。根名不统一，用 `artifact_search.py registry <hive> --recurse` 全量转储（小文件），或 `--key` 精确读。IFEO 重点看 `Debugger`/`VerifierDlls`/`GlobalFlag` 值——VerifierDlls=SppExtComObjHook.dll 是 KMS 激活工具痕迹，勿判恶意。

## Defender 产物

- `Defender/DetectionHistory/.../DetectionHistory/05/<GUID>`（无扩展名 blob）：UTF-16 结构，含威胁名（PUA:/Trojan:/Worm: 前缀）、文件路径、进程、动作 ID（2=隔离 10=阻止）；时间在 EventData 外层文件时间与 Defender Operational 日志。
- `Microsoft-Windows-Windows Defender%4Operational.evtx`：1116/1117 检出与处置、5007 配置变更（可能刷屏）、1121/1126 攻击面减少。

## Metadata 与 WER

- `Evidence/<级别>/Metadata/files.jsonl`：全盘文件元数据（path/creation_time/modified_time/access_time/size/attributes，+08:00 字符串），几十万行，**必须流式查询**。属性 34=隐藏、35=隐藏+系统。用已确认恶意路径做关键词能挖出同秒落盘的载荷簇与恶意软件自有目录（如 `C:\NSEC\Debug\Log\`）。元数据≠本体已采集。
- `Evidence/<级别>/WER/ReportArchive`：AppCrash 报告含故障进程路径/版本/时间，可与 7034 服务崩溃互相印证。
