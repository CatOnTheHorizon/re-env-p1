# 解析工具与证据能力

## 依赖及执行约定

- `inspect_bundle.py`：Python 3.10+ 标准库。
- `artifact_search.py prefetch`：Windows 下调用系统 `ntdll` 的 XPRESS Huffman 解压接口；Linux/macOS 上需 `dissect.util`。支持 17/23/26/30 版 SCCA，未知版本显式报错，不猜偏移。
- `artifact_search.py registry`：`python-registry`。只读 hive，不执行注册表命令，不挂载 hive；不自动重放日志。
- `browser_history.py`：Python 标准库 SQLite；复制数据库和 sidecar 到输出目录，然后只读查询。
- `query_evtx.ps1`：Windows PowerShell 5.1+ / Windows 上的 PowerShell 7，需要 `Get-WinEvent`。不需要使用受害机器的账户或加载其 provider DLL。

缺少依赖时，优先已配置的 Python 环境；确需安装时使用分析工作区的隔离环境，只安装明确的包，不运行证据目录中的安装器。不要因一个可选解析器缺失而放弃其他证据。

每次使用新的输出子目录；已有结果不覆盖。脚本会向磁盘写全量命中或有上限的摘录，模型先读 `*_summary.json`，再读相关 JSONL 行，避免输出数十万字的注册表或事件消息。

## 文件盘点与部分清单

```powershell
python "$skillPath\scripts\inspect_bundle.py" inventory "$casePath" --output "$outPath\inventory" --verify all
python "$skillPath\scripts\inspect_bundle.py" metadata "$metadataPath" --output "$outPath\file-hits" --term 'sample.exe' --term 'Windows\Temp' --since '2026-01-01T00:00:00+08:00' --until '2026-01-02T00:00:00+08:00' --max-hits 100
```

`inventory.jsonl` 是采集文件本体，`metadata_hits.jsonl` 是现场全盘文件元数据；两者含义不同。检查 `records_examined`、`invalid_lines`、`matched/written/truncated`，部分清单里也能取到首次已观察文件、分发 DAT、杀软备份文件的时间和大小。

目录路径大小写不敏感；哈希需区分“采集证据文件的 SHA-256”“证据内记录的样本标识”“样本实物完整哈希”。

## EVTX

默认初筛按查询组运行，避免大量 4624 吞掉罕见日志清除和账号事件：

```powershell
& "$skillPath\scripts\query_evtx.ps1" -InputPath "$eventLogPath" -OutputDirectory "$outPath\events"
& "$skillPath\scripts\query_evtx.ps1" -InputPath "$eventLogPath" -OutputDirectory "$outPath\msi-window" -FilePattern 'Application.evtx' -Provider 'MsiInstaller' -Start '2026-01-01T10:00:00+08:00' -End '2026-01-01T10:10:00+08:00' -IncludeMessage
& "$skillPath\scripts\query_evtx.ps1" -InputPath "$eventLogPath" -OutputDirectory "$outPath\wmi-window" -FilePattern '*WMI-Activity*Operational.evtx' -EventId @(5857,5858,5861) -Start '2026-01-01T10:00:00+08:00' -End '2026-01-01T10:10:00+08:00'
```

从命令行启动新的 `powershell.exe -File` 时，数组绑定和逗号可能与 `& script -EventId @(...)` 不同；优先在当前 PowerShell 会话调用脚本，或用单 ID/Provider 拆分查询。

> 大文件（>100 MB）不要用本脚本按查询组反复全量扫。按 SKILL.md「一次扫描纪律」：用 `tools\evtx_fast\evtx_oneshot.ps1` 一次导出 JSONL，再在产物上过滤；已知时间点用 `-StartTime/-EndTime`，极窄窗口/重复换窗才用 `evtx_window.py`。

结果含：文件路径、computer、channel、provider、event_id、record_id、timestamp_utc、provider_process_id、security_sid、data、user_data_xml、binary_hex、msi_guid_candidates。没有 Name 的 EventData 使用 `Field0...`，重复名称用序号区分。带 DTD 的 XML 拒绝解析。`-IncludeMessage` 仅为选定查询提供本地化信息，消息格式化失败不影响结构字段。

`-MaxEvents` 为每组每文件上限，按最新记录开始；`-Term` 在上限之后过滤，因此零命中加 `truncated=true` 不能当阴性。缩小时间/ID/Provider，必要时增限，所有错误保留。没有 4688 只表示**保留窗口没有该记录**，不能仅据此断定审计从未启用。

| 事件 | 关联要点 |
|---|---|
| MSI 1040/1042 | Temp/MSI 源路径、客户端 PID、SID；provider ProcessID 可为 0，不能代替客户端 PID |
| MSI 1033/11707/11316 | 产品/厂商/版本、结果码、错误消息、Binary GUID；GUID 要用实际 MSI 属性表复核 |
| System 7045/7040 | 服务路径、账号、启动方式；合法驱动/更新服务需排除 |
| Security 4624/4625/4648/4776 | 目标账号、登录类型、来源地址、LogonId；Type 3 不等于远程恶意入侵 |
| Security 4688 / Sysmon 1 | NewProcessName/CommandLine、父进程、进程 GUID/时间；有直接父子链才用实线关系 |
| Security 4698-4702 / Tasks 106/140/200 | 任务动作、主体与注册/执行时间；计划任务名字不是恶意性证据 |
| PowerShell 400/4103/4104 | HostApplication、脚本路径、分块编号/ScriptBlockId；编码内容只静态解码，不执行 |
| WMI 5858/5861 | ClientProcessId、客户端主机、consumer/filter/binding；合法管理 consumer 不能自动判恶意 |
| Defender 1116/1117/1119 | 检测与处置分别看，结合检测对象与动作错误；第三方杀软可能使该通道陈旧 |
| Security 1102 / System 104 | 精确哪个日志被清除、账号、时间；高起始 RecordId 也可能是循环覆盖 |

Sysmon、AppLocker、GroupPolicy、SMB、CodeIntegrity 等可用自定义 `-FilePattern/-EventId` 查询。初筛未查询的通道，不宣称已完成语义解析。

## Prefetch

```powershell
python "$skillPath\scripts\artifact_search.py" prefetch "$prefetchPath" --output "$outPath\pf" --term 'sample' --term 'Deploy\'
```

可不传 term 输出所采集的 PF；结果包含压缩 PF 证据哈希、版本、头部名、保留运行槽和引用路径。Windows 解压按 MAM 声明大小分配有界缓冲区，再检查 SCCA 大小与字符串边界。不要把 PF 文件本身的采集后 CreationTime 当成样本首次运行时间；优先内部运行槽，辅以 manifest 中原始 PF 时间。

引用清单可以跨多次运行积累：同一个 msiexec PF 同时引用多个包时，不可把全部引用都归给最新运行。不同路径产生不同 PF 哈希，能说明路径差异，不说明两者之间发生复制或创建子进程。

## 注册表、Amcache 与保护软件

```powershell
python "$skillPath\scripts\artifact_search.py" registry "$softwareHive" --output "$outPath\reg-path" --term 'Vendor\Deploy'
python "$skillPath\scripts\artifact_search.py" registry "$softwareHive" --output "$outPath\vendor-config" --key 'WOW6432Node\Vendor\Agent' --value 'Server' --value 'AgentPid'
python "$skillPath\scripts\artifact_search.py" registry "$amcacheHive" --output "$outPath\ac" --key 'Root\InventoryApplicationFile' --recurse --term 'sample.exe'
```

完整 hive 的根名和 `REG` 导出的局部 hive 根名不同，先看真实根结构；当前控制集用离线 SYSTEM 的 `Select` 值解析。脚本没有递归参数时仅读精确 key，便于避免整支敏感数据输出。二进制只在有需求时启用 `--binary-strings`，或针对一个值使用 `--hex-preview 128`；不是把三种编码的大段乱码拼出来。

Amcache `InventoryApplicationFile` 常见字段是 LowerCaseLongPath、FileId、Size、Publisher、Version、LinkDate、ProgramId。去除 FileId 前导 `0000` 得到的 40 位值仅标作 **Amcache SHA-1 标识（可能截断）**；尤其大于 31,457,280 字节的文件，需计算整文件 SHA-1/SHA-256 才可外部比对。不要把 LinkDate 当作感染日期或由空 Publisher 推断无签名。

杀软注册表可能只保存最近一条命中；空 `LastInfectedAction` 不说明隔离失败，`.qtn` 可能只是备份副本。需要完整检测/动作日志或隔离库状态来定性。不会仅凭文件名把其他业务驱动/管理代理判成木马。

## 浏览器与用户活动

```powershell
python "$skillPath\scripts\browser_history.py" "$browserPath" --output "$outPath\history" --visits --since '2026-01-01T00:00:00+08:00' --until '2026-01-02T00:00:00+08:00'
```

脚本读取 Chrome/Edge 的 History/History1，保留工作副本和 sidecar，按数据库+sidecar 哈希识别重复副本。输出下载 URL chain、referrer、路径、状态与时间；显式请求时输出指定时间/term 的访问记录。每库记录总数、窗口、截断和解析错误。不会访问提取的 URL。

Firefox、LNK/JumpList、BAM/UserAssist、SRUM、WMI Repository 不是这些辅助脚本的自动全能范围：按证据需要使用成熟解析器。未恢复的数据要留作 coverage gap。URL、访问路径和用户 SID 可为客户敏感信息，报告只保留支持结论的部分。
