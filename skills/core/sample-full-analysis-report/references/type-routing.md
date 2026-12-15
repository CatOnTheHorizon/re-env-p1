# 判型路由表

先用 DIE（die-binary-triage）或 static_triage.py 判型，再按本表选路径。判型不确定时看熵 + 签名 + 后缀组合。

| 类型 | 判定依据 | 主路径 | 专项 skill / 工具 |
| --- | --- | --- | --- |
| 原生 PE（exe/dll/sys） | MZ + machine=0x14c/0x8664，无 CLR 头 | 全流程（静态→TIP/VM 动态→IDA） | static_triage.py、ida-mcp-analyze、tip-sample-analysis、vmware-dynamic-analysis |
| .NET PE | MZ + CLR 头（COM descriptor 目录 14） | 静态反编译为主 | dnspy-dotnet-analyze；动态同上 |
| 加壳 PE | 熵 >7、导入表异常小、节名异常 | 先脱壳再回归 PE 分支 | modified-upx-unpack、vmp-lazy-unpack、VM 内 PE-sieve 脱壳 |
| ELF | 0x7F ELF | Linux 分支 | attk-linux-analyze |
| macOS | Mach-O magic | 静态 + 情报为主（本机无 macOS 动态环境） | 手工 + capstone |
| 脚本（js/vbs/ps1/bat/hta） | 文本/脚本头 | 静态审计 + 混淆还原；不执行 | 手工 + oletools/strings；必要时 VM 内受控观测 |
| Office / PDF / LNK / ISO 邮件载体 | 容器 magic / 后缀 | 恶意文档审计 → 提取载荷后递归判型 | malicious-document-exploit-audit、oletools、7-Zip |
| 容器（ZIP/RAR/ISO/7z） | magic | 只读解包 → 成员递归判型 | 7-Zip + 案件密码 |
| pcap / pcapng | magic | 网络分析直通 | pcap_triage.py（tshark） |
| evtx / 采集包 | File header | 取证分析 | silver-fox-local（AVTool ZIP/jsonl） |
| 仅哈希（32/40/64 hex） | 用户输入 | 先下载样本再判型 | tip-sample-analysis `download_tip_samples.py` |
| 未知 / 无后缀二进制 | — | 熵+签名+DIE 判别；熵 >7.5 且无结构 → 可能加密载荷，留待动态 dump | die-binary-triage |

## 报告章节裁剪规则

非样本输入（pcap、日志、文档）仍用 13 章模板，但：不适用章节保留标题并写"本章不适用于本次输入（原因）"；动态/逆向章节仅在可执行载荷分析时出现。

## Sigma 字段-类别映射表（人工核对必读）

`sigma check` 只做结构校验，**不校验字段与 logsource 类别的匹配**。每条 Sigma 规则交付前逐字段对照：

| category / product | 合法常用字段 |
| --- | --- |
| process_creation / windows | Image, CommandLine, ParentImage, ParentCommandLine, User, IntegrityLevel, OriginalFileName, Hashes |
| registry_set / registry_delete / registry_event / windows | TargetObject, EventType, Details, Image, ProcessId |
| file_event / file_delete / file_add / windows | TargetFilename, Image, Hashes |
| network_connection / windows | DestinationIp, DestinationPort, DestinationHostname, Image, User, Initiated, Protocol |
| dns_query / windows | Query, Answers, Image |
| image_load / windows | ImageLoaded, Image, Signed, Signature |
| process_access / windows | SourceImage, TargetImage, GrantedAccess, CallTrace |
| create_remote_thread / windows | SourceImage, TargetImage, StartAddress, StartModule, StartFunction, NewThreadId |
| create_stream_hash / windows | ContentsFilename, Stream, Image, Hash |

常见错误（历史踩坑）：在 process_creation 里用 TargetObject/Details（那是注册表类别字段）；注册表行为应选 `registry_set` 等类别，或改用 Sysmon event id 的 `sysmon` logsource 写法。
