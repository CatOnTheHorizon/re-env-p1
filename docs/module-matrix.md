# 模块 × 工具 × Skill 对照表

| 模块 | 能力 | 默认工具 | 对应 Skill | 核心/可选 |
|---|---|---|---|---|
| M1 判型与静态体检 | 文件类型、架构、壳、熵、导入导出、字符串、IOC | Detect It Easy、pefile、strings、oletools | `die-binary-triage`、`artifact-placement-audit`、`static_triage.py`、`ioc_scan.py` | 核心 |
| M2 原生逆向 | 反汇编、反编译、交叉引用、函数索引、调用链 | Ghidra（默认）/ IDA / Binary Ninja | `ida-skill`、`ida-mcp-analyze`、`ida-window-screenshot`、`reverse-engineer-anything`、`rea-framework-routing` | 核心 |
| M3 .NET / 托管代码 | 反编译、IL、资源、混淆还原、补丁 | dnSpy / ILSpy | `dnspy-dotnet-analyze` | 核心 |
| M4 脱壳与反混淆 | UPX 变种、VMProtect 3.x、OEP/IAT 恢复 | Unicorn、PE 工具、调试器 | `modified-upx-unpack`、`vmp-lazy-unpack` | 核心 |
| M5 动态调试 | 受控执行、进程/注入/内存/注册表/文件行为 | VM + x64dbg + WinDbg + Frida + Procmon + Sysmon + PE-sieve | `vmware-dynamic-analysis`、`guest-malware-dynamic-analysis`、`remote-thread-analysis` | 核心 |
| M6 沙箱与网络行为 | 云沙箱报告、CAPE/IOA、pcap、C2 提取 | 本地 VM / CAPE / 云沙箱适配器 | `tip-sample-analysis`、`anyrun-sample-acquisition`、`controlled-payload-acquisition`、`pcap_triage.py` | 核心（厂商可选） |
| M7 文档与脚本 | Office/PDF/RTF/LNK/JS/PowerShell 恶意构造 | oletools、pdf 工具、JS 引擎 | `malicious-document-exploit-audit` | 核心 |
| M8 固件/移动/协议 | 固件解包、移动 App、协议逆向 | binwalk、Ghidra、jadx、Frida | `ida-skill` 分支（firmware/mobile/protocol） | 可选 |
| M9 主机取证 | 时间线、持久化、账号、内存、日志 | Hayabusa、Volatility 3、tshark、ATTK/IRCollector | `attk-win-analyze`、`attk-linux-analyze`、`linux-dfir-analyzer`、`ircollection-analyze`、`parse_attk.py` | 可选 |
| M10 规则工程 | YARA/X、Sigma、capa、误报回测 | yara-python、yara-x、sigma-cli、capa | `validate_rules.py` | 核心 |
| M11 报告与交付 | Markdown/DOCX/PDF/HTML、IOC defang、渲染质检 | python-docx、Word COM/LibreOffice | `sample-full-analysis-report`、`sample-engine-report`、`report-render-qc`、`docx-fast`、`malware-publication-report`、`professional-report-writing` | 核心 |
| M12 知识沉淀 | 函数级归因、案例索引、检索 | SQLite（空库 + schema） | `fnkb`、`artifact-placement-audit` | 可选 |
| M13 漏洞审计 | 二进制漏洞模式审计 | IDA MCP + DAILA（可选） | `bin-vuln-audit` | 可选 |

## 工具脚本索引

| 脚本 | 位置 | 用途 |
|---|---|---|
| `static_triage.py` | `tools/static/` | 静态体检（哈希/PE 头/节区/熵/导入导出/资源/overlay） |
| `ioc_scan.py` | `tools/static/` | 字符串与 IOC 扫描 |
| `string_xrefs.py` | `tools/static/` | 字符串交叉引用（rel32/imm64） |
| `defang_ioc.py` | `tools/static/` | 报告 IOC defang |
| `pcap_triage.py` | `tools/network/` | pcap 统计、DNS/HTTP、失活判定、告警 |
| `export_mitm_flows.py` | `tools/network/` | 抓包流量导出 |
| `tip_submit_and_poll.py` / `tip_poll.py` / `tip_result_summary.py` | `tools/network/` | 云沙箱异步提交、轮询、摘要（示例适配器） |
| `vm_detonate.py` / `procmon_capture.py` / `collect_artifacts.py` / `guest_session.py` | `tools/dynamic/` | VM 受控执行、Procmon 捕获、证据收集 |
| `validate_rules.py` | `tools/rules/` | YARA/YARA-X 编译与回测、Sigma lint |
| `case_state.py` | `tools/case/` | 案件状态机、跨会话续跑 |
| `md2docx.py` | `tools/case/` | Markdown → DOCX |
| `parse_attk.py` | `tools/forensics/` | ATTK 采集包解析 |
