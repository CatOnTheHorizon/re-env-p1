---
name: sample-full-analysis-report
description: "任意文件 → 全链路样本分析报告的端到端总控流水线：判型路由、静态体检（pefile）、深度逆向（IDA MCP / dnSpy）、双通道动态分析（TIP 云沙箱为主、本地 VMware Debug VM 兜底）、情报富化、YARA/Sigma 规则生成与验证、13 章简体中文 DOCX 报告。用户给出任意可疑文件并要求'分析/出分析报告/类似银狐 wcy 可视化分析报告'时使用。"
---

# 任意文件全链路样本分析报告

## 定位

- 输入：任意单个文件路径（PE / .NET / ELF / 脚本 / Office / PDF / LNK / 容器 / pcap / evtx…），或仅有哈希。
- 输出：`sample-analysis/` 产物目录 + 13 章简体中文 DOCX 报告（对齐天穹参考格式，可选 HTML 可视化版）。
- 本 skill 是**总控编排**：具体能力委托给专项 skill（tip-sample-analysis、vmware-dynamic-analysis、ida-mcp-analyze、dnspy-dotnet-analyze、die-binary-triage、malicious-document-exploit-audit 等；`documents:docx` 仅 zcode 会话可用），不重复实现其流程。
- 仅用于授权的分析场景。分析工作站永远不执行样本。
- 口径（2026-11-10 固化）：用户说"分析样本"默认指完整行为链分析（T2）；若先交付 T1 分诊（哈希/导入表/字符串），必须当场声明"这是 T1 分诊，行为链随后"，分诊结果不得汇报为"已完成分析"，且不等待确认直接续跑。
- **叫法约定（2026-11-13 固化，2026-11-16 扩充）**：用户说「**应急模板报告**」或「**自动化报告**」= 同一件事——用本 skill 的 13 章模板（references/report-template.md，源自 wcy 银狐可视化分析报告）出报告，交付文件名固定为 `应急模板报告.md`（+ `.docx`），章节编号/顺序/置信度与限制声明规则一律照模板；应急场景优先本地沙箱实弹（见 references/dynamic-fusion.md 通道 B）+ TIP 云沙箱并行。

## 流水线总览

```
0 判型路由 → 1 立案与证据保全 → 1.5 TIP 异步提交（秒级，不阻塞）
  ├─ 并行支线：2 静态分析 → 4 深度逆向 → 5 情报富化 → 检测规则草稿
  └─ 并行支线：TIP 云端处理（后台轮询，run_in_background）
→ 汇合点：3c 动态章节（CAPE/IOA/云查杀） → 6 汇总 DOCX 报告
```

各步不需要全部执行：按判型结果裁剪，但**报告里必须写明裁剪了哪些环节及原因**（限制声明）。

**并行纪律（2026-12-08 固化）**：TIP 的处理时间必须与静态/逆向工作重叠，不得前台阻塞等待。

- 压缩包就绪后立即 `tip_submit_and_poll.py <raw目录> <加密zip> --submit-only` 提交，秒级返回，写 `artifacts/raw-tip/tip-task.json`（task_id = 压缩包 SHA256，重复提交幂等）。
- 立刻用 `run_in_background` 启动 `tip_poll.py <task_id> <out.json> --window 1800 --task-file <tip-task.json>` 托管轮询，**禁止前台 while 轮询**。
- 同时推进第 2/4/5/6 步；这些步骤不依赖 TIP 结果。
- **一个 task_id 只允许一个轮询者**（`<out.json>.lock` 守护，陈旧锁 >1h 可用 `--force` 接管）。
- 第 3c 动态章节与家族判定是唯一的汇合点。轮询未完成时：先完成其余章节，报告内写明"动态章节待 TIP 结果补充"并给出 `tip-task.json` 路径与 task_id；结果到达后再补章，**不得用其他通道或推测冒充 TIP 结果**。
- 跨会话续跑：`case_state.py update --tip-task-file <tip-task.json>` 登记后台任务，`case_state.py prompt` 会输出状态与续查指令。

**上下文纪律（2026-12-08 固化）**：单案耗时实测 78% 在模型侧，其中一半是 prefill 重读——上下文一旦上到 30 万 token，每次小工具调用都要付 20~60 秒的首 token 成本。

- 大产物（task result、CAPE/IOA 报告、导出 CSV、日志）**先落盘，再按需 `grep`/`head`/`jq` 取片段**，不要整段打印进上下文。
- 不整段 `cat` skill 或 reference 全文；用 `grep -n -A20` 定位需要的段落。
- 临时脚本用 `Write` 落 `scripts/` 并复用，**不要每次 heredoc `cat > tools/xxx.py`**（一场会话写了 25 个一次性脚本，每份全文留在上下文里）。已存在的能力优先复用：`engine_repro.py`（引擎复现）、`tip-analysis`（TIP 全链路）、`static_triage.py`（体检）、`ioc_scan.py`（IOC）。
- 目标是让单次请求的 input token 保持在 10 万以内；超过时先落盘归档再继续，而不是硬扛。

## 第 0 步：判型路由

- 先判型再动手：用 die-binary-triage（DIE）或 `python scripts/static_triage.py <file>`（非 PE 时也能给出哈希与基础信息）。
- 路由表见 [references/type-routing.md](references/type-routing.md)。要点：
  - 只有哈希 → 先走 `tip-sample-analysis` 的哈希下载通道拿样本。
  - 容器（ZIP/ISO/RAR）→ 7-Zip 解包（只读密码 `infected`/案件密码）→ 对成员递归判型，记录容器→成员关系。
  - pcap/evtx → 分别走 `scripts/pcap_triage.py` 与取证分支，报告模板适用但章节裁剪；evtx 全量分诊用 Hayabusa：`E:/hayabusa/hayabusa-4.4.0-win-x64.exe dfir-timeline -f <evtx> -o <csv> -C --no-wizard -q`（单文件 -f，目录 -d），聚合摘要用 `python tools/hayabusa_triage_summary.py <csv> --out <md>`，产物并入证据时间线章节。精确字段用 `tools\evtx_fast\evtx_oneshot.ps1` 一次导出 JSONL（禁止按 EventID 循环全量扫；已知时间点优先 `-StartTime/-EndTime`，1 GiB/1.5 小时窗口约 1m45s）、`evtx_flatten.py` 展平；需要反复换窗或日志稀疏时才用 `evtx_window.py` 只解析重叠 chunk；后台长任务分片并用 `TaskOutput(block=false)` 轮询。

## 第 1 步：立案与证据保全

- 目录布局见 [references/artifact-layout.md](references/artifact-layout.md)：
  `sample-analysis/{samples, report, scripts, rules, artifacts}`。
- 原始文件只读；先算 MD5/SHA1/SHA256 五件套并记录；一切分析在工作副本上进行。
- 从第一步起维护 `report/样本分析报告.md`（分析中状态），最终由它生成 DOCX。

## 第 2 步：静态分析

- 体检基线：`python scripts/static_triage.py <file> > artifacts/static_triage.md`
  产出哈希五件套、authentihash、PE 头/节区/熵、导入（标注网络导入有无）、导出、资源、版本资源字段、签名目录有无、overlay。
- 字符串与资源：oletools/strings 提取；关注 C2、路径、互斥体、伪装版本资源。
- 行为面预筛（2026-11-17 接入 malcontent）：`E:/malcontent/mal.exe analyze <file>` 给出行为分类判定（impact/process/filesystem/networking/cryptography 等 + 依据 API + 级别），`diff <A> <B>` 做同族两批次行为差异对比；来源标签 `[malcontent]`。注意 yara_x_capi.dll 必须与 exe 同目录（或设 `YARAX_DLL_PATH`）。
- 深度逆向：
  - 原生 PE → **默认无头批处理**：`"C:\Program Files\IDA Professional 9.2\idat.exe" -A -S<脚本> <样本或已有.i64>`（无人值守、可批量，产物文本落盘，不产生界面截图）。
  - GUI 仅用于截图场景：交付物需要 IDA 界面截图时才启动 GUI ida.exe（按 `ida-window-screenshot` 单实例纪律，一次会话拍完所有帧后关闭）；ida-mcp（`ida-mcp-analyze`，默认 localhost:13337）仅在 GUI 已被用户打开时可用（mcp 依赖 GUI 进程在线，实测默认离线），不作为默认入口；若 IDA 未加载样本先用 `ida-skill` 处理加载。
  - .NET → `dnspy-dotnet-analyze`。
  - 壳/混淆 → `modified-upx-unpack` / `vmp-lazy-unpack`。
- 逆向章节固定记录：关键函数索引（地址 + 一句话职责）、关键数据结构（偏移/大小）、解密/解包算法结论。逆向深度随样本波动，报告中写明实际达到的深度（函数级 / 块级 / 特征级）。
- 图示形式按解释力选择：代码级证据用真实 IDA 伪代码/反汇编；跨函数/协议/状态机/加载链优先流程图或时序图；动态行为用系统/沙箱截图；IOC/配置用表格。不要为了让每章都有图而堆 IDA 截图；流程图须标示意图，不得伪造代码/日志/UI。**图必须跟进对应的行为/流程小节，禁止单独设“关键代码证据/截图汇总”章节集中放图**；每张图前先用一段文字说明它证明的行为。（2026-11-18 固化）
- 机制类争议（时间戳伪造、反 VM、反调试）在样本已到手时先做静态能力核查（API 面/导入表），**阴性结论同样是强证据**；magic number/常量语义（CPUID 特性位等）查权威资料或实验验证后才可定性，直觉判断标"待验证"。（2026-11-10 固化，方法详见 `~/ai-brain/reference/sample-analysis-playbook.md` §3）

## 第 3 步：动态分析（双通道融合）

规范见 [references/dynamic-fusion.md](references/dynamic-fusion.md)。该步拆成三段，3a/3b 在第 1 步后立即执行：

- **3a 提交（秒级）**：按 `tip-sample-analysis` 准备加密压缩包 → `tip_submit_and_poll.py <raw目录> <zip> --submit-only`。成功后立即把 `tip-task.json` 登记进 `state.json`（`--tip-task-file`）。
- **3b 后台轮询**：`run_in_background` 跑 `tip_poll.py <task_id> <out.json> --window 1800 --task-file <tip-task.json>`，退出码 0 完成 / 2 未完成可续查。轮询进行时继续第 2/4/5/6 步，不要空等。
- **3c 汇合（等结果）**：动态章节写作与家族判定。此为唯一汇合点；结果未到先写其余章节并声明待补。
- **通道 A（主）：TIP 云沙箱**。上传 → task_id → 下载 `cape_report` / `ioa_report` / `static_strings`；task result 的逐引擎结果即"云查杀"数据源。
- **通道 B（兜底/深度）：本地 VMware Debug VM**。按 `vmware-dynamic-analysis` + `guest-malware-dynamic-analysis`：快照验证 → Procmon/Sysmon/抓包/PE-sieve 监控先行 → 受控执行 → 证据收集与恢复。通道 B 不依赖 TIP，可在 3b 期间并行执行。
- 通道 B 后处理（本 skill 提供的脚本）：
  - `python scripts/pcap_triage.py <pcap> > artifacts/pcap_triage.md` —— 协议统计、端口分布、DNS、HTTP 请求、SYN/RST 失活判定、启发式告警（高危 TLD、裸 IP HTTP）。
  - 内存 dump → 先 Volatility 3 做进程/命令行/注入面：`E:/volatility3/vol.cmd -f <dump> windows.info`、`windows.pslist`、`windows.cmdline`、`windows.malfind`（v2.28.2，2026-11-17 接入；符号表首次联网下载走系统代理）；再 `python scripts/validate_rules.py --rule rules/xx.yar --scan <dump_dir>` 做转储回测。
- 融合红线：所有行为证据行打来源标签（`[云查杀][CAPE][IOA][TIP情报][VM][pcap][Sysmon][Procmon][dump-YARA][逆向][WHOIS][公开情报][推断]`）；两通道冲突时并列表述并分析差异，不得悄悄择一；某通道不可用时写明，不得用另一通道结果冒充。

## 第 4 步：情报富化

- 优先 TIP 侧：`python scripts/tip_result_summary.py <task_result.json> > artifacts/tip_summary.md`（引擎检出表 + 报告 URL + 错误记录为限制）。
- 公开来源：WebSearch 按家族名/哈希/C2 检索厂商报告（安天、奇安信、The Hacker News、ReliaQuest、Group-IB 等），逐条记录来源与日期。
- 域名注册：`C:\Windows\SysinternalsSuite\whois.exe <domain>`。
- passive DNS / 历史 A 记录依赖 TIP 字段，缺失时列入报告限制，不得臆造。
- 归因只写到"家族 / 分支"层；五源交叉验证（云查杀、威胁情报哈希、YARA、行为关联、网络情报）分别记录各源结论，全部一致才允许写"判定为家族 X"。

## 第 5 步：检测规则生成与验证

- YARA：特征取自静态/逆向结论（常量、反沙箱门序列、配置标记）。
  验证：`python scripts/validate_rules.py --rule rules/xx.yar --target <sample> --clean-dir rules/known-clean`
  脚本自动：yara-python 编译 + 样本命中验证 + 干净库误报回测 + dump 批量扫描（--scan）；已安装 `yara-x` Python 绑定（pip），自动做 YARA-X 双引擎编译与扫描比对。
- Sigma：行为规则先 `scripts/validate_rules.py --sigma xx.yml`（内部调 `sigma check` 做结构 lint）。
  **注意：`sigma check` 不校验字段与类别的匹配**（已实测：process_creation 下写 TargetObject 不报错）。必须人工对照 [references/type-routing.md](references/type-routing.md) 末尾的"Sigma 字段-类别映射表"逐字段核对——历史教训：参考报告的 Sigma 规则就存在 process_creation 配 TargetObject 的类别错配。
- 命名规范：`MAL_<CRIME|APT>_<家族>_<平台>_<角色>_<MonYY>`，meta 含 description/author/date/hash/family。

## 第 6 步：汇总 DOCX 报告

- 结构与措辞：[references/report-template.md](references/report-template.md)（13 章）。置信度与限制声明为必填项。
- 全部 IOC defang：`python scripts/defang_ioc.py report/样本分析报告.md`（原位替换前先备份）。
- DOCX 生成：zcode 会话用 `documents:docx` 插件；codex/dsh 会话用 python-docx 或 pandoc 从 `report/样本分析报告.md` 生成（共享 skill 库无 office-docx 类技能，勿引用）。
- **报告阶段另起会话**：第 0–5 步的结论、IOC、时间线、限制写到 `report/findings.md`（模板见 [references/findings-handoff.md](references/findings-handoff.md)）后，另起会话只带 findings + 模板生成 DOCX；不要带着数小时的分析历史继续写报告，主上下文目标 <200k tokens。阶段边界用 `python scripts/case_state.py init/update` 维护 `state.json`，`prompt` 直接输出新会话开场白。
- **一次渲染验收**：生成后运行 `python skills\report-render-qc\scripts\report_qc.py <docx>`；它一次完成 postcheck、DOCX→PDF、逐页 PNG、空白/近空白页与页面边缘越界检测。只修它报的页，再把 `page_pngs` 一次性交给 `documents:visual-judge`；禁止逐页 Read + 逐页模型往返，视觉验收每份只做一轮。
- 若 `documents:visual-judge` 报 `provider-not-found`，不要静默改由主模型逐页读图：先修 provider（agent 定义里的 `model:` 必须指向当前可用模型），或明确告知用户后中止视觉验收。
- **发布自动化（2026-10-30 固化）**：
  - `python scripts/md2docx.py <report.md> <out.docx> <图片基目录>` —— md→DOCX（标题层级/GFM 表格/图片自适应宽/代码块/粗体，python-docx 实现，跨环境可用）。
  - `python scripts/publish_to_feishu.py --md <report.md> --title "<标题>" --images-dir <截图目录>` —— 一键发布飞书云文档：代码块感知转义、图片行→占位符→media-insert→block_move_after 归位→占位符清理→img 计数校验。依赖 lark-cli user 登录；media-insert 输出含进度文本，脚本按尾段 JSON 解析。
  - docx→pdf 渲染验收：LibreOffice 损坏（连 --version 静默失败）时直接用 Word COM（`SaveAs2 FileFormat=17`），不要反复试 LO。
- 客户可见版本：不得包含内部端点、task_id、API 密钥、分析机本机路径（继承 tip-sample-analysis 红线）。

## 红线

- 样本只在授权隔离环境执行（TIP 云端或 Debug VM）；工作站仅静态。
- 空/不支持的引擎结果 ≠ clean；情报家族标签 ≠ 本地行为证据；规则命中 ≠ 持久化成功。
- API key、压缩包密码不进入任何产物、日志或报告。
- 报告限制声明必填场景：C2 失活、二阶段未落地、passive DNS 缺失、通道不可用、逆向深度有限。
- 行为覆盖表必附（2026-11-10 固化）：按 `~/ai-brain/reference/sample-analysis-playbook.md` §2 逐项标注"已分析/不适用/未覆盖"；跨进程操作（远程线程/注入）为必查项，"完整分析"不得漏项，漏项在报告内自曝。
- **导入表缺项 ≠ 无能力**（2026-11-18 固化）：注入/跨进程能力判断不能只看 `VirtualAllocEx`/`WriteProcessMemory`/`CreateRemoteThread` 是否在导入表；必须检查字符串错误串、`GetProcAddress`/`LoadLibraryExW` 动态解析、`syscall`/`Nt*` 调用、`CreateProcessW`/`OpenProcess` 后的远程分配-写入-改权限-远程线程/APC 组合，以及 C2 按需触发（沙箱未下发 ≠ 不存在）。阴性结论只能写"静态导入层未见/本次动态未观测"，不能写"不具备该能力"。

## 脚本速查

```bash
S=skills\sample-full-analysis-report\scripts
python $S/static_triage.py <file>                # 静态体检 → markdown
python $S/ioc_scan.py <file>                     # 字符串/IOC 扫描 → markdown
python $S/string_xrefs.py <file> <探针串...>      # 暴力 rel32/imm64 字符串交叉引用（块级逆向）
python $S/pcap_triage.py <pcap>                  # tshark 网络统计 → markdown
python $S/validate_rules.py --rule r.yar --target f.exe --clean-dir rules/known-clean
python $S/validate_rules.py --sigma r.yml        # sigma lint
python $S/defang_ioc.py <file.md>                # IOC defang（输出 stdout）
python $S/tip_submit_and_poll.py <raw目录> <加密zip> --submit-only  # 异步提交（推荐，秒级）
python $S/tip_submit_and_poll.py <raw目录> <加密zip> [窗口秒]      # 提交+前台轮询（兼容旧用法）
python $S/tip_poll.py <task_id> <out.json> [--window 1800] [--task-file tip-task.json]  # 后台轮询
python $S/tip_result_summary.py <task_result.json>  # TIP 结果 → markdown
python $S/case_state.py init --case-dir <case_dir> --case-id SR-xxx   # 建 state.json + findings.md
python $S/case_state.py update --case-dir <case_dir> --phase report --add-next "生成 DOCX"
python $S/case_state.py update --case-dir <case_dir> --tip-task-file <raw目录>/tip-task.json  # 登记后台 TIP 任务
python $S/case_state.py prompt --case-dir <case_dir>  # 输出新会话开场白（含 TIP 后台任务状态）
python skills\md-l3-escalation\scripts\engine_repro.py <sample> --json <out>  # 逐引擎复现（MD本地/趋势/TIP）
```

> TIP 提交前置：AES-256 密码压缩包（保留原始文件名；密码取 `~/.codex/memory/credentials.md` 默认压缩包密码条目，或案件指定）；
> 异步模式：`--submit-only` 秒级返回 + `run_in_background` 托管 `tip_poll.py`（默认窗口 1800s，可反复续查），
> 轮询期间并行做静态/逆向；前台 540s 轮询仅为兼容保留，新流程不再使用。
