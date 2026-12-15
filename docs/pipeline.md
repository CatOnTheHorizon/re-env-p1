# 十段流水线与产物规范

## 流水线总览

```
0 判型路由 → 1 立案与证据保全 → 2 静态体检 → 3 深度逆向 → 4 脱壳反混淆
     → 5 动态分析/调试（云沙箱 + 本地 VM 双通道）
     → 6 取证/情报富化 → 7 规则生成验证 → 8 报告交付 → 9 沉淀复盘
```

各步按判型结果裁剪，但报告中必须写明裁剪了哪些环节及原因。

---

## 第 0 步：判型路由

- 用 Detect It Easy 或 `python tools\static\static_triage.py <file>` 判型。
- 只有哈希：先走样本下载通道（需要配置沙箱/情报凭据）。
- 容器（ZIP/ISO/RAR）：7-Zip 解包后对成员递归判型，记录容器到成员关系。
- pcap：`python tools\network\pcap_triage.py <pcap>`。
- evtx：Hayabusa 生成时间线，`evtx_fast` 或 PowerShell 导出精确字段。

## 第 1 步：立案与证据保全

- 目录：`cases/<case-id>/{samples,report,scripts,rules,artifacts}`。
- 原始文件只读；先算 MD5/SHA1/SHA256 五件套；分析在工作副本上进行。
- 持续维护 `report/样本分析报告.md`，最终由它生成 DOCX。

## 第 2 步：静态分析

- 体检：`python tools\static\static_triage.py <file> > artifacts\static_triage.md`
- 字符串与 IOC：`python tools\static\ioc_scan.py <file> > artifacts\ioc_scan.md`
- 交叉引用：`python tools\static\string_xrefs.py <file> <探针串...>`
- 深度逆向：原生 PE 用 Ghidra（默认）或 IDA；.NET 用 dnSpy；壳/混淆走脱壳 Skill。
- 记录：关键函数索引（地址 + 职责）、关键数据结构、解密/解包算法。

## 第 3 步：脱壳与反混淆

- UPX 变种：`modified-upx-unpack`
- VMProtect 3.x：`vmp-lazy-unpack`
- 记录 OEP、IAT 恢复方式、还原后的哈希。

## 第 4 步：动态分析（双通道）

- 通道 A（云沙箱，可选）：提交加密压缩包 → 后台轮询 → 下载 CAPE/IOA/静态结果。
- 通道 B（本地 VM，默认）：VMware/VirtualBox Debug VM 快照 → Procmon/Sysmon/PE-sieve 监控 → 受控执行 → 收集证据 → 恢复快照。
- 融合红线：所有行为证据打来源标签；两通道冲突并列表述；通道不可用要写明。

## 第 5 步：取证与情报富化

- 流量：`python tools\network\pcap_triage.py <pcap>`
- 内存：Volatility 3 的 `windows.info/pslist/cmdline/malfind`
- 事件日志：Hayabusa → 时间线；IOC 扫描
- 情报：公开检索 + 可选情报源适配器；逐条记录来源与日期
- 归因只写到家族/分支层；多源交叉验证后下结论

## 第 6 步：规则生成与验证

- YARA：`python tools\rules\validate_rules.py --rule rules\xx.yar --target <sample> --clean-dir rules\known-clean`
- Sigma：`python tools\rules\validate_rules.py --sigma rules\xx.yml`
- 命名：`MAL_<CRIME|APT>_<family>_<platform>_<role>_<MonYY>`

## 第 7 步：报告

- 结构：13 章模板（见 `skills\core\sample-full-analysis-report\references\report-template.md`）
- IOC defang：`python tools\static\defang_ioc.py report\样本分析报告.md`
- Markdown → DOCX：`python tools\case\md2docx.py <in.md> <out.docx> [image_base_dir]`
- 渲染质检：`report-render-qc` 或 `docs` 中的 QC 流程
- 报告必填：置信度、限制声明、行为覆盖表、IOC 表

## 第 8 步：沉淀（可选）

- `fnkb ingest` 写入函数级归因库
- 案件状态：`python tools\case\case_state.py init/update/prompt`

---

## 产物目录

```
cases/<case-id>/
├─ samples/        # 原始样本（只读）
├─ report/         # 分析中 Markdown 与最终报告
├─ scripts/        # 本案临时脚本
├─ rules/          # YARA / Sigma 草稿与回测
└─ artifacts/      # 静态体检、云沙箱结果、抓包、dump、截图
```

## 证据来源标签

`[云查杀] [CAPE] [IOA] [TIP情报] [VM] [pcap] [Sysmon] [Procmon] [dump-YARA] [逆向] [WHOIS] [公开情报] [推断]`
