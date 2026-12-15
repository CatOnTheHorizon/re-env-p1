---
name: bin-vuln-audit
description: AI-assisted binary vulnerability audit workflow on top of IDA MCP and DAILA. Use when auditing a native binary for exploitable patterns (memory safety, command injection, deserialization, hardcoded credentials), validating hypotheses, or producing a vulnerability assessment for a local/authorized target. Routes between die-binary-triage, unpacking, ida-mcp-analyze, and dynamic verification.
metadata:
  short-description: Binary vulnerability audit via IDA MCP + DAILA
---

# Binary Vulnerability Audit (bin-vuln-audit)

AI 辅助二进制漏洞审计工作流。**仅用于本地授权目标**（自有样本、授权测试、CTF 靶题）。
这是对现有逆向链（die-binary-triage → 脱壳 → ida-skill/ida-mcp-analyze → 动态分析）的
"漏洞发现"层扩展，不替代它们。

## 前置检查

1. 二进制格式/加固未知 → 先走 `die-binary-triage`，必要时 `modified-upx-unpack`。
2. IDA GUI 已打开样本 → 用 `ida-mcp-analyze`（http://localhost:13337/mcp）。
   未打开 → `ida-skill` headless。
3. DAILA 插件已装（dailalib，IDA Edit→Plugins→DAILA）→ 可直接用其函数级
   漏洞提示/摘要；VarBERT 本地模式离线可用（LiteLLM 需 API key，智谱 OpenAI 兼容端点可配）。

## 工作流（假设 → 验证 → 报告）

### Phase 1 攻击面盘点（机械收集，不臆测）
通过 IDA MCP 批量拉取：
- imports 中危险 API：`strcpy/strcat/sprintf/gets/memcpy(w)/lstrcpy/CreateProcess/ShellExecute/system/popen/WinExec/regsvr`、`recv/recvfrom/InternetReadFile/RegQueryValueEx`（输入源）、`MD5/AES/Base64/CryptStringToBinary`（密钥/编码线索）
- 字符串窗口：URL/IP/路径/命令模板/`%s` 格式串直拼、硬编码口令候选
- 导出函数/命令行参数解析（`GetCommandLine/argv` 分支）
- DAILA summarize/find-vulns（若启用）作为初筛信号，**必须人工核对证据**

### Phase 2 假设生成（每条假设必须可证伪）
按模板记录：`H#：<漏洞类型> | 触发路径：<source→sink 调用链> | 前置条件：<输入如何到达> | 验证方式：<静态证据 or 动态 PoC>`
来源 sink 优先级：用户可控数据（文件/网络/注册表/命令行/环境变量）→ 长度未校验的拷贝 → 格式化函数第一参 → 拼接命令执行。

### Phase 3 验证（分层，不过度声称）
- **静态验证**：IDA MCP 拉伪代码+反汇编，确认 (a) source 真可控 (b) 边界检查缺失/可绕过 (c) sink 调用约定匹配。反编译只是参考，关键判断要看汇编。
- **动态验证**（可选，隔离环境）：VMware VM 内 x64dbg/WinDbg 断 sink，
  构造输入确认到达； NEVER 在宿主执行样本 —— 走 `vmware-dynamic-analysis`。
- 写中文注释进 IDB（`idc.set_cmt`），函数 rename 用 ASCII 语义名——按 `ida-skill` 的「理解即标注」纪律。

### Phase 4 报告
每条发现：类型 / CVSS 粗估 / 调用链（函数地址+offset）/ 触发条件 / PoC（若动态验证）/ 修复建议。
落盘 `projects\pentest-ai\reports\`（保留目录结构），方法论结论沉淀 ai-brain。
图证据按「哪种图最能说明问题」选择：调用链用流程图/表格，不要为凑数截 IDA 图。

## 红线
- 只审计授权目标；样本执行只在隔离 VM。
- DAILA/LLM 的漏洞提示是**线索不是结论**，报告只写有证据支撑的发现。
- 不把客户敏感样本喂给云端 LLM：敏感目标用 VarBERT 本地模式或纯静态流程。

## 相关 skill
die-binary-triage · modified-upx-unpack · ida-skill · ida-mcp-analyze ·
ida-window-screenshot · dnspy-dotnet-analyze（.NET 目标走那边）·
guest-malware-dynamic-analysis / vmware-dynamic-analysis（动态）·
rea-framework-routing（跨目标路由）
