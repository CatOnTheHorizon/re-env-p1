# ATTK 分析工作流

本文档定义 ATTK Linux 日志分析的完整工作流程。

---

## ⚠️ 强制要求

**在执行任何分析前，必须确认以下要求：**

1. **必须分析所有 6 个模块**：
   - process（进程）
   - network（网络）
   - autorun（启动项）
   - system（系统）
   - filescan（文件扫描）
   - enum（枚举）

2. **每个模块必须输出结果**：
   - 即使没有发现异常，也要输出 `findings: []` 和 `analysis_details`
   - 说明检查了哪些文件、分析了什么内容、为什么判定正常
   - 禁止跳过任何模块

3. **必须生成报告文件**：
   - `attk_report.json` - JSON 格式结构化报告
   - `attk_report.md` - Markdown 格式可读报告
   - 报告必须输出到压缩包所在目录

4. **完成清单**（分析结束后必须确认）：
   - [ ] process 模块已分析并输出结果
   - [ ] network 模块已分析并输出结果
   - [ ] autorun 模块已分析并输出结果
   - [ ] system 模块已分析并输出结果
   - [ ] filescan 模块已分析并输出结果
   - [ ] enum 模块已分析并输出结果
   - [ ] attk_report.json 已生成
   - [ ] attk_report.md 已生成
   - [ ] 已向用户报告文件路径

---

## 概览

```
┌─────────────────────────────────────────────────────────────┐
│  输入: attk 压缩包 (.tar.gz)                                  │
└─────────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│  阶段 1: 解压与解析                                          │
│  - 解压到临时目录                                            │
│  - 验证目录结构                                              │
│  - 提取 SUMMARY 信息                                         │
└─────────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│  阶段 2: 模块分析                                            │
│  - Process 模块分析                                          │
│  - Network 模块分析                                          │
│  - Autorun 模块分析                                          │
│  - System 模块分析                                           │
│  - Filescan 模块分析                                         │
│  - Enum 模块分析                                             │
└─────────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│  阶段 3: 综合分析                                            │
│  - 跨模块关联分析                                            │
│  - 风险等级评估                                              │
│  - MITRE ATT&CK 映射                                         │
└─────────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│  阶段 4: 报告生成                                            │
│  - 生成 JSON 报告                                            │
│  - 生成 Markdown 报告                                        │
│  - 提取 IoC 指标                                             │
└─────────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│  输出:                                                       │
│  - attk_report.json                                          │
│  - attk_report.md                                            │
└─────────────────────────────────────────────────────────────┘
```

---

## 阶段 1: 解压与解析

### 1.1 解压压缩包

**输入**: 用户提供的 `.tar.gz` 文件路径

**操作**:
1. 验证文件存在
2. 验证文件格式 (`.tar.gz`)
3. 解压到临时目录或指定目录

**验证**:
- 确认解压成功
- 确认存在 `SUMMARY` 文件

**错误处理**:
- 文件不存在 → 报错并退出
- 解压失败 → 报错并退出
- 格式不正确 → 报错并退出

### 1.2 验证目录结构

**检查项**:
- [ ] SUMMARY 文件存在
- [ ] 至少一个模块目录存在 (process, network, autorun, system, filescan, enum)

**输出**: 确认有效的模块列表

### 1.3 提取 SUMMARY 信息

**提取字段**:
- hostname
- ip_address
- os_version
- kernel_version
- collection_time

**操作**: 读取 `SUMMARY` 文件，解析关键字段

---

## 阶段 2: 模块分析

对每个模块执行以下流程：

### 2.1 读取模块文件

**操作**:
1. 确定模块对应的文件列表
2. 读取所有相关文件内容
3. 处理编码问题

### 2.2 调用分析 Prompt

**操作**:
1. 加载模块分析 prompt (`prompts/analyze-modules/{module}.md`)
2. 构建完整 prompt（系统 prompt + 模块 prompt + 文件内容）
3. 调用 LLM 进行分析
4. 解析 LLM 返回的 JSON 结果

**输出**: 模块分析结果 (JSON)

### 2.3 收集结果

**操作**: 将各模块分析结果汇总

---

## 模块分析顺序

建议按以下顺序分析，以便进行关联：

| 顺序 | 模块 | 原因 |
|------|------|------|
| 1 | process | 进程是最直接的可疑行为表现 |
| 2 | network | 网络连接需要与进程关联 |
| 3 | autorun | 持久化机制与进程关联 |
| 4 | system | 系统配置需要综合判断 |
| 5 | filescan | 扫描结果相对独立 |
| 6 | enum | 文件信息用于验证 |

---

## 阶段 3: 综合分析

### 3.1 跨模块关联分析

**关联类型**:

| 类型 | 说明 | 示例 |
|------|------|------|
| process_network | 进程与网络连接关联 | socat 进程对应 8080 端口监听 |
| autorun_process | 启动项与进程关联 | crontab 任务对应运行中的进程 |
| system_process | 用户与进程关联 | 异常用户启动的进程 |
| enum_process | 文件与进程关联 | 被篡改的系统文件对应进程 |

**操作**:
1. 遍历所有发现
2. 提取关联键（PID、用户、路径等）
3. 建立关联关系
4. 生成关联分析报告

### 3.2 风险等级评估

**评估逻辑**:

```
整体风险 = max(所有发现的严重性)

特殊情况：
- 如果有 critical 发现 → 整体 critical
- 如果有 3+ high 发现 → 整体 critical
- 如果有 5+ medium 发现 → 整体 high
```

### 3.3 MITRE ATT&CK 映射

**操作**:
1. 收集所有发现的 mitre_attack 字段
2. 去重并聚合
3. 生成战术-技术映射表

---

## 阶段 4: 报告生成

### 4.1 生成 JSON 报告

**操作**:
1. 汇总所有分析结果
2. 按 `templates/report-schema.json` 结构组装
3. 输出到 `attk_report.json`

### 4.2 生成 Markdown 报告

**操作**:
1. 使用 `templates/report.md.j2` 模板
2. 填充分析结果
3. 输出到 `attk_report.md`

### 4.3 提取 IoC 指标

**提取内容**:
- 可疑 IP 地址
- 可疑域名
- 可疑文件路径
- 可疑进程名
- 文件哈希

---

## Prompt 构建规范

### 系统 Prompt 结构

```
[analyze-system.md 内容]

[analyze-modules/{module}.md 内容]

## 待分析的文件内容

[文件1 内容]
[文件2 内容]
...

## 输出要求

请严格按照 JSON 格式输出分析结果。
```

### Token 管理

| 模块 | 预估 Token |
|------|------------|
| process | 3,000 - 8,000 |
| network | 2,000 - 5,000 |
| autorun | 1,000 - 3,000 |
| system | 2,000 - 5,000 |
| filescan | 500 - 1,000 |
| enum | 3,000 - 10,000 |

**优化策略**:
- 对于大文件，提取关键部分
- 对 enum/file_info.out 进行采样
- 分批处理大型数据

---

## 错误处理

### 文件读取错误

```python
try:
    content = read_file(path)
except FileNotFoundError:
    # 记录警告，继续分析其他文件
    log_warning(f"文件不存在: {path}")
except UnicodeDecodeError:
    # 尝试其他编码
    content = read_file(path, encoding='latin-1')
```

### LLM 调用错误

```python
try:
    result = call_llm(prompt)
    parsed = parse_json(result)
except JSONDecodeError:
    # 尝试修复 JSON
    parsed = repair_json(result)
except LLMError:
    # 标记模块分析失败
    module_result = {"status": "error", "error": str(e)}
```

### 验证错误

```python
def validate_report(report):
    errors = []
    if not report.get("summary"):
        errors.append("缺少 summary")
    if report["summary"]["risk_level"] not in RISK_LEVELS:
        errors.append("无效的风险等级")
    return errors
```

---

## 性能优化

### 并行处理

模块分析可以并行执行，但需要保证：
- 每个模块的分析独立
- 结果汇总时处理依赖

### 缓存策略

- 缓存已读取的文件内容
- 缓存 LLM 分析结果（相同输入）

---

## 输出文件

### 文件命名

```
{output_dir}/
├── attk_report.json      # JSON 格式报告
├── attk_report.md        # Markdown 格式报告
└── attk_extracted/       # 解压后的文件（可选保留）
```

### 文件格式

**JSON**:
- UTF-8 编码
- 缩进 2 空格
- 符合 report-schema.json

**Markdown**:
- UTF-8 编码
- GFM (GitHub Flavored Markdown) 格式

---

## 调用示例

### 完整流程调用

```
用户: /attk-linux-analyze F:\Cases\2026030100010373.tar.gz

Agent:
1. [解压] 解压到 F:\Cases\2026030100010373\
2. [验证] 确认目录结构有效
3. [提取] 从 SUMMARY 提取主机信息
4. [分析] Process 模块...
5. [分析] Network 模块...
6. [分析] Autorun 模块...
7. [分析] System 模块...
8. [分析] Filescan 模块...
9. [分析] Enum 模块...
10. [关联] 执行跨模块关联分析
11. [评估] 计算整体风险等级
12. [生成] 输出 JSON 报告
13. [生成] 输出 Markdown 报告

✅ 分析完成！
```

---

## 质量保证

### 分析质量检查

- [ ] 所有模块都已分析
- [ ] 每个发现都有证据支持
- [ ] 置信度评分合理
- [ ] 严重性评估一致
- [ ] MITRE ATT&CK 映射正确

### 报告质量检查

- [ ] JSON 格式正确
- [ ] Markdown 渲染正常
- [ ] 无遗漏字段
- [ ] IoC 完整提取

---

## 附录

### 模块文件映射

| 模块 | 文件列表 |
|------|----------|
| process | ps_auxw.out, ps_-elf.out, jobs_-l.out |
| network | netstat_-avpeW.out, netstat_-rn.out, netstat_-s.out, ifconfig_-a.out, ip_addr.out, ip_link.out, ip_route.out, ip_rule.out, arp_-a.out, route_-nv.out, hosts |
| autorun | etc/crontab, etc/cron.d/*, etc/cron.hourly/*, etc/cron.daily/*, etc/cron.weekly/*, etc/cron.monthly/*, etc/rc.local, etc/rc.d/rc.local, etc/inittab, etc/init.d/*, etc/rc.d/init.d/*, var/log/cron |
| system | user/passwd, user/group, user/sudoers, user/who_-a.out, kernel/lsmod.out, kernel/module/*.out, disks/*, uname_-a.out, stat_ssh_host_key.out |
| filescan | quarantine_report.xml, tmbrfix_ptn.log, tmbrfix_scan.log |
| enum | enum_file.out, file_info.out, rpm/crontabs.out, rpm/kernel.out |
