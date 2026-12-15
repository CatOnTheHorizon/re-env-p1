# ATTK Linux 分析 Skill

一个用于分析 Linux ATTK (Anti-Threat Toolkit) 日志收集包的 Skill，自动检测安全威胁、恶意行为和攻击痕迹。

---

## 功能特性

- 🔍 **全面分析**：覆盖 6 大数据模块（进程、网络、启动项、系统、文件扫描、枚举）
- 🎯 **威胁检测**：基于 MITRE ATT&CK 框架，检测持久化、C2、权限提升等攻击行为
- 📊 **双格式报告**：同时输出 JSON（结构化）和 Markdown（可读）报告
- 🔗 **关联分析**：自动发现跨模块的关联威胁
- 🧬 **IoC 提取**：自动提取威胁指标（IP、域名、文件、哈希）

---

## 安装

### 方法 1：直接复制

```bash
# Windows
xcopy /E /I skill\attk-linux-analyze C:\Users\%USERNAME%\.agents\skills\attk-linux-analyze

# Linux/macOS
cp -r skill/attk-linux-analyze ~/.agents/skills/
```

### 方法 2：克隆（如果从 Git 仓库安装）

```bash
cd ~/.agents/skills/
git clone <repository-url> attk-linux-analyze
```

### 验证安装

```
目录结构应为：
~/.agents/skills/attk-linux-analyze/
├── SKILL.md
├── README.md
├── WORKFLOW.md
├── prompts/
│   ├── analyze-system.md
│   └── analyze-modules/
│       ├── process.md
│       ├── network.md
│       ├── autorun.md
│       ├── system.md
│       ├── filescan.md
│       └── enum.md
├── knowledge/
│   ├── attk-structure.md
│   └── threat-patterns.md
├── templates/
│   ├── report-schema.json
│   └── report.md.j2
└── examples/
    ├── sample-report.json
    └── sample-report.md
```

---

## 使用方法

### 基本用法

```
/attk-linux-analyze <压缩包路径>
```

### 示例

```
用户: /attk-linux-analyze F:\Cases\2026030100010373.tar.gz

Agent: 正在分析 ATTK 日志包...

[解压] 解压到 F:\Cases\2026030100010373\
[验证] 确认目录结构有效
[提取] 主机: localhost.localdomain (10.6.35.28)
[分析] Process 模块... 发现 2 个异常
[分析] Network 模块... 发现 2 个异常
[分析] Autorun 模块... 正常
[分析] System 模块... 发现 1 个异常
[分析] Filescan 模块... 正常
[分析] Enum 模块... 正常
[关联] 执行跨模块关联分析
[评估] 整体风险等级: HIGH
[生成] 输出报告

✅ 分析完成！

📊 风险等级: 🟠 HIGH
📋 发现总数: 5

🔴 高危发现:
1. [PROC-001] 检测到大量 socat 端口转发进程 (108.165.147.57:8080)
2. [NET-001] 存在大量到外部 IP 的 ESTABLISHED 连接
3. [NET-002] 检测到 SYN_SENT 状态的异常连接 (146.70.79.17:443)

报告已保存:
- F:\Cases\attk_report.json
- F:\Cases\attk_report.md
```

### 触发词

以下任意方式都可以触发分析：

- `/attk-linux-analyze <路径>`
- `分析这个 linux attk: <路径>`
- `检查这个 linux 日志包: <路径>`
- `帮我分析这个压缩包: <路径>`

---

## 输出说明

### JSON 报告 (attk_report.json)

结构化数据报告，适合：
- 自动化处理
- 集成到 SIEM 系统
- 后续分析脚本

主要字段：
```json
{
  "summary": { /* 摘要信息 */ },
  "modules": { /* 各模块分析结果 */ },
  "correlations": [ /* 关联分析 */ ],
  "mitre_attack_mapping": [ /* ATT&CK 映射 */ ],
  "recommendations": [ /* 处置建议 */ ],
  "ioc_indicators": { /* 威胁指标 */ }
}
```

### Markdown 报告 (attk_report.md)

人类可读报告，适合：
- 直接阅读
- 分享给管理层
- 存档记录

包含：
- 📋 基本信息
- 🎯 风险评估
- 📝 执行摘要
- 🔍 详细发现
- 🔗 关联分析
- 📊 MITRE ATT&CK 映射
- 💡 处置建议
- 🧬 威胁指标
- 📜 攻击时间线

---

## 分析模块

| 模块 | 数据来源 | 检测重点 |
|------|----------|----------|
| **process** | ps_*.out, jobs_*.out | 可疑进程、反弹 shell、挖矿程序 |
| **network** | netstat_*.out, ifconfig_*.out | 异常连接、端口转发、DNS 劫持 |
| **autorun** | crontab, rc.local, init.d | 持久化、定时任务、启动项 |
| **system** | passwd, sudoers, kernel | 用户异常、权限提升、内核模块 |
| **filescan** | quarantine_report.xml | 已隔离威胁、文件篡改 |
| **enum** | file_info.out, rpm/*.out | 文件完整性、包篡改 |

---

## 风险等级

| 等级 | 说明 | 处理优先级 |
|------|------|------------|
| 🔴 **Critical** | 确认的入侵、活跃攻击 | 立即处理 |
| 🟠 **High** | 高风险威胁 | 24小时内 |
| 🟡 **Medium** | 可疑行为 | 72小时内 |
| 🟢 **Low** | 轻微异常 | 一周内 |
| ℹ️ **Info** | 信息性发现 | 可选 |

---

## 置信度评分

每个发现都有 1-10 的置信度：

- **9-10**: 明确的恶意行为
- **7-8**: 高度可疑
- **5-6**: 中度可疑，需人工确认
- **3-4**: 低度可疑
- **1-2**: 仅供参考

---

## 自定义

### 添加自定义检测规则

编辑 `knowledge/threat-patterns.md`，添加新的威胁模式：

```markdown
### X.X 新威胁类型

**ATT&CK**: TXXXX

**关联模块**: process

**检测要点**:
- 特征 1
- 特征 2

**恶意模式示例**:
```bash
恶意命令示例
```

**严重性**: high
**置信度基准**: 7-9
```

### 修改报告模板

- JSON 格式：编辑 `templates/report-schema.json`
- Markdown 格式：编辑 `templates/report.md.j2`（Jinja2 模板）

---

## 常见问题

### Q: 支持哪些 ATTK 版本？

A: 目前支持 ATTK 1.5 版本的 Linux 日志包。

### Q: 分析需要多长时间？

A: 取决于日志包大小，通常 2-5 分钟。

### Q: 结果准确吗？

A: 分析结果由 LLM 生成，建议由专业安全人员复核确认。

### Q: 支持 Windows ATTK 包吗？

A: Linux 包由本 Skill 分析；Windows 包请使用 `attk-win-analyze`。

### Q: 如何处理大文件？

A: 对于大型日志包，系统会自动采样关键部分进行分析。

---

## 技术架构

```
用户输入 (attk.tar.gz)
        ↓
    解压与解析
        ↓
   ┌────┴────┐
   │ 模块分析 │ (6个模块并行)
   └────┬────┘
        ↓
   关联分析
        ↓
   风险评估
        ↓
   ┌────┴────┐
   │ 报告生成 │ (JSON + Markdown)
   └─────────┘
```

---

## 更新日志

### v1.0.0 (2026-03-02)
- 初始版本
- 支持 6 大模块分析
- 支持 JSON 和 Markdown 报告
- 支持 MITRE ATT&CK 映射

---

## 许可证

MIT License

---

## 贡献

欢迎提交 Issue 和 Pull Request！

---

## 联系方式

如有问题或建议，请提交 Issue。
