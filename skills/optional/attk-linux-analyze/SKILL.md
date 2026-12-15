---
name: attk-linux-analyze
description: ATTK Linux 日志包安全分析工具。分析 Linux 主机收集的日志压缩包，检测安全威胁、恶意行为和攻击痕迹。触发词："/attk-linux-analyze"、"分析这个 linux attk"、"检查这个 linux 日志包"
---

# Skill: attk-linux-analyze

ATTK Linux 日志包安全分析工具

## 描述

分析 Linux 主机通过 ATTK (Anti-Threat Toolkit) 收集的日志压缩包，检测潜在的安全威胁、恶意行为和攻击痕迹。

## 触发词

- `/attk-linux-analyze [压缩包路径]`
- "分析这个 linux attk"
- "检查这个 linux 日志包"
- "帮我分析这个压缩包"

## 输入

| 参数 | 类型 | 必需 | 说明 |
|------|------|------|------|
| `attk_file` | string | 是 | ATTK 压缩包路径（.tar.gz 格式）|
| `output_dir` | string | 否 | 报告输出目录，默认为压缩包同目录 |

## 输出

**必须**生成以下报告文件（不可省略）：

- `attk_report.json` - 结构化 JSON 报告
- `attk_report.md` - 人类可读的 Markdown 报告

报告文件输出到压缩包所在目录，或用户指定的 `output_dir`。

## 分析模块

| 模块 | 数据来源 | 检测重点 |
|------|----------|----------|
| **process** | ps_*.out, jobs_*.out | 可疑进程、异常执行、资源占用 |
| **network** | netstat_*.out, ifconfig_*.out, hosts | 异常连接、端口转发、DNS劫持 |
| **autorun** | crontab, rc.local, init.d | 持久化、定时任务、启动项 |
| **system** | passwd, group, sudoers, kernel | 权限提升、用户异常、内核模块 |
| **filescan** | quarantine_report.xml | 已隔离威胁、文件篡改 |
| **enum** | file_info.out, rpm/*.out | 文件完整性、包篡改 |

## 工作流程

### ⚠️ 强制要求

1. **必须分析所有 6 个模块**：process, network, autorun, system, filescan, enum
2. **必须为每个模块输出分析结果**，即使没有发现异常也要输出"未发现异常"的结论
3. **必须生成报告文件**：attk_report.json 和 attk_report.md

### 流程步骤

```
┌─────────────────────────────────────────────────────────────┐
│  1. 解压与验证                                               │
│     - 解压 .tar.gz 文件                                      │
│     - 验证 ATTK 目录结构                                     │
│     - 提取 SUMMARY 中的主机信息                              │
└─────────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│  2. 模块分析（必须全部完成）                                  │
│     □ process  - 进程分析                                    │
│     □ network  - 网络分析                                    │
│     □ autorun  - 启动项分析                                  │
│     □ system   - 系统分析                                    │
│     □ filescan - 文件扫描分析                                │
│     □ enum     - 枚举分析                                    │
│                                                              │
│     每个模块必须输出：                                        │
│     - status: analyzed | no_data | error                    │
│     - findings: 发现列表（可为空）                            │
│     - analysis_details: 分析详情（即使无异常也要说明）         │
└─────────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│  3. 综合评估                                                 │
│     - 汇总所有模块发现                                       │
│     - 关联分析（进程-网络-文件关联）                          │
│     - 计算整体风险等级                                       │
│     - 生成 MITRE ATT&CK 映射                                 │
└─────────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│  4. 报告生成（必须输出文件）                                  │
│     - 生成 attk_report.json（结构化）                        │
│     - 生成 attk_report.md（可读）                            │
│     - 输出到压缩包所在目录                                   │
│     - 向用户报告文件路径                                     │
└─────────────────────────────────────────────────────────────┘
```

### 分析清单

完成分析后，必须确认以下清单：

- [ ] process 模块已分析
- [ ] network 模块已分析
- [ ] autorun 模块已分析
- [ ] system 模块已分析
- [ ] filescan 模块已分析
- [ ] enum 模块已分析
- [ ] attk_report.json 已生成
- [ ] attk_report.md 已生成
- [ ] 已向用户报告文件路径

## 分析框架

基于 MITRE ATT&CK 框架，覆盖以下战术：

| 战术 | 检测内容 | 关联模块 |
|------|----------|----------|
| **持久化 (Persistence)** | 定时任务、启动项、服务 | autorun |
| **命令与控制 (C2)** | 异常网络连接、端口转发 | network, process |
| **执行 (Execution)** | 可疑进程、脚本执行 | process |
| **权限提升 (Privilege Escalation)** | 用户异常、sudo配置 | system |
| **防御规避 (Defense Evasion)** | 日志篡改、隐藏文件 | system, enum |
| **发现 (Discovery)** | 信息收集行为 | process |

## 置信度与严重性

### 置信度评分 (1-10)
- **9-10**: 明确的恶意行为（如已知的反弹shell命令）
- **7-8**: 高度可疑（如可疑的端口转发行为）
- **5-6**: 中度可疑（需要人工确认）
- **3-4**: 低度可疑（可能是正常业务）
- **1-2**: 仅供参考

### 严重性分级
- **critical**: 确认的入侵、活跃攻击
- **high**: 高风险威胁、需要立即处理
- **medium**: 可疑行为、需要调查
- **low**: 轻微异常、建议关注
- **info**: 信息性发现

## 使用示例

```
用户: /attk-linux-analyze F:\Cases\2026030100010373.tar.gz

Agent: 正在分析 ATTK 日志包...
[解压中...]
[分析 process 模块...]
[分析 network 模块...]
[分析 autorun 模块...]
[分析 system 模块...]
[分析 filescan 模块...]
[分析 enum 模块...]
[生成报告中...]

✅ 分析完成！

📊 风险等级: HIGH
📋 发现总数: 5

🔴 高危发现:
1. [network] 检测到 socat 端口转发 (108.165.147.57:8080)
2. [network] 存在 SYN_SENT 状态的异常连接 (146.70.79.17:443)
...

报告已保存:
- F:\Cases\attk_report.json
- F:\Cases\attk_report.md
```

## 限制

- 仅支持分析 Linux 平台收集的 ATTK 包
- 不支持实时监控（仅离线分析）
- 分析结果需人工复核确认
- 不执行任何修复操作

## 扩展计划

- [x] 支持 Windows 平台 ATTK 包分析（已由 `attk-win-analyze` 实现）
- [ ] 支持外部 IoC 列表导入
- [ ] 支持历史报告对比
