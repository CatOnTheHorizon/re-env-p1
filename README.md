# 逆向分析环境包 P1 · 方法包

面向任意公司逆向分析岗位的通用方法包：判型、静态、逆向、脱壳、动态调试、取证、规则、报告。

本包只包含 **方法（Skill）、脚本、配置样例、自检脚本和文档**，不包含工具二进制、商业授权和虚拟机镜像。

---

## 一、环境要求

| 项目 | 要求 |
|---|---|
| 操作系统 | Windows 10/11 x64 |
| Python | 3.12（最低 3.10） |
| PowerShell | 5.1 及以上 |
| 内存 | 16 GB 起，32 GB 推荐 |
| 磁盘 | 方法包 < 10 MB；完整工具链约 10–15 GB；含 VM 约 50–90 GB |
| 可选 | WSL2（ELF / Linux 脚本分析） |

---

## 二、安装步骤

### 1. 解压

把 zip 解压到任意目录，例如 `C:\re-env-p1`。

### 2. 安装 Python 依赖

```powershell
cd C:\re-env-p1
python -m pip install -r requirements.txt
```

### 3. 生成配置

```powershell
copy config\paths.example.json config\paths.json
copy config\tools.example.json config\tools.json
copy config\credentials.example.md config\credentials.md
```

编辑 `config\paths.json`，填入本机工具路径（未安装的可以留空）。
编辑 `config\tools.json` 选择反编译器、调试器、沙箱实现。

### 4. 运行自检

```powershell
powershell -ExecutionPolicy Bypass -File doctor\check.ps1
```

自检会检查 Python 版本、依赖包、配置文件、工具路径，并输出 `[OK] / [WARN] / [MISS]` 列表。缺失项按提示补齐即可。

### 5. 冒烟验证

```powershell
python tools\static\static_triage.py <任意 PE 文件路径>
```

能输出哈希、节区、导入导出、字符串摘要即安装成功。

### 6. 接入 Agent 运行时

将 `skills\core\`（可选加 `skills\optional\`）复制到你的 Agent 技能目录，或用运行时的技能路径配置指向本目录。

常见运行时：

- ZCode / Codex：复制到 `~/.agents/skills/`
- 其他支持 `SKILL.md` 约定的运行时：读取技能目录即可

没有 Agent 运行时也可以按 `docs\pipeline.md` 手工执行。

---

## 三、目录结构

```
re-env-p1/
├─ README.md                  # 本文件
├─ requirements.txt
├─ skills/
│  ├─ core/                   # 25 个核心 Skill
│  └─ optional/               # 4 个 DFIR Skill
├─ tools/
│  ├─ static/                 # static_triage、ioc_scan、string_xrefs、defang_ioc
│  ├─ network/                # pcap_triage、tip_*、export_mitm_flows
│  ├─ dynamic/                # vm_detonate、procmon_capture、collect_artifacts
│  ├─ rules/                  # validate_rules
│  ├─ case/                   # case_state、md2docx
│  └─ forensics/              # parse_attk
├─ config/
│  ├─ paths.example.json
│  ├─ tools.example.json
│  └─ credentials.example.md
├─ doctor/
│  └─ check.ps1
└─ docs/
   ├─ pipeline.md             # 十段流水线与产物规范
   ├─ module-matrix.md        # 模块 × 工具 × Skill
   └─ acceptance.md           # 验收清单
```

---

## 四、可选工具链（P2）

以下工具不在本包内，需要按需安装，并在 `config\paths.json` 中登记路径：

| 工具 | 用途 | 获取方式 |
|---|---|---|
| Ghidra 11.x | 反编译（默认） | GitHub 下载 zip 解压，配置 `JAVA_HOME` |
| IDA Pro 9.x | 反编译（可选，需授权） | 官方安装 |
| x64dbg | 用户态调试 | 官网下载解压 |
| WinDbg | 内核/用户态调试 | Microsoft Store / SDK |
| Procmon | 文件/注册表/进程监控 | Sysinternals 工具包 |
| Sysmon | 系统行为日志 | Sysinternals 工具包 |
| PE-sieve / HollowsHunter | 内存扫描、注入检测 | GitHub 下载 |
| Frida | 动态插桩 | `pip install frida-tools` |
| Volatility 3 | 内存取证 | `pip install volatility3` |
| Hayabusa | evtx 时间线分析 | GitHub Release |
| tshark / Wireshark | 流量分析 | 官方安装 |
| 7-Zip | 解压样本容器 | 官方安装 |
| Detect It Easy | 判型查壳 | GitHub Release |
| dnSpy / ILSpy | .NET 反编译 | GitHub Release |
| VMware Player / VirtualBox | 隔离分析 VM | 官方安装 |

---

## 五、使用流程

1. 在 `cases\<case-id>\samples\` 放入样本（原始文件只读）。
2. 按 `docs\pipeline.md` 执行：判型 → 静态 → 逆向 → 脱壳 → 动态 → 取证 → 规则 → 报告。
3. 产物按固定目录输出：`samples/ report/ scripts/ rules/ artifacts/`。
4. 样本只在隔离 VM 或经批准的云沙箱中执行；工作站只做静态分析。

---

## 六、常见问题

**没有 IDA 授权怎么办？**
默认使用 Ghidra。`ida-skill` 等 IDA 专用 Skill 需要本机安装 IDA；其它环节不受影响。

**doctor 报 Python 模块缺失？**
执行 `python -m pip install -r requirements.txt` 后重跑。

**路径不对 / 工具找不到？**
编辑 `config\paths.json`。Skill 文档里的 `<HOME>`、`tools` 等占位符需要按本机路径替换。

**厂商相关 Skill（TIP / Any.Run）怎么用？**
它们是「云沙箱适配器」的示例实现，不配置凭据时不影响本地静态与 VM 链路。

**能否在 Linux / macOS 上运行？**
静态分析、脚本和报告生成可以；VM 调试、Word COM、IDA GUI 等依赖 Windows。

---

## 七、合规

- 仅用于授权范围内的安全分析与研究。
- 商业工具（IDA、VMware、商业沙箱等）需自行持有合法授权。
- 样本仅在隔离 VM 或经批准的云沙箱中执行。
- 凭据只保存在本地 `config\credentials.md` 或环境变量，不进入产物、日志或报告。
- 样本外发默认关闭，开启需显式配置。
