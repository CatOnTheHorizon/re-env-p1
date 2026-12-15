---
name: attk-win-analyze
description: ATTK Windows 日志包安全分析工具。分析 Windows 主机 ATTK 收集的日志压缩包（含 assessreport.xml、detectreport.xml、scanreport.xml），检测可疑进程、恶意文件、异常自启动项、可疑网络连接、安全策略篡改等。触发词："/attk-win-analyze"、"分析这个windows attk"、"检查这个windows日志包"
---

# ATTK Windows 日志包安全分析

分析 Windows 主机 ATTK 工具收集的日志压缩包，自动提取可疑项并生成安全分析报告。

## 触发词

- "/attk-win-analyze"
- "分析这个 windows attk"
- "检查这个 windows 日志包"
- "分析一下这个 attk"（当上下文明确是 Windows 时）

## 输入

用户提供一个 ATTK ZIP 文件路径，或指定一个包含 ZIP 的目录。

## 执行步骤

### Step 1: 定位 ZIP 文件

如果用户给了目录，用 Glob 在目录下找 `*.zip`。
如果有多个 ZIP，询问用户要分析哪个。

### Step 2: 运行解析脚本

```bash
python "<SKILL_DIR>/scripts/parse_attk.py" "<ZIP_PATH>" --compact --vt -o "<WORK_DIR>/attk_parsed.txt"
```

- `--vt` 会优先调用本机 `vtsc`（通过标准输入逐行传入 hash）查询 **包内全部文件 hash** 的 VT 结果；若本机没有 `vtsc`，则只对筛选出的高优先级可疑 hash 发起 VT API 查询（API key 从环境变量 `VT_API_KEY` 读取，未配置时跳过 VT 环节并如实标记）

- `<SKILL_DIR>` = 本 skill 所在目录（即 SKILL.md 同级目录）
- `<WORK_DIR>` = ZIP 文件所在目录
- 使用 `--compact` 模式以控制输出大小（~60-70KB）

如果输出超过 80KB，已经通过 priority 机制自动裁剪：HIGH 全量展示，MEDIUM 展示 top 15，LOW 省略。

### Step 3: 读取解析结果

用 Read 工具读取 `attk_parsed.txt`。

### Step 4: LLM 安全分析

基于解析结果，从以下维度进行安全研判：

#### 4.1 可疑/恶意进程
- 以 SYSTEM 权限运行但不在系统目录的进程
- 异常父子进程关系（Office → cmd/powershell）
- 命令行中含编码、下载、隐藏窗口等可疑参数
- LOLBin 滥用（rundll32, regsvr32, mshta, certutil, bitsadmin）

#### 4.2 可疑/恶意文件
- 无签名的可执行文件，尤其在用户目录/Temp 下
- RootkitInfo 异常的文件
- 双扩展名文件
- 隐藏属性的可执行文件
- 已知攻击工具（mimikatz, frpc, cobaltstrike 等）

#### 4.3 异常自启动项 & 计划任务
- 非 Microsoft 签名的 Run/RunOnce 注册表项
- 通过 script/proxy 执行的自启动项
- 无签名的自启动可执行文件
- Active Setup 异常项
- 可疑计划任务

#### 4.4 注册表异常
- IFEO debugger 劫持
- AppInit_DLLs 注入
- 安全策略被禁用（UAC、防火墙、杀毒等）
- WDigest 明文密码存储
- LSA 安全包篡改

#### 4.5 网络连接
- 对外 ESTABLISHED 连接及对应进程
- 可疑端口监听（4444, 8888, 31337 等）
- 非系统进程的网络监听

#### 4.6 引擎检测结果
- 汇总 detectreport.xml 中的检测类型和命中数
- 关联被检出的文件路径

#### 4.7 其他
- 非默认网络共享
- 安全策略修改
- WMI 持久化

#### 4.7.1 客户侧报告的引擎/情报引用红线（2026-11-04 固化）

- 本 skill 的 VT 查询结果（第 7 节）**只进内部/ATTK 报告，严禁出现在给客户的结论、话术、云文档中**。
- 客户侧结论必须由自有行为证据支撑：落地路径与伪装性、签名状态、命令行与下载行为、进程驻留与身份、时间线。
- 不写"VT 22/76 引擎报毒""某团伙典型手法"等第三方引擎数与家族归因给客户；团伙/家族归因不进客户交付件。

#### 4.8 远程线程与进程注入（强制检查）

- 检查日志中的跨进程句柄访问、远程内存写入/映射、内存保护变更、线程创建、APC、线程上下文修改、进程空洞化、异常线程入口和内存扫描告警。
- 一旦存在任一线索，必须调用 `remote-thread-analysis`，按每个事件关联创建进程/PID/TID、目标进程/PID、句柄权限、远程内存基址/大小/保护、写入载荷来源、线程入口/参数、新线程 TID、调用栈/时间以及后续文件、注册表、进程和网络行为。
- ATTK 包若缺少线程入口、内存区或调用栈遥测，不得写成“已确认注入”；保留现有线索，明确缺失字段，并给出需要补采的 Sysmon/ETW/EDR、内存转储或隔离动态分析步骤。
- 排除安全软件、调试器和采集工具自身产生的远程线程。API 名称、字符串或单条告警只能作为线索，不能单独作为结论。
- **不得以导入表缺失 `VirtualAllocEx`/`WriteProcessMemory`/`CreateRemoteThread` 直接判定“无注入能力”**（2026-11-18 固化）：必须检查字符串错误串、`GetProcAddress`/`LoadLibraryExW` 动态解析、`syscall`/`Nt*`、`CreateProcessW`/`OpenProcess` 后的远程分配-写入-改权限-远程线程/APC 组合；阴性结论只能写“静态导入层未见/本次遥测未观测”。

#### 4.7.2 机制争议先核查再落笔（2026-11-10 固化）

- 时间戳伪造/UTC 误读、反 VM、反调试等机制类争议：样本在手先做静态能力核查（API 面/导入表），阴性结论（如全文件无 SetFileTime/NtSetInformationFile）同样是强证据；仅凭日志单侧现象只能生成"假设"，不得直接写入报告。
- magic number/常量语义（CPUID 特性位、硬编码值）查权威资料或实验验证后才可定性；直觉判断标"待验证"。源自 SR-206178：LockBit cpuid ECX=0xFFFA3203 曾被误判为"反 VM"（实为 RDRAND/RDSEED 特性探测）。
- 结论置信度按证据阶梯（假设→嫌疑→指向→实锤）标注，候选结论附坐实路径与排除条件，升档需用户确认。

### Step 5: 生成报告

输出一份 Markdown 格式的安全分析报告，保存为 `<WORK_DIR>/attk_report_<主机名>.md`。

## 报告模板

```markdown
# ATTK Windows 安全分析报告

## 基本信息

| 项目 | 值 |
|------|-----|
| 主机名 | xxx |
| 操作系统 | xxx |
| 当前用户 | xxx |
| 分析时间 | xxx |

## 风险概览

| 风险等级 | 发现数量 | 说明 |
|----------|----------|------|
| 🔴 高危 | x | ... |
| 🟡 中危 | x | ... |
| 🟢 低危/信息 | x | ... |

**综合风险评估**：[一句话总结该主机的整体安全状态]

---

## 1. 可疑进程分析

[逐项分析 HIGH 进程，说明为什么可疑，风险等级，建议处置]

## 2. 可疑文件分析

[逐项分析 HIGH 文件，关联 SHA1 方便查威胁情报]

## 3. 异常自启动项 & 持久化

[重点分析 Run/RunOnce 键值、计划任务、异常服务]

## 4. 注册表安全配置

[安全策略异常、IFEO 劫持等]

## 5. 网络连接分析

[对外连接、可疑监听端口]

## 6. 引擎检测汇总

[按检测类型分组汇总]

## 7. VirusTotal 查询结果

[如果有 VT 结果，逐项列出：文件路径、SHA1、VT 判定（MALICIOUS/SUSPICIOUS/CLEAN/NOT FOUND）、检出引擎数、威胁名称、VT 链接]
[注意：1-4 个引擎检出标记为 SUSPICIOUS，>=5 个引擎检出才标记为 MALICIOUS]

## 8. 其他发现

[网络共享、WMI 持久化等]

## 9. 远程线程与进程注入

[逐事件给出完整注入链；若无足够遥测，列出已检查的数据面、缺失证据和补采方案，禁止只写“发现远程线程”或仅标注 T1055]

---

## 处置建议

### 紧急处置
- [需要立即处理的高危项]

### 建议排查
- [中危项的后续排查方向]

### 加固建议
- [安全策略调整、基线加固等]
```

## 注意事项

- 报告中的风险判断要基于事实，标注 **确认恶意** vs **可疑/待确认**
- 对于未签名文件，建议提供 SHA1 方便用户去 VirusTotal 等平台查询
- 排除明显的误报（如 OneDrive、Edge 等微软自有软件在 AppData 下运行）
- 对检测引擎标记的低风险项（BetaDetection + Low）降级处理
- 中文环境下部分字符可能乱码，这是 ATTK 编码问题，不影响分析
- **客户侧脚本零外联（2026-11-21 固化）**：报告"处置建议"里让客户执行的任何采集/核查脚本，默认不得包含对可疑 IP/域名的主动连接（TCP 探测、Test-NetConnection、nc、curl 等）；可疑 IP 可达性验证只在分析侧我方环境执行。被动本地采集（netstat、日志导出、DNS 区域导出）不受限。
