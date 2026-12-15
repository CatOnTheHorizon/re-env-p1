# Debug-v2 vmrun-only runbook（无 MCP 宿主的启动/引爆/关闭 SOP）

适用场景：当前宿主没有配置 `vmware-dynamic-analysis` MCP server（如 ZCode），只能用
vmrun + guest ops。有 MCP 时走 SKILL.md 主流程，不读本篇。

> 2026-10-31 SR-206178 复盘产物。该案例中环境启动考古 8 分钟、脚本卡死 75 分钟、
> VM 忘关、零产出。本篇把所有一次性信息钉死在开头。

## 环境事实卡（全部一次性信息，勿再考古）

| 项 | 值 |
|---|---|
| vmrun | `C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe` |
| VMX | `D:\VMwareLab\Analysis-Debug-v2\Analysis-Debug-v2.vmx` |
| 基线快照 | `Debug-v2-Base-20261025`（维护基线）；`Debug-v2-Base-20261128-Tools64`（2026-11-28 起，内置 x64 工具链，优先用） |
| 现场快照命名 | `run-<YYYYMMDDTHHMM>-<case>-<label>`，如 `run-20261128T2017-roningloader-fullchain` |
| guest 凭据 | Windows 凭据管理器 keyring，服务名 `codex-vmware-analysis`：条目 `guest-user` 存**用户名**（`amst`），条目 `<用户名>` 存**密码** |
| 凭据读取 | `keyring.get_password('codex-vmware-analysis','guest-user')` 取用户名 → 再以用户名取密码 |
| guest 工作目录 | `C:\evidence`（必须先建目录！）、`C:\samples`、`C:\Users\<user>\Documents\decoy` |
| 隔离网段 | ethernet0 = host-only VMnet1（192.168.35.0/24）；ethernet1 = NAT（隔离时禁用） |
| x64 扫描器 | `C:\Tools\CodexLab\pe-sieve\pe-sieve64.exe`（2026-11-28 安装，latest zip 直链 `github.com/hasherezade/pe-sieve/releases/latest/download/pe-sieve64.zip`；镜像自带 pe-sieve.exe 是 **32 位，扫不了 x64 进程，静默失败**） |
| 会话模块 | `skills\vmware-dynamic-analysis\scripts\guest_session.py` —— **新驱动一律 import 它**，不要再手写 vmrun/subprocess |

**废快照警告**：`Debug-v2-Base-20261118-AntiAnti` 的 vmtoolsd 程序执行 RPC 已废（文件/进程枚举正常，**任何程序执行**都失败），且无杀软进程在跑（火绒仅残留图标）——不要用它。

**exec 通道矩阵**（2026-11-28 实测，两快照一致）：
| 通道 | 状态 |
|---|---|
| `runProgramInGuest cmd.exe /c <expr>` | ✅ 唯一可靠执行通道 |
| `runProgramInGuest powershell -File/-EncodedCommand` 直调 | ❌ 两快照均 exit 1 |
| cmd /c 包一层 `powershell -EncodedCommand <b64>` | ✅ 完全可用（guest_session.ps_enc） |
| `runScriptInGuest`（任何解释器）、`wscript.exe` | ❌ 挂死，禁止使用 |
| 文件类操作（Copy/List/FileExists） | ✅ 始终可用，可用于探针 |

**五大坑位（每条都有实测事故）**：
1. **管道挂死**：`subprocess.run` 用管道捕获 vmrun 输出时，VMware 后台子进程继承管道句柄 → `communicate()` 永久阻塞且 timeout 永不触发。修复：一律重定向到临时文件（guest_session.vmrun 已内置）。
2. **revert 连 VMX 一起回滚**：网卡隔离改 VMX 必须 revert 之后、开机之前；先改后 revert = NAT 复活联网（2026-11-28 事故）。
3. **TimeoutExpired traceback 回显 `-gp` 密码**：所有驱动日志/异常文本必须过 `_redact()`（guest_session 已内置）。
4. **服务名 ≠ 进程名**：MicrosoftEdgeElevationService→elevation_service.exe；注入取证先 `tasklist /svc /fo csv` 建映射。
5. **GB 级产物**：vmrun CopyFile 4.9GB 拉不完（600s 超时）、Compress-Archive 对 >4GB 失败 → 用**命名快照保全现场**替代拉取，需要时在快照上分析。

**新增基线流程**（2026-11-28 起）：boot 基线 → 安装/更新工具（x64 扫描器、建 C:\evidence、UAC consent=0）→ `snapshot VMX Debug-v2-Base-YYYYMMDD-Tools64` → 更新本卡。旧基线保留作回退。

**WDAC/CLM 警告（2026-11-28 RONINGLOADER 案实测）**：样本写入的 WDAC 策略 `{31351756…}.cip` 生效后，guest 内 PowerShell 5.1 降级 **ConstrainedLanguage**——`[pscustomobject]`、`Add-Type`、任意 .NET 类型构造全被禁（`Get-Process` 等 cmdlet 正常）。后果：基于 PS 的自研工具链在 CLM 下废掉；tasklist CSV 表头是本地化的（中文 Windows 用"映像名称"，不要按 "PID" 列名取值，用 Get-Process 或按列序号）。对策已成模式：**宿主机 `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe` 编译原生 EXE → 推 guest 运行**（原生程序不受 WDAC 管）。已沉淀自研工具源码：`E:\virus\case\202611\RoningLoader-rehunt\analysis\tools\MemWalk.cs`（VirtualQueryEx RWX 区枚举 + ReadProcessMemory 倾倒 + NtQueryInformationThread 线程起始地址按模块范围分类——不依赖 pe-sieve 的独立取证源）。

**pe-sieve v0.4.x CLI 变更**：`/shellc` 从布尔变为模式参数（`/shellc 3`），裸 `/shellc` 静默失败；`/imp` → `/iat`；`/dir`、`/quiet` 不变。**最大变更：`/json` 不再写 report.json 文件，JSON 直接打 stdout**（顶层结构变为 `scan_report`/`dump_report` 包裹）——按文件找报告的旧驱动会全 0。正确用法：`$o = & pe-sieve64.exe /pid X /dir D /shellc 3 /json /quiet 2>&1` 后 `(Out-String $o | ConvertFrom-Json).scan_report.scanned.modified`。升级后所有驱动同步改参数。跨版本倾向：**用 `--version` 先验证再用**。

## 引爆（一条命令）

```bash
python -u "skills/vmware-dynamic-analysis/scripts/vm_detonate.py" \
  --sample <host 样本绝对路径> --dwell 100 --network host-only
```

脚本自动完成：凭据 → 预检（VM 必须关机、快照必须存在）→ 备份并禁用 ethernet1 →
revert 基线 → 启动等 Tools → guest 建目录 → 隔离预检（发现默认路由即中止）→ 投样本
（guest 内 SHA256 校验）+ 诱饵 → **Start-Process 拉起（不阻塞）** → dwell 采集（文件清单/
tasklist/README/加密诱饵）→ 杀进程 → **停机 + 回滚基线**（`--keep-vm` 保留现场）。
产物与 SHA256 清单落在 `--outdir`（默认 skill `scripts/detonate_out/`）。

脚本内已固化的教训，自写脚本时必须复制：
1. 入口 `sys.stdout.reconfigure(line_buffering=True)` 且运行带 `-u`；**真正的进度看
   `<outdir>/detonate_status.json` 心跳**，stdout 只是补充（重定向到文件时块缓冲会让
   日志恒为 0 字节——SR-206178 实测）。
2. `vmrun()` 的 timeout 必须真的传给 `subprocess.run(..., timeout=)` 并捕获
   `TimeoutExpired`（形参没透传 = runProgramInGuest 等不退出的样本卡死 75 分钟）。
3. 样本执行一律 guest 侧 `Start-Process -PassThru` 立即返回，host 侧 dwell；结束后
   `Stop-Process`。禁止 host 侧直接 `runProgramInGuest <样本>`。
4. 一切 guest 命令走 **PowerShell -File**（先 CopyFileFromHostToGuest 再执行）；
   `cmd.exe /c <任何命令>` 在 vmrun 下挂死（2026-10-28 教训，SR-206178 再次踩中）。
5. `C:\evidence` 先 `New-Item -Force` 再写文件，否则 guest 内重定向静默失败。
6. 后台运行用宿主的后台任务机制（run_in_background），**shell `&` 没有完成通知**；
   轮询对象是 status JSON，不是 stdout。

## 启动/关闭手工版（脚本不可用时）

启动序列（每步验证再下一步）：
```bash
VMRUN="C:/Program Files (x86)/VMware/VMware Workstation/vmrun.exe"; VMX='D:\VMwareLab\Analysis-Debug-v2\Analysis-Debug-v2.vmx'
"$VMRUN" list                                              # 确认目标 VM 不在运行
"$VMRUN" listSnapshots "$VMX"                              # 确认 Debug-v2-Base-20261025 存在
# 隔离：备份 VMX 后将 ethernet1.present 改为 "FALSE"
"$VMRUN" revertToSnapshot "$VMX" "Debug-v2-Base-20261025"  # 回滚基线
"$VMRUN" -T ws start "$VMX" nogui                          # 启动
"$VMRUN" checkToolsState "$VMX"                            # 轮询至 running（最多 240s）
```

关闭序列（**无论引爆成功、失败还是中途放弃，会话结束前必须执行**）：
```bash
# 1) 杀掉编排脚本与残留 vmrun 子进程
taskkill //PID <python编排脚本PID> //F //T
# 2) 保留本次产物（回滚前！）：关键落盘文件/内存区导出到宿主机并核对 manifest
python scripts/collect_artifacts.py --profile profiles/<case>.json \
  --dest E:\\virus\\case\\<YYYYMM>\\<case>\\analysis\\artifacts\\host_mirror\\<run-id>
#    要求 manifest.json 的 errors 为空；PML 等大文件默认 skip_ext 跳过
# 3) 停机并回滚（回滚会顺带把 VMX 恢复到快照时配置，ethernet1 无需手工还原）
"$VMRUN" stop "$VMX" soft
"$VMRUN" revertToSnapshot "$VMX" "Debug-v2-Base-20261025"
# 4) 验证：list 无此 VM、listSnapshots 4 条、sr206178 类工作目录产物已取出
"$VMRUN" list && "$VMRUN" listSnapshots "$VMX" | head -5
```

## Procmon 截图通道（2026-12-09 起）

Procmon 的窗口在 **session 1**，`runProgramInGuest`（session 0）看不到；所有 GUI 自动化
走 `GuestSession.run_interactive_ps()`（Interactive/Highest 计划任务）。完整 SOP 和失败
矩阵见 [procmon-capture.md](procmon-capture.md)，速记：

```bash
python scripts/pml_event_index.py --pml <host.pml> --pid <pid> \
  --path-contains <substr> --operation WriteFile
python scripts/procmon_capture.py --pml-local <host.pml> --pid <pid> \
  --index <index> --out <host.png> --ensure-vm
```

四条硬规则：① 先杀全部 Procmon，单实例启动；② PMC 只写一条 `PID is X -> Include`
（多条 Include 是 AND，Exclude 会把目标 WriteFile 隐藏）；③ 模态过滤框出现后按
`GetDlgItem(1012)` 的矩形点 OK，再等列表 count>0；④ 用 `LVM_ENSUREVISIBLE(index)` 跳转，
不要 Find/PageDown。PML 535 MB 首传约 165–250 秒，`push_if_changed()` 会按大小跳过重复拷贝。

## 常见卡点速查

| 症状 | 原因 | 处置 |
|---|---|---|
| 进度日志恒 0 字节 | stdout 块缓冲 | 读 detonate_status.json；重跑带 `-u` |
| runProgramInGuest 永不返回 | 样本不退出 + timeout 未透传 | kill 脚本//T；改 Start-Process 模式 |
| guest 写文件"成功"但拉不到 | C:\evidence 未建目录 | 先 New-Item -Force |
| guest 命令挂死 | cmd.exe /c | 改 PowerShell -File |
| VM "already running" | 上次没关 | 先 stop + revert 再走启动序列 |
| 凭据报错 | 查了 credentials.md | Debug-v2 凭据只在 keyring，见事实卡 |
