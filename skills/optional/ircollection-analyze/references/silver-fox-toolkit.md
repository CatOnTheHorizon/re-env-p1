# 银狐（Silver Fox）"NSec" 工具链指纹与历史案件对照

> 来源：CASE-0000（2026-09-03，动态+逐函数逆向）、CASE-0000（2026-10-10）、CASE-0000（2026-10-26，本 skill 验证案件）、tria.ge 2026-08-20 公开提交包。该家族每批重新编译，**不要用单一 hash 做检测**；组件名与结构才是稳定指纹。

## 组件清单（CASE-0000 落盘结构，Chrome 目录变种）

| 文件 | 角色 | 特征 |
|------|------|------|
| `<伪装目录>\NSecRpter.exe` | 白加黑宿主（1.9MB） | 版本信息伪装 "vulkan runtime"/Intel vulkaninfo；另一批次带有效 Intel 签名 |
| `<伪装目录>\vulkan-1.dll` | 恶意侧载 DLL | 导出 vkEnumerateInstanceVersion；读同目录 .bin→VirtualAlloc→VirtualProtect→执行 |
| `<伪装目录>\vulkan-1.bin` | 加密载荷（本例 636KB） | 高熵（≈7.99），与 loader 同秒创建 |
| `<伪装目录>\NSecRpter.hlp` | **窃密记录（不是帮助文件）** | 隐藏属性；内容逐字节 XOR `0x62`；键盘/剪贴板/活动窗口/屏幕采集 |
| `plugins\NSecRpter.exe` | 第二侧载链宿主 | NVIDIA 签名，加载 NvSmartMax64.dll（.bin 常伴） |
| `plugins\NSecRpter.hlp` | 第二窃密记录 | 88B 起步持续追加；CASE-0000 中创建时间与 TSMgrSvc 服务 7034 崩溃同秒 |
| `TSMgrSvc.exe` | 服务组件（~307KB） | 假版本 "eps" / "xor co.,ltd"；注册为 "TinyServer Manager Service"，LocalSystem 自启 |
| `C:\NSEC\Debug\Log\<组件>-system_YYYY-MM-DD.log` | **恶意软件自有日志目录** | Metadata 里搜 `NSEC\Debug` 直接定位；按天滚动 |
| （CASE-0000 批次）`C:\ProgramData\Packages\` | 落地副本目录 | 隐藏+系统+只读属性 |

## 持久化（按批次演化）

| 批次 | 方式 |
|------|------|
| CASE-0000（8月） | 单任务 `\Microsoft\Windows\BrokerInfrastructure\Windows App Packages Kit`（SYSTEM）→ `C:\ProgramData\Packages\NSecRpter.exe` |
| CASE-0000（9-10月） | **7 个任务**伪装 "Google  Chrome App Help Viewer"（双空格）藏于 `\Microsoft\Windows\{DeviceLicensingService,DUSM,Feedback\Siuf,International,Management\Provisioning,Ras,Shell}\`，BootTrigger+SYSTEM+HighestAvailable+**Parallel** → Chrome 目录 NSecRpter.exe；外加 "TinyServer Manager Service" 服务双保险 |

## 行为链（已动态确认部分）

1. NSecRpter.exe（合法签名宿主）→ 侧载 vulkan-1.dll → 解密 vulkan-1.bin（内存解包）；
2. 落地副本 + 计划任务持久化；SYSTEM 实例向承载 Task Scheduler 的 `svchost.exe -k netsvcs -p -s Schedule` 创建远程线程（入口地址不属于已加载模块）；
3. 注入载荷负责键盘/剪贴板/活动窗口/屏幕采集，XOR 0x62 追加写 `NSecRpter.hlp`；
4. 具备 socket、HTTP(S) 下载、进程创建、注册表操作能力；真实回传协议/目的需网络侧日志确认。

## 已知 hash（仅限对应批次比对）

| 文件 | SHA256/SHA1 | 批次 |
|------|-------------|------|
| TSMgrSvc.exe | SHA1 `1b8f46f72459fe873dae0b1e69cae6f26ceb8d33`（VT 0/76） | tria.ge 260820 包 = CASE-0000 本机（逐位一致） |
| NSecRpter.exe（Chrome变种） | SHA1 `b4027f2b93990d1d4f45f3bc7e3818bee0d68ecc`（VT 无记录） | CASE-0000；与 tria.ge 260820 的 NSecRpter（SHA256 f67902ed…）同名同体积但不同编译 |
| NSecRpter.exe（Intel签名宿主） | SHA256 `06C32A37…2242E4043` | CASE-0000 |
| vulkan-1.dll | SHA256 `644A6F9D…9B40C0B0D`（代码节跨批次一致，仅证书表变化） | CASE-0000 |
| vulkan-1.bin | SHA256 `0077BC7B…970DA67C` | CASE-0000 |
| plugins\NSecRpter.exe（NVIDIA签名） | SHA256 `935451EF…545D3D17` | CASE-0000 |

## 排查要点

- 目录指纹：`Chrome\Application` / `Edge\Application` / `ProgramData\Packages` 下出现非该产品官方文件即核实；对照正版文件清单。
- 全盘 Metadata 关键词：`NSecRpter`、`vulkan-1.bin`、`NSEC\Debug`、`TSMgrSvc`、`NvSmartMax64`。
- 任务指纹：任务名含双空格变体、微软目录下非微软命令、BootTrigger+SYSTEM+Parallel。
- 服务指纹：`TinyServer Manager Service`；应用目录内 `-r` 参数服务进程。
- 处置（CASE-0000 报告结论）：按活动失陷终端处置——先内存镜像，杀进程树→删任务→删服务→删文件（含隐藏 .hlp），凭据轮换，全网以组件名+结构指纹而非单 hash 排查。
- 边界：注入结论需 Sysmon/ETW 或内存取证支撑；"具备网络能力"不等于"已确认外传"，CASE-0000 host-only 动态未观察到有效回传。
