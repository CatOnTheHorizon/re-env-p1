---
name: vmp-lazy-unpack
description: 使用 Unicorn 仿真安全处理 Windows x64 VMProtect 3.x PE 的运行时解包、动态导入恢复和分析 PE 重建。适用于 VMProtect 3.4/3.9/3.10 等样本，不负责代码去虚拟化或生成可直接运行的生产 PE。
---

# VMProtect Lazy Unpack

## 适用范围

这个技能对应上游项目 `x86rc/vmp-lazy-unpack` 的工作流。它把目标 PE 映射到 Unicorn，构造最小的 Windows PEB/TEB/堆/栈和 DLL 导出环境，模拟 API 与系统调用，观察原本没有 raw data 的代码区何时被恢复，并在进入恢复代码时停止。随后从内存重建 PE、恢复 IAT、修复异常表并生成事件报告。

它适合 Windows x64 VMProtect 3.x 的第一阶段解包，不用于 UPX/类 UPX 的通用脱壳。它不等价于去虚拟化：`.vmp*` 中的虚拟机和虚拟化函数仍需后续静态提升或人工分析。

## 前置条件

1. 先复制样本到独立分析目录，并按 `die-binary-triage` 对原始文件做架构、格式、保护器和哈希确认。
2. 准备上游项目 checkout。项目依赖 `pefile`、`capstone`、`unicorn`；Windows 上可选安装 Microsoft C++ Build Tools 以启用较快的 C hook filter，未安装时使用 Python hooks。
3. 项目需要 `catalog/` 下与分析环境匹配的 Windows DLL 导出目录和 `ntdll.dll`。首次运行可在 Windows 上由项目从当前 `System32` 捕获；不要把不同 Windows build 的 catalog 静默混用。

可用性检查（开始前必须执行）：本技能依赖上游项目 checkout（默认 `C:\tools\vmp-lazy-unpack`）和其 `catalog\` 目录。先运行 `Test-Path C:\tools\vmp-lazy-unpack`；checkout 缺失时本技能当前不可用——按 `https://github.com/x86rc/vmp-lazy-unpack` 克隆并捕获 catalog 后再使用，或将样本路由回 `modified-upx-unpack`（UPX 类）或经授权的隔离动态分析。不要假设 `py -m unpack` 已可运行。

典型安装和运行：

```powershell
py -m pip install -e C:\tools\vmp-lazy-unpack
py -m unpack C:\analysis\sample.exe
```

已解包但只缺导入修复时：

```powershell
py -m unpack C:\analysis\sample.bin --imports_only
```

需要完整事件、API、内存和加速器证据时，加 `--diagnostics`。命令也可使用安装生成的 `vmp-lazy-unpack` 入口。

## 操作流程

1. 确认是 Windows x64 PE；不要把普通加壳、32 位样本或需要真实系统行为的样本直接送入此流程。
2. 记录入口点、节表、`SizeOfRawData == 0` 的潜在恢复节、导入表和异常目录。先保留原样本，输出写入单独目录。
3. 运行仿真。工具会建立合成 DLL 导出和 syscall catalog，处理 PEB/TEB 访问、文件映射、内存分配、保护属性、版本和反调试查询，并跟踪：
   - 恢复节的写入页；
   - 动态导入槽写入及写入者；
   - syscall/API 进入和返回；
   - LZMA、CRC 和 `rep movs` 等已识别的解压热点。
4. 只有在执行流进入已经写入的恢复页时，才把结果视为正常 OEP 候选。`unrestored_code_entry`、`unknown_import`、`invalid_memory`、`single_step_unsupported` 或 Unicorn 错误都要按失败/不完整结果处理。
5. 检查重建结果：PE 头、节边界、入口所在节、导入数量和每个 IAT thunk 的验证结果。重点查看 `<output>.imports.json`、`scratch/trace_*/summary.json`、`events.json`；带 `--diagnostics` 时再查看 `resolved_imports.json` 和 `analysis.imports.json`。
6. 对重建 PE 再次运行 DIE，并把分析副本交给 `ida-mcp-analyze` 或 `ida-skill`。如果发现远程线程、APC、线程上下文劫持、进程镂空或节映射链，转交 `remote-thread-analysis`；单独出现一个 API 名称不能作为注入结论。

## 安全边界

- 不在宿主机原生启动样本，不调用 Windows 进程创建、调试器或 DLL 加载来“验证”重建文件。
- Unicorn 仿真和合成 API 只用于离线分析，不能提供真实网络、真实注册表或完整 Windows 语义；将输出标记为 analysis PE。
- 目标可以检测到合成 Windows 环境、固定版本号、PEB/TEB 值或缺失的 API。失败时保留事件、寄存器和停止原因，不要强行发布 OEP。
- 该项目未在仓库主页声明可再分发许可证；使用时保留上游来源并核对当前仓库的许可文件，不把其源码复制进本地技能。

## 结果表述

报告至少包含：保护器/架构依据、仿真方法和安全边界、停止原因与 OEP 候选、恢复页、动态导入恢复数量、重建文件路径、异常表处理结果，以及仍未解决的虚拟化代码或外部调用。明确区分“进入恢复代码”“恢复 IAT”和“已经去虚拟化”。

详细实现要点见 [references/repo-notes.md](references/repo-notes.md)。
