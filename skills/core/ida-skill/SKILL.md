---
name: ida-skill
description: IDA Pro 逆向分析。通过 IDAPython 脚本获取反汇编、反编译、字符串、导入表、交叉引用等信息。仅离线无头批处理通道（禁调试）；GUI 已打开时的交互分析走 ida-mcp-analyze，截图走 ida-window-screenshot。
---

# IDA Pro 逆向分析

## 安全规则

**仅支持静态分析** - 禁止调试、执行任何二进制文件。

## 快速开始：初始化分析

对新样本进行初始化分析，自动生成 i64 数据库并提取所有基础信息：

> 工具目录为 `<HOME>\.dsh\skills\IDA-Skill\tools\`（绝对路径，不依赖当前工作目录）。

示例：
```powershell
python <HOME>\.dsh\skills\IDA-Skill\tools\init_analysis.py target.exe
python <HOME>\.dsh\skills\IDA-Skill\tools\init_analysis.py target.exe ./result
```

输出文件：
- `analysis.txt` - 基本信息 + 导出表 + OEP反编译
- `imports.txt` - 导入表
- `strings_use_subagent_to_analyse.txt` - 字符串（按编码分类，已过滤噪点）

## 分析方法论

### 分析流程
遵循自顶向下的分析策略：
1. **入口点分析** - 从 OEP (Original Entry Point) 开始
2. **主函数定位** - 识别程序主逻辑入口（main/WinMain/DllMain）
3. **功能函数追踪** - 深入关键功能函数进行详细分析

### 寻找关键函数的线索
利用以下信息辅助定位关键函数：
- **导入表** (imports.txt) - 查看调用的系统 API，推断功能（如网络、加密、文件操作）
- **导出表** (analysis.txt) - DLL 的对外接口，通常是核心功能
- **字符串引用** - 通过字符串内容反向定位使用它的函数
- **交叉引用** - 使用 `idautils.XrefsTo()` 查找函数调用关系
- **思维发散** - 使用 IDAPython 获取任何你想知道的线索来辅助分析

### C2 静态分析闭环

用户要求确认 C2 或排查其他 C2 时，逐一覆盖本次涉及的模块与嵌入载荷。不要把明文字符串搜索当作完整排查：从可达入口追踪配置读取、解密/解码、字符串拼接、候选地址选择和网络调用，记录每个候选地址的来源、调用点、参数及分支条件。能静态恢复的域名、IP、端口和协议应直接恢复；无法恢复的字段写明具体阻断点。区分“样本内配置并可达网络调用”“仅存在字符串/死代码”和“运行时已实际连接”，不得因缺少动态流量否定前两者，也不得仅凭 API 或域名字符串声称完成通信。

### 远程线程/进程注入分析（强制）

发现 `CreateRemoteThread(Ex)`、`Nt/ZwCreateThreadEx`、`RtlCreateUserThread`、
APC 投递、线程上下文劫持、进程空洞化、远程节映射或其动态解析/系统调用等价路径时，
必须调用 `remote-thread-analysis`，并从 OEP/TLS/导出入口沿真实可达控制流完成以下链路：

`目标选择 -> 句柄获取/权限 -> 远程分配或映射 -> 载荷生成/解码/写入 ->
内存保护变化 -> 线程入口/参数 -> 入口例程及可达调用 -> 行为结果 -> 清理/失败分支`

- 记录每个调用点、参数、返回值、分支条件、远程基址/大小/保护、实际写入长度和载荷来源；导入、字符串或未证明可达的代码不能单独确认注入。
- 对嵌入或生成的远程载荷尽可能重建、计算 hash 并按正确架构反汇编，分析线程入口函数及其可达子函数，而不是停在创建线程 API。
- 若入口字节只在运行时存在，明确需要的远程内存 dump、基址、大小、保护和线程上下文，并转入获授权的隔离动态分析；禁止仅输出“发现远程线程”。

### 使用 IDAPython 进行分析
**推荐工作流：**
1. 使用 `exec_ida.py` 执行 IDAPython 代码片段
2. 查看函数反编译结果：`ida_hexrays.decompile(ea)`
3. 追踪函数调用：`idautils.XrefsTo(ea)` / `idautils.XrefsFrom(ea)`
4. 分析数据引用：查找字符串、常量的使用位置

### 理解即标注（分析期纪律，2026-11-18 起）

中文注释和函数重命名**在理解发生的那一刻写**，不要留到截图阶段补。每确认一个函数在行为链中的角色，当场做三件事，再继续看下一个函数：

1. `ida_name.set_name` 改成语义英文名（`decode_c2_config`、`build_upnp_mapping_request`），不要留 `sub_*`；
2. `set_func_cmt` 写一句职责（做什么 / 关键输入 / 关键输出或副作用）；
3. 给关键语句写行注释：核心 API 调用、字符串与常量、成功/失败分支、循环目的、清理路径。

理由：此刻函数信息还在上下文里，一条注释 30 秒；等到截图阶段回头补，一个函数两分钟，而且只能写出"调用 VirtualAlloc"这类复述代码的废话——这就是"中文注释总是太少"反复出现的根因，不是态度问题。

不要求标注：纯 CRT、编译器生成、thunk 和未定位角色的函数。这类要么在报告里显式写"未标注：库函数/角色未明"，要么就不进截图；不能靠沉默糊过去。

截图前的机械核验由 `ida-window-screenshot/scripts/annotate_audit.py` 执行（帧窗口内仍出现 `sub_*`、无函数注释、密度 < 0.25、乱码、孤儿注释即不通过，不拍帧），规则见该 skill 的「注释与重命名门禁」。

### 中文注释与函数标注协议

IDA 9.2 中通过 MCP、GUI 输入法或系统代码页直接传递中文，可能出现 `???`、替换字符或不可逆的乱码。凡是要写入中文的名称、普通注释或 Hex-Rays 伪代码注释，必须遵循以下低自由度流程：

1. **中文只通过 Unicode 转义传输**：将文本编码为 ASCII 字符串，例如 `执行 iptables -F` 传输为 `\u6267\u884c iptables -F`。不要把原始中文直接放入 `append_comments`、`set_comments`、`py_eval` 参数或 GUI 输入框。
2. **优先使用内置脚本**：使用 `tools/write_unicode_comments.py`。单条写入示例：
   ```powershell
   python <HOME>\.dsh\skills\IDA-Skill\tools\exec_ida.py target.i64 --tool write_unicode_comments.py --ea 0x401000 --scope pseudocode --text-escaped "\u8fd9\u91cc\u8bfb\u53d6\u914d\u7f6e"
   ```
   批量写入使用 UTF-8 JSON manifest，`text_escaped` 字段仍使用 `\uXXXX` 转义。
3. **函数名使用 ASCII 英文**：重命名采用 `decode_c2_config`、`build_upnp_mapping_request` 等可读英文名；不要把中文写入 IDA 标识符。注释中再补充中文解释。
4. **区分两类注释 API**：反汇编/普通视图使用 `idc.set_cmt` 或 `idc.set_func_cmt`；伪代码必须使用 `ida_hexrays.treeloc_t`、`cfunc.set_user_cmt()` 和 `cfunc.save_user_cmts()`，不能把普通注释 API 当成伪代码用户注释 API。
5. **每次写入都回读校验**：比较 IDA 实际返回的注释与目标文本，检查 `???`、`U+FFFD` 和 NUL；校验失败时停止，不保存错误内容。工具已内置该检查。
6. **截图前刷新缓存**：写入伪代码注释后执行 `ida_hexrays.mark_cfunc_dirty(func_ea, True)`，重新 `decompile()`，并刷新伪代码窗口；截图只在回读通过后进行。
7. **保存 IDB 并复核**：写入成功后调用 `idb_save` 或保存数据库，再重新读取注释确认持久化。MCP 返回“成功”不等于 IDB 中的文本正确，必须以 IDA 回读结果为准。

如果需要重复执行上述操作，直接调用脚本的 `decode_escaped_text()`、`write_item()` 或 `apply_items()`，不要重新实现一套中文写入逻辑。

### 截图与图注规则

截图不是唯一图形式。代码级证据（API/参数/分支/常量）用伪代码/反汇编；跨函数调用链、协议、状态机、多阶段加载优先流程图/时序图；事件顺序用时间线/表格；动态行为用真实系统/沙箱截图。流程图是示意图，不能伪装成 IDA 截图；同一事实不要重复用两种图。

### 代码行注释是截图前置条件

凡用于报告的 IDA/Hex-Rays 截图，必须先在 IDA 数据库中为截图内的关键代码写入简短中文行注释。至少覆盖：核心 API 调用、关键字符串或常量、成功/失败分支、循环目的、资源释放或清理动作。注释必须落在对应指令或伪代码行上，不得用截图外的说明替代。写入后必须标记反编译缓存失效、刷新伪代码，并回读确认注释实际显示。中文注释优先；截图默认只做裁剪，不叠加红框、编号标签或右侧说明栏；红框/标签仅在像素级精确对齐且确实提升理解时才可加。

密度与质量口径：按"每 3~4 行至少 1 条"写，门禁下限为窗口内 0.25（注释/语句）。注释必须说明行为含义，复述 API（"调用 VirtualAlloc"）不算注释；同一事实不要在行注释和图片标签里各写一遍。核验由 `ida-window-screenshot/scripts/annotate_audit.py` 机械执行，不达标不拍帧。

截图只服务于报告中的行为分析。截图内的中文标注和截图下方的图注必须直接说明关键代码位置、执行动作及其意义；禁止写入或生成软件版本、界面类型、工具名称等无分析价值的描述，例如“IDA 9.2 伪代码”“IDA 反编译窗口”“IDA 截图”“函数已重命名”。

图注使用以下结构：`图 X：函数/代码位置 + 关键动作 + 对样本行为的解释`。如果确实使用了可选标签，标签同样使用行为描述，例如“构造端口映射请求”“读取在线状态”，不要使用“伪代码区域”“重命名函数”等界面说明。

### 字符串分析 - 重要规则
**禁止直接读取 strings_use_subagent_to_analyse.txt！**

strings_use_subagent_to_analyse.txt 文件通常包含数千行字符串，直接读取会：
- 消耗大量 token（可能超过上下文限制）
- 导致响应缓慢
- 无法有效提取有价值信息

**正确做法：**
1. 使用子 Agent 分析
2. 或使用 grep 精确搜索
3. 或使用 IDAPython 定向查询

### 分析输出要求
- 记录关键函数的地址、名称和功能
- 说明函数之间的调用关系
- 标注可疑或重要的代码逻辑
- 如涉及加密/混淆，尝试识别算法并提取密钥
- 如涉及远程线程，输出逐事件完整注入链、入口例程语义、关联行为和缺失证据；ATT&CK `T1055` 只能作为分类，不能代替分析

## 执行 IDAPython 代码

初始化分析后，使用 `exec_ida.py` 对 i64 数据库执行 IDAPython 代码进行深入分析。

### 使用 --code-std

从标准输入读取代码，配合 PowerShell here-string 语法使用。

**⚠️ 必须使用 here-string 语法，不要手动转义引号！**

✅ 正确做法：

使用模板
```powershell
@'
原生 Python 文本
'@ | python <HOME>\.dsh\skills\IDA-Skill\tools\exec_ida.py target.i64 --code-std
```
案例：
```powershell
@'
print("Entry Point:", hex(idc.get_inf_attr(idc.INF_START_EA)))
for func_ea in idautils.Functions():
    print(hex(func_ea), idc.get_func_name(func_ea))
'@ | python <HOME>\.dsh\skills\IDA-Skill\tools\exec_ida.py target.i64 --code-std
```

**Here-String 语法规则：**
- 开始标记 `@'` 必须在行尾
- 结束标记 `'@` 必须单独在行首（前面不能有空格）
- 中间的所有内容都是字面量，不需要任何转义
- 可以包含任意引号、换行、特殊字符

### 使用 --file

执行脚本文件，适合复杂代码或需要重复使用的脚本。

```powershell
python <HOME>\.dsh\skills\IDA-Skill\tools\exec_ida.py target.i64 --file analyze.py
```

## API 快速参考

### 函数操作
- `idautils.Functions()` - 遍历所有函数
- `idc.get_func_name(ea)` - 获取函数名
- `ida_funcs.get_func(ea)` - 获取函数对象
- `idc.set_name(ea, name)` - 重命名

### 反编译
- `ida_hexrays.decompile(ea)` - 反编译函数，返回伪代码

### 字符串
- `idautils.Strings()` - 遍历字符串
- `idc.get_strlit_contents(ea)` - 获取字符串内容

### 交叉引用
- `idautils.XrefsTo(ea)` - 谁引用了这个地址
- `idautils.XrefsFrom(ea)` - 这个地址引用了谁

### 字节操作
- `ida_bytes.get_bytes(ea, size)` - 读取字节
- `ida_bytes.patch_bytes(ea, data)` - 修改字节

## 内置工具

所有工具通过 `exec_ida.py` 执行，具体用法查询 TOOLS.md。

- reai.py - 使用 LLM 分析函数语义，支持递归分析调用链
- findcrypt.py - 通过特征常量识别加密算法（AES, DES, RC4, MD5, SHA1, SHA256, CRC32, Base64 等）
- export_check.py - 分析 DLL/EXE 的导出函数大小，小字节导出函数序列出现大字节导出函数，需要重点分析
- write_unicode_comments.py - 通过 Unicode 转义安全写入普通注释、函数注释和 Hex-Rays 用户注释，并执行回读、乱码检测、伪代码刷新和 IDB 保存

## 分析方法文档

| 分析目标 | 推荐文档 |
|---------|---------|
| 分析恶意样本 | [恶意软件分析](analysis/malware-analysis.md) |
| 挖掘安全漏洞 | [漏洞分析](analysis/vulnerability-analysis.md) |
| 还原通信协议 | [协议逆向](analysis/protocol-reverse.md) |
| 识别加密算法 | [算法还原](analysis/algorithm-recovery.md) |
| 处理混淆代码 | [反混淆](analysis/deobfuscation.md) |
| 分析内核驱动 | [驱动分析](analysis/driver-analysis.md) |
| 逆向嵌入式固件 | [固件分析](analysis/firmware-analysis.md) |
| 游戏外挂分析 | [游戏逆向](analysis/game-reverse.md) |
| 移动应用逆向 | [移动应用分析](analysis/mobile-analysis.md) |
| 识别第三方库 | [静态库/SDK 分析](analysis/library-analysis.md) |
| 基础操作技巧 | [通用技巧](analysis/common-techniques.md) |

## 相关文档

- [TOOLS.md](TOOLS.md) - 内置工具参考
- [API.md](API.md) - IDAPYTHON API 索引
- [docs/](docs/) - 完整 IDAPYTHON API 参考
### Screenshot function-naming checklist

Before capturing a report screenshot, rename the current function and every important callee visible in the code. Use ASCII semantic names based on APIs, parameters, return values, strings, and xrefs. Cover at least file or directory operations, decryption or unpacking, memory allocation or permission changes, networking, registry access, process creation or injection, and persistence.

The code pane, function title, and right-side explanation must use the same names. Keep `sub_<address>` only when the role is still unclear, and state the observed call and parameters in the explanation. Do not rename only the title function while leaving important callees as generic `sub_<address>` names.
