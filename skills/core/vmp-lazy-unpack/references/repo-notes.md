# 上游实现要点

来源仓库：[x86rc/vmp-lazy-unpack](https://github.com/x86rc/vmp-lazy-unpack)。以下内容是面向分析流程的摘要，不是上游源码副本。

## 运行模型

- `unpack/tracer.py` 读取 PE 后用 Unicorn 映射目标镜像；为入口、系统 DLL、PEB/TEB、KUSER_SHARED_DATA、堆、栈和文件映射建立固定的仿真地址。
- `unpack/catalog.py` 从指定 Windows build 捕获 DLL exports、API set 映射和 ntdll syscall 号。合成 DLL 的导出 stub 把普通 API 和 syscall 统一送入 Python handler。
- `unpack/api_handlers.py` 只实现解包器常用的有限语义，例如 `GetProcAddress`、`LoadLibrary*`、堆/虚拟内存分配、文件 section/map、版本查询、进程/线程信息、反调试和 affinity 查询。未知 API 会停止仿真。

## 停止和证据

- `on_image_write` 记录恢复节写入页，并记录值等于合成导入目标的指针写入。
- `check_restored_entry` 只在执行地址落入“原始 raw size 为零或需要恢复”的节时停止；页已被写入时停止原因是 `emulation_reached_unpacked_entry`，否则是 `unrestored_code_entry`。
- hook 有 C 扩展和 Python 两个后端。C 后端只把入口、已发现热点、合成导入目标和选定范围回调到 Python，以减少 block/write hook 开销。
- 事件、syscall、PEB 读取、动态导入写入和寄存器快照保存在 JSON 中；这些证据比单个最终 OEP 数值更适合复核。

## 重建

- `unpack/dump.py` 从仿真内存重新取 PE 头和节数据，压缩 raw section，清理不可靠的数据目录并校验边界。
- `unpack/reconstruct.py` 把恢复的导入和 bootstrap IAT 做一致性检查，在最后一个节扩展导入存储，生成 IAT descriptor、名称、thunk 和必要的代码 patch。
- 重建后会再次扫描 IAT、验证每个 thunk 的目标，并调用异常表修复逻辑；异常表无法安全修复时会清空并在报告中标记，而不是静默声称结果完整。
- `--imports_only` 复用静态 encoded-import 发现和同一套重建校验，适合已经取得内存 dump 但 IAT 仍是 VMProtect stub 的文件。

## 主要边界

- README 明确支持范围是 Windows x64、VMProtect 3.4/3.9/3.10；不执行去虚拟化，也不会自动解析虚拟化函数内部的外部调用。
- 合成环境不是完整 Windows。真实网络、复杂线程、TLS、驱动、异常路径和未覆盖 syscall 可能导致提前停止或与真实执行不同。
- catalog 绑定 Windows build；API 数量、syscall 号和 API set 变化会影响结果。catalog 缺失、架构不匹配或只存在半套文件都应立即报错。
- 重建 PE 是分析副本，不能默认在另一台机器上运行；先完成结构、入口、IAT、异常目录和静态行为验证。
