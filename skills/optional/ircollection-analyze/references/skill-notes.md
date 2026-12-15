# 版本说明：ZCode 版相对 Codex 版（ircollection-analyzer 2026-09-22）的增量

两套流程在 SR-205197（2026-10-26）实战中对照过：同一天先用本 skill 的前身脚本（work/triage*.py、evtx_triage*.py）完成银狐确认，后用 Codex 版框架复核。合并时的取舍记录如下，便于后续维护。

## 保留自 Codex 版（经检验，原样保留）

- 证据分级/入口层级/集中管理假设框架（evidence-judgment.md）——比"发现即定罪"的快速分诊严格，最终报告必须走这套门槛。
- inspect_bundle.py（inventory/manifest校验/FILEINFO流式）、artifact_search.py（Prefetch/registry）、browser_history.py、query_evtx.ps1。
- persistence-anchor-tracing.md 的锚点窗口方法论。
- 结论措辞纪律：截断≠阴性、快照≠历史、Amcache FileId 截断、MSI 返回码等。

## 本版新增（实战缺口驱动）

1. **live_triage.py**：Live CSV/JSONL 关联 + 可疑位置已加载模块筛查（`reported_path` 字段 + SHA1 + vtsc 直通）。SR-205197 中 Chrome 目录冒充组件（NSecRpter/TSMgrSvc，VT 0/76或无记录）就是靠"模块落点+假版本资源"抓到的，任何杀软引擎都失效。
2. **persistence_audit.py**：
   - 任务审计深入 `\Microsoft\Windows\` 子目录解码全量任务 XML（UTF-16），标记微软目录+非系统命令、双空格伪装名、BootTrigger+SYSTEM+HighestAvailable+Parallel——SR-205197 的 7 个伪装任务全部藏在微软目录，只列"非微软任务"会完全漏掉；
   - Defender DetectionHistory blob 解码、WMI 仓库字符串、USBSTOR、Metadata 关键词流式簇定位（挖出 vulkan-1.bin + `C:\NSEC\Debug\Log\` 自有日志目录）。
3. **evtx_triage.py**：python-evtx 全量分诊（Security/System/PowerShell 4104/Defender/RDP），分钟级处理 20MB×3；query_evtx.ps1 保留为精确查询与无 pip 环境回退。
4. **references/silver-fox-toolkit.md**：家族指纹与批次对照表（SR-199054/SR-200360/SR-205197/tria.ge 260820），组件名与结构为稳定指纹，hash 仅对应批次。
5. **家族归因门槛**（evidence-judgment 增补）：同批次（hash逐位一致）／同系列不同批次（结构一致）／仅手法相似，三档措辞；`VT 0/76 或无记录` 不是阴性。
6. **先查知识库**：分析前 grep `~/ai-brain/cases/` 与 `~/.codex/sessions/` 的文件名/hash——团队历史案件常已有同族样本与已还原的手法结论（本例 Codex 会话中有 5 次遭遇记录）。

## 实战踩坑记录（写脚本时已规避，读代码前看这里）

- IRCollectorC 的 `ProcessModules.jsonl`/`ModuleFiles.jsonl` 字段是 `reported_path`（不是 module_path）。
- 任务文件是 UTF-16 XML：utf-8-sig 解码后 `<Command>` 匹配会静默失败。
- EventID 解析要用 `<EventID[^>]*>`（带 Qualifiers 属性）。
- regipy 6.x 的 iter_subkeys 返回 NKRecord，值要用 `get_values()`（本版统一走 python-registry，不依赖 regipy）。
- `vtsc` 从 stdin 逐行吃 hash，输出 `<hash>:<verdict>:[names]`，`unknown`=VT 无记录。
- 采集包 `Evidence/Standard/` 下还有 `Metadata/files.jsonl`（全盘元数据）与 `WER/`，目录名不显眼但价值极高。

## 边界（继承并重申）

- 快照类证据（Live/网络/服务）只证明采集时刻；"无外联"不等于"不外联"（周期回联型）。
- 包内无 Sysmon/ETW 时，注入只列线索（如沙箱同包样本的 SetThreadContext 签名）+ 补采路径，不写"已确认注入"。
- 分析请求默认只给处置建议，不自动停服/删文件/封禁。
