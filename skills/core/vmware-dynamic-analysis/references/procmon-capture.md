# Procmon PML 过滤与截图（无 MCP 宿主）

适用：需要在 Debug-v2 里把某次 Procmon 采集（`.pml`）快速打开、过滤到某个 PID/进程、
跳到指定事件并截图。**不要再用 SendKeys 找窗口、PageDown 翻页、鼠标拖滚动条。**

## 一条命令

```bash
python -u skills/vmware-dynamic-analysis/scripts/pml_event_index.py \
  --pml E:/virus/case/202611/RoningLoader-rehunt/analysis/procmon_run.pml \
  --pid 4968 --path-contains ollama.sys --operation WriteFile

python -u skills/vmware-dynamic-analysis/scripts/procmon_capture.py \
  --pml-local E:/virus/case/202611/RoningLoader-rehunt/analysis/procmon_run.pml \
  --pid 4968 --index 1828 \
  --out E:/virus/case/202611/RoningLoader-rehunt/analysis/procmon_ollama_writefile.png \
  --ensure-vm
```

`pml_event_index.py` 输出 `{total, index, time, ...}`；`index` 直接传给
`procmon_capture.py --index`。默认截图后按 Procmon 窗口自动裁剪；`--keep-vm` 保留现场，
`--no-crop` 不裁剪，`--crop x1,y1,x2,y2` 手动指定。

## 为什么这样设计

| 旧做法 | 失败原因 | 现在的做法 |
|---|---|---|
| 反复 `runProgramInGuest` 启动 Procmon | 多实例/残留窗口，`FindWindow` 抓到空窗口 | 先 `Stop-Process`，单实例启动；所有句柄来自同一实例 |
| 启动后直接等日志 | `/LoadConfig` 先弹模态过滤框，`/OpenLog` 被挡住，状态栏一直是 `No events` | 等 `#32770` 出现，按 `GetDlgItem(1012)` 的矩形点 OK，再等列表 count>0；失败才回退 Ctrl+O |
| 复用降噪 PMC | `ReadFile/RegOpenKey/...` 等 Exclude 会把目标 `WriteFile` 隐藏，列表在 27.02→32.28 出现 5 秒空洞 | PMC 只保留一条 `PID is <pid> -> Include`，不继承任何 Exclude |
| 多条 Include | Procmon 对 Include 是 **AND**：`NSecRpter`+`svchost`+`PID` = 0 事件 | 只写一条 Include |
| Find/PageDown/滚动条 | 焦点、IME、虚拟列表滚动都不可靠 | `LVM_ENSUREVISIBLE(index)` 按事件索引跳转 |
| 默认列宽 | Time 只显示到分钟；Path/Detail 被截断 | `LVM_SETCOLUMNWIDTH` 隐藏 Process/PID/Result，给 Time/Path/Detail 留宽 |
| `runProgramInGuest` 里做 UI 自动化 | 它跑在 **session 0**，看不到登录桌面的窗口 | `GuestSession.run_interactive_ps()` 注册 Interactive/Highest 计划任务，在 session 1 执行 |

## 事件索引怎么算

`procmon_capture.py` 的 PMC 只有 `PID is <pid> -> Include`，所以过滤后列表就是 PML 中
该 PID 的全部事件，索引 = 该事件之前同 PID 的事件数（0-based）。用
`pml_event_index.py` 算，不要手数：

- `--path-contains` 可重复，全部满足才匹配；
- `--operation` 精确匹配 Operation 名；
- 默认返回最后一个匹配（同一路径多次写入时取最后一次），`--first` 取第一个。

RONINGLOADER 实测：PID 4968 共 8,345 事件，`WriteFile ...\ollama.sys` 索引 **1828**，
前一条 `CreateFile` 索引 1835；Time=`19:17:28.120022`。

## 截图可读性

- `--font-height 13`（Consolas）+ 默认列宽 `170,0,0,130,600,0,380` 是 1440×1000 窗口的
  经验值；窗口更窄时减小 Path/Detail，窗口更大时增大。
- 截图是**行级证据**：图上可能仍截断 `Length: 37,...`，报告表格/图注要写全值；
  不要让图承担表格的精度。
- Procmon 的 Event Properties/部分菜单在虚拟列表上偶发导致进程退出，截图流程只做
  “列表 + 列宽 + 索引”，不打开属性框、不右键。

## 性能与缓存

- 535 MB PML 通过 `CopyFileFromHostToGuest` 约 **165–250 秒**；`guest_session.push_if_changed()`
  先比较 guest 文件大小，未变化则跳过。重复截图同一 PML 时不要加 `--force-copy`。
- 如果只需要某一段事件，优先在采集侧缩小 PML（Procmon 过滤后另存），而不是每次搬
  全量日志。
- `--ensure-vm` 会 stop→revert 基线→start；`--keep-vm` 用于连续截多张图。会话结束必须
  停机回滚（脚本默认会做）。

## 状态文件

guest 端在 `C:\evidence\procmon_status.txt` 写：

```
MAIN=<hwnd>
LV=<hwnd>
COUNT=<过滤后事件数>
INDEX=<实际跳转索引>
STATUS=Showing N of M events (...)
WINDOW=left,top,right,bottom
```

`procmon_capture.py` 用它确认 count/index，并按 `WINDOW` 裁剪截图。

## 相关文件

- `scripts/guest_procmon_capture.ps1` — session 1 的 Procmon 启动/过滤/跳转脚本
- `scripts/procmon_capture.py` — host 侧编排（PMC 生成、PML 缓存、计划任务、截图/裁剪）
- `scripts/pml_event_index.py` — 索引计算
- `assets/procmon-template.pmc` — 只提供 LogFont/Columns 骨架，所有 FilterRules 会被重建
- `scripts/guest_session.py` — `run_interactive_ps` / `push_if_changed` 在此
