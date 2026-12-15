---
name: ida-window-screenshot
description: Capture and refine real IDA Pro disassembly/decompiler screenshots for reverse-engineering and malware-analysis reports, including semantic function naming, Chinese IDB line comments, focused client-area cropping, declaration-block control, whole-report image review, and cloud-document placement. Chinese explanation goes into the IDB, not onto the image; red boxes/labels are optional only when pixel-perfect. Screenshots only — semantic analysis belongs to ida-skill (headless batch) or ida-mcp-analyze (GUI session).
---

# IDA Window Screenshot

## 图清单先行，再一次拍完（强制，2026-11-24 起）

反复重开的真实原因通常不是不会用单实例通道，而是**帧清单没在开 IDA 之前定下来**：正文写到一半才发现缺图，于是缺一张补一次启动。正确顺序是反的：

1. **先冻结行为链**：按报告大纲逐个列出需要代码证据的行为断点（入口/解密/注入/内存加载/通信/驻留/清理），每个断点至少 1 帧；同一函数能覆盖相邻两个行为时合并为 1 帧。每帧写明：所属章节、函数（语义名 + 地址）、`kind`、`focus_ea`、这张图要证明的一句话。
2. **再核可行性**（只读，不起 GUI）：在现有 IDB/函数清单里确认目标函数存在、已 rename/注释（缺的写进 `prep_script`），`focus_ea` 落在有证据的行上。
3. **冻结 `shot_plan.json`**：所有帧一次写进同一份计划（格式见 `scripts/shot_plan.example.json`），`audit.mode` 保持 `fail`。
4. **一次启动拍完**：`ida_capture_session.ps1 -Database <db.i64> -Plan <shot_plan.json>`，按 `_capture_manifest.json` 逐帧验收；不合格改计划文件后整批重跑（同一 DB 启动上限 2 次，见下节）。
5. **最后才写正文**：章节按清单里的帧位排版，图注按 manifest 实际产出写。

禁止"边写章节边补图"：写作阶段发现缺帧说明清单漏项，只能并入同一份计划整批补拍，不得为单帧单独启动 IDA。启动前的进度说明里先列出本次帧清单（章节/函数/焦点/一句图注），再开始拍。

## 单实例截图纪律（强制，2026-11-18 起）

一个报告/一组截图只允许 **一个 IDA 进程**：IDB 打开、自动分析一次，在这个进程里把所有帧拍完。常见反模式是"一张图起一次 IDA、抓完 `qexit`"——每帧都重新冷启动 auto-analysis（大库几十秒到几分钟），界面上表现为 IDA 反复开关，而且 `qexit` 前未保存的 rename/中文注释会丢失。

**两条合规通道（二选一）：**

1. **活窗口通道（默认）**：对已经打开的 IDA GUI，用 `scripts/capture_window.ps1 -ProcessId <pid>` 抓窗；视口、字体、对话框都在这个实例内就地调整，不重开。
2. **脚本批处理通道**：`scripts/ida_capture_session.ps1 -Database <db.i64> -Plan <shot_plan.json>`。它只启动一次 IDA，由 `scripts/ida_shot_plan.py` 在进程内按计划拍完所有帧、写 `_capture_manifest.json`、最后统一退出；启动器会拒绝"同一个库已有 IDA 实例"时再起第二个，并把每次启动追加到 `capture_session.log`。计划格式见 `scripts/shot_plan.example.json`。

**禁止事项：**

- 禁止为每张图各写一个 `-S` 脚本、各自 `qexit`；一个计划一次启动。
- 禁止为了修视口、字体、Graph/文本视图、Functions 窗或脚本对话框而重开 IDA。活实例内解决：
  - 视口不跟 `jumpto`：`open_disasm_window("Shot-xx", None)` 新建命名窗口后 `jumpto`（见下文 "Recover a stale IDA viewport"）；
  - 图形视图：`process_ui_action("GraphFlatView")`；
  - 声明区占屏：伪代码 `Ctrl+G` 跳行，或用计划里的 `focus_ea` 让视图滚到目标行；
  - Functions 窗/多余标签：`close_widget(find_widget("Functions"), 0)`。
- 禁止把"重开一次"当验收手段。帧不合格时先用 manifest/PNG 定位原因，改计划文件后整批重跑（仍是一次启动）；或回到活窗口通道逐项调整。
- 同一数据库的启动次数可查 `capture_session.log`；超过 2 次即视为进入重开循环，必须停下来改计划，不允许继续加启动。
- 截图前的准备（rename、中文行内注释）应与截图在**同一次启动**内完成：写成计划的 `prep_script`，运行器执行后保存 IDB 再拍帧；否则下一次 `qexit` 会丢掉注释。

批处理通道抓的是代码控件像素（`qw.grab()`），不含菜单/工具栏/标签栏，**不需要**按 `Top=231` 的整窗裁剪；只需按下方规范去掉滚动条和空白边。

计划字段补充：

- `focus_ea`：打开视图后滚到该地址所在行（伪代码用它越过声明区，对应底部的 `:行号 (EA)` 状态）。
- `new_window: true`：仅当默认 `IDA View-A` 视口卡住、`jumpto` 不跟随时，为这一帧新建命名反汇编视图；默认复用 `IDA View-A`，避免每帧新建窗口。
- `audit`：拍帧前的注释门禁配置（默认开启，`mode` 默认 `fail`）。未通过时整批不拍帧并写 `blocked_by_audit`，详见「注释与重命名门禁」。
- 运行器写完 manifest 后直接 `os._exit(0)`（IDA 9.2 在 `-A` 下 `qexit` 会偶发卡死）。因此需要保留的 rename/注释必须走 `prep_script` + 保存（默认自动保存），不要指望退出时弹窗保存。

## 注释与重命名门禁（拍帧前强制核验）

截图阶段的注释不是"补作业"，是**验收**。中文行注释和语义化重命名应在分析阶段随理解一起写出来（见 `ida-skill` 的「理解即标注」），这里只做机械核验，防止"看着差不多"混过去。

`scripts/annotate_audit.py` 在**同一次 IDA 启动**内、`prep_script` 执行并保存之后、拍帧之前运行，按帧输出 `_annotate_audit.json` / `_annotate_audit.txt`。判定窗口 = `focus_ea` 起最多 40 条语句（伪代码按语句、反汇编按指令）：

| 检查 | 失败条件 | 豁免 |
|---|---|---|
| 入口命名 | 仍是 `sub_*` / `unknown_*` / 无名 | `allow_sub_entry` |
| 函数注释 | 无函数级注释 | `require_func_comment: false` |
| 注释密度 | 语句 ≥5 且 注释/语句 < 0.25 | `min_density` |
| 未命名被调 | 窗口内直接调用仍是 `sub_*` | `allow_sub_callees` |
| 乱码 | 注释含 `???` / U+FFFD / NUL | 不可 |
| 孤儿 | 注释锚点落在函数外 | 不可 |

`audit.mode` 默认 `fail`：任一帧不通过就**跳过全部拍帧**，manifest 写 `blocked_by_audit` 后退出。正确处理是改 `prep_script` 里的 rename/注释再重跑（仍是单次启动，符合单实例纪律）；`mode: "warn"` 只用于排查门禁本身，不得用于报告交付。

活窗口通道用同一脚本核验，不额外起 IDA：

```python
exec(open(r"skills\ida-window-screenshot\scripts\annotate_audit.py", encoding="utf-8").read())
report = audit_eas(["0x14000A630"], kind="pseudo")
print_report(report)
```

门禁只解决"太少 / 没重命名 / 乱码 / 孤儿"；注释是否**说明行为**（而不是复述 API）仍由视觉复核判断——密度达标不等于注释合格。

## 图形式选择（不限于 IDA 截图）

IDA 截图只负责“代码级证据”。先判断读者要理解的是什么，再选图：

- 具体 API/参数/分支/常量 → 真实 Hex-Rays 伪代码（默认）；声明区过多或伪代码不可用时才用反汇编；
- 跨函数调用链、协议握手、状态机、多阶段加载 → 流程图/时序图/状态机图，比堆代码截图更清楚；
- 进程/文件/注册表/网络事件顺序 → 时间线图或表格；
- 配置/IOC/规则对比 → 表格，不用截图；
- 动态行为 → 真实系统/沙箱截图（服务、计划任务、注册表、pcap）。

约束：代码图必须真实 IDA 渲染，不能生成假代码；流程图是示意图，不能伪装成 IDA 截图；同一事实不要既放流程图又放代码图重复说明。图注仍按 `对象/函数 + 关键动作 + 行为含义`。**图必须紧跟对应的行为/流程小节，禁止单独设“关键代码证据/截图汇总”章节集中放图**；每张图前先写一段说明它证明的行为。

## Workflow

Use this skill when a task needs a real screenshot from a local GUI program such as IDA Pro and the image should explain a concrete behavior in a report.

Before capture, choose one behavior for the image: decryption, network access, registry access, file release, process execution, remote-thread injection, persistence, or cleanup. Trace the immediate caller and callees, then:

- Rename the displayed function and important visible callees with semantic ASCII names (Chinese goes into comments, never into identifiers). Keep `sub_<address>` only while its role remains unclear — `annotate_audit.py` fails such a frame before capture.
- Add concise Chinese comments to the exact calls, branches, loops, constants, and cleanup paths shown in the image. Density, mojibake and orphan anchors are checked mechanically by `annotate_audit.py`; whether a comment *explains behavior* is still judged at the visual gate.
- Ensure the visible region contains enough function body to follow the behavior; do not let declarations, blank space, or unrelated UI dominate the frame. Pseudocode opens at the function top, where a long local-variable block (`int v0; // eax`, `_DWORD v4; // [esp+8h] [ebp-2Ch]`) carries no evidence — keep declarations to at most about one third of the frame: scroll past them (Hex-Rays `Ctrl+G` line jump, or scripted view scroll), switch to the disassembly view (no declaration block, every line meaningful), pick a leaner function, or start the frame at the first meaningful line. A lone signature frame (`// comment + void func() {` only) is meaningless — never deliver one; if a frame's only content is the signature, drop it and open the next frame at the key call sequence instead.
- After cropping, tight-crop to content: trim right blank margin (exclude the vertical scrollbar), bottom blank margin, leftover side columns (`.text` segment column), and screenshot-edge artifacts — every edge must land on code. A frame with a full blank band (≥ ~1/8 of height) on any side is rejected; likewise a mostly-empty bottom half.
- 中文说明优先写进 IDB：伪代码用 `treeloc_t` 行注释，反汇编用 `idc.set_cmt`；截图只负责裁剪，默认**不在图片上叠加红框、编号标签或右侧说明栏**。如果行注释写不进去（例如 `if` 条件行、跨函数上下文），把解释放到图注或正文，不要用后加标签硬补。红框/标签仅在像素级精确对齐且确实提升理解时才可加；无法保证对齐就省略。图注提到的关键注释必须实际出现在画面内，否则该帧不合格。
- Do not create reconstructed or synthetic code images. Preserve recognizable IDA fonts, colors, addresses or line numbers, and function structure.
- Do not add a detached right-side explanation panel by default. Put searchable analysis text before the image; use an in-image panel only when it directly matches the visible code.

For a C2 finding, complete the static source-to-use trace before selecting screenshots. Show the configured or decoded address and the reachable code that passes it to a DNS, socket, HTTP, or other network operation; use ordered frames if they do not fit legibly together. A string list, API import, or decoder output alone does not prove that the sample requests the address. Captions must say only what the visible code proves, separating configured destination from observed connection.

For remote-thread, APC, context-hijack, hollowing, or remote-section behavior,
invoke `remote-thread-analysis` before capture. The screenshot set must show the
decisive chain, not merely the creation API: target/handle rights, remote
allocation or mapping and write/protection parameters, start address and argument,
then the start routine and important reachable callees. Use two or more ordered,
tightly cropped frames when producer and consumer cannot fit legibly in one image.
Annotate exact addresses, sizes, branch outcomes, and payload provenance visible in
the code. If the start bytes are runtime-only, say so and capture the debugger or
memory artifact through the isolated dynamic-analysis workflow instead of creating
an unsupported IDA caption.

1. Identify the target window.
   - Prefer `scripts/capture_window.ps1 -ListWindows` to list visible windows.
   - For IDA, filter by `-ProcessName ida`; IDA 9.x ships a single `ida.exe` for 32/64-bit databases (`ida64` only exists in older installs). If unsure, filter by `-TitleRegex "IDA|Hex-Rays|pecode|Storm|private_cer"`.
2. Capture the target window.
   - Save screenshots into the current case directory, usually `screenshots/` below the report folder.
   - Use descriptive filenames such as `ida-pecode-main.png`, `ida-storm-loader.png`, or `ida-final-payload-config.png`.
3. Verify the output exists and has nonzero size.
   - If the image is blank or captures the wrong window, bring the target window to the foreground and capture again.
   - If IDA is minimized, the script restores the window before capture.
4. Embed the image in Markdown.
   - Use a relative Markdown path if the report and screenshot folder travel together.
   - Use an absolute path in chat messages when the image should render inside the DSH session interface.

## IDA 9.2 客户区截图规范

IDA 9.2 的证据图默认只保留反编译/伪代码客户区，不直接把顶层窗口截图嵌入报告。顶层窗口截图会包含标题栏、菜单栏、工具栏、颜色图例和视图标签，这些内容会稀释证据并占用横向空间。

推荐流程：

1. 先用 `capture_window.ps1` 按 PID 抓取完整窗口，避免抓错多个 IDA 实例。
2. 若中文行内注释或长字符串在右侧被截断，先将 IDA 伪代码字体缩小一级或两级，再重新抓图；不要通过读取 Qt 控件树定位视图，以免影响 IDA 进程。
3. 使用 `scripts/crop_ida_client.ps1` 裁剪客户区。默认适用于 1382x893 的 IDA 窗口：`Top=231`，`Right/Bottom=0` 表示一直保留到原图的最右/最下像素。输出不强制为正方形。
4. 对已有带中文标注的伪代码图，也应只裁掉标题区和 IDA 标签栏，保留红框、函数体和中文说明；如果裁剪后右侧仍有字符半截，回到第 2 步缩小字体。
5. 图内标注（裁剪后做）：对 caption 指向的关键 API/分支/常量画红框并配简短中文标签——用 `scripts/annotate_ida_screenshot.py`。框精确盖住目标行（不许悬空、不许偏右上），标签放空白区不遮挡代码，每图 2-3 处以内；没有值得框的目标就一处都不加，不要为加而加。
6. 无效信息控制：伪代码顶部的变量声明块（`int v0; // eax`、`_DWORD v4; // [esp+8h] [ebp-2Ch]` 一类）、诱饵导入列表、空白边距、残留的 `.text` 段列与滚动条都属无效信息。手段：伪代码窗口内 `Ctrl+G` 输入行号滚动到有效段；改截 IDA View 反汇编（无声明区、逐行有效）；换声明区精简的函数；或让帧从第一条有效代码起。单独只含函数签名的"签名帧"无信息量，禁止交付。
7. 紧裁与排版：先按内容紧裁（去右/下空白、滚动条、段列残留），再在右侧扩展一条浅灰分隔线的标签栏，编号中文标签与目标行水平对齐（短刻度线连接），红框画在代码行上——图注语言与标签一一对应。
8. 视觉复核必须确认：无 IDA 菜单/工具栏/标签栏/Functions 窗口；函数体和行号可读；右侧最后一列注释未被截断；四边落在代码上（任一侧出现整条空白带即拒收）；红框只强调与当前行为直接相关的代码且精确对准目标行；标签栏不遮挡代码；caption 提到的行内中文注释确实出现在画面内；声明区/诱饵导入等无效信息 ≤ 约 1/3；图注与截图中的样本、函数和行为一致。

### Mandatory upload gate

Do not upload or embed any screenshot until the final cropped file has been opened with an image viewer and reviewed pixel by pixel. Files named `*-raw.png` are capture intermediates and must never be uploaded.

Reject and recapture when any of the following is true:

- menus, toolbars, tabs, the Functions pane, blank margins, declarations, or unrelated code dominate the image;
- the key API, string, branch, loop, or semantic callee named in the caption is not directly visible;
- the image needs surrounding prose to prove that it shows the claimed behavior;
- the caption describes more of the call chain than the visible code actually contains.
- Chinese code comments or the rightmost meaningful code column are clipped, or the bottom of a key call/branch is cut off.
- variable declaration blocks (`int v0; // eax` / `_DWORD v4; // [esp+...]`), decoy import lists, or blank margins take up more than about one third of the frame height;
- any frame edge lands on blank space (a full blank band on the right, bottom, or top instead of code), or leftover scrollbar/segment-column pixels are visible;
- the frame is a lone signature frame (comment + `void func() {` with no behavioral content) — delete it and open the next frame at the key call sequence;
- the key API/branch has no visible Chinese IDB comment (or caption/prose explanation), or an optional red box/label misses the target line or covers code;
- a function/line comment the caption relies on is not visible inside the frame (it exists in the IDB but was scrolled out of view).

Before capture, resize or reduce the IDA pseudocode font as needed so the complete annotated call sequence fits in one frame. If producer and consumer cannot fit, create two tightly cropped ordered frames; never hide the missing lines behind a caption.

Review the entire local screenshot set before the first cloud upload. If one image fails after upload, stop adding revisions, remove or replace the stale invalid set, and re-run the visual gate for every image.

## Pseudocode inline Chinese comments (they do NOT come from disassembly comments)

Disassembly-level comments (`ida_bytes.set_cmt` on instructions) do **not** render inside the Hex-Rays
pseudocode view — only the function-level comment shows at line 1. To get per-line Chinese comments
visible in the pseudocode pane, run this inside a delayed (register_timer) GUI script after
`open_pseudocode`:

```python
cf = vu.cfunc
item = cf.body.find_closest_addr(call_insn_ea)   # probe = the call/xor instruction address
# walk UP to the enclosing statement: cit_* statement op codes are >= 71 (cot_* expressions < 71);
# is_expr() semantics are unreliable — do not use it as the stop condition
while item.op < 71:
    p = cf.body.find_parent_of(item)
    if p is None:
        break
    item = p
tl = ida_hexrays.treeloc_t()
tl.ea = item.ea
tl.itp = ida_hexrays.ITP_SEMI          # renders at end of the statement's line
cf.set_user_cmt(tl, comment_text)      # keep comments short
cf.save_user_cmts()
```

- Probe the call-instruction address by scanning the function (`print_insn_mnem(it) == "call"` plus
  target-name match). Using expression addresses or wrong `itp` values (e.g. `item.op`) produces
  **Orphan comments** — an escaped-garbage block rendered at the function tail. Always verify the
  rendered comment in a capture before batching the remaining functions.
- Clean orphan entries by iterating `for tl in cf.user_cmts:` (iterates treeloc_t keys), reading
  `cf.user_cmts.at(tl)` (a citem_cmt_t exposing `c_str()`/`used`), and setting `""`. Integer indexing
  raises.
- `user_cmts` is per-cfunc: opening one function's view and calling set/clean does not touch others.
- Templated scripts containing backslash-u sequences can become literal escape text (unicodeescape
  SyntaxError) — build such strings with `chr(92)` instead of backslash literals.


## In-image duplication, declaration zones, weak frames, and pairing

- **Never duplicate**: a Hex-Rays inline comment and an image-side label saying the same thing is a
  defect. Choose ONE channel per fact. Default: put the fact in the inline comment (visible in the
  pane) and drop the label column entirely; keep a side label only for facts that cannot live as a
  code comment (cross-function context).
- **Red boxes are optional, not default.** A box that drifts off its line (pitch drift, DPI change)
  is worse than no box. Re-measure line pitch from the actual screenshot per batch; if a box cannot
  be aligned confidently, ship the frame without boxes. One or two high-value boxes max; zero is fine.
- **Start frames below the declaration block.** Crop the first visible line at the first meaningful
  statement (after locals/zero-init noise). A frame that still shows >1/3 locals fails review even if
  the capture started at function top — re-crop lower.
- **Weak frames: drop, don't pad.** If a frame has fewer than ~2 facts worth showing (too little
  behavior, comment repeats the prose), delete it and fold its fact into a neighboring frame or the
  prose. Do not ship a frame just because it exists.
- **Layout follows the frame's shape — no fixed layout.** Decide per image, not per report. Judge the
  final cropped frame's aspect ratio (width / height) and pick the layout that serves it:
  - `>= ~1.6` (comfortable wide): single column at full document width. This is the best case; do not
    pair it with anything just because a neighbor exists.
  - `~1.2 – 1.6` (near-square): single column is acceptable if the code is legible at full width;
    otherwise select a wider segment (include longer lines / a lower region with more horizontal
    content) before considering layout tricks.
  - `< ~1.2` (tall-narrow, the terminal-screenshot trap): single column looks like a skinny strip.
    Options in order of preference: (a) re-crop wider — include the region with the longest code
    lines, or select a segment that naturally spans more columns of behavior; (b) pair with one
    semantically adjacent frame (same subsection, similar height) side by side; (c) ship single
    anyway if neither helps. Never pair just to pair.
  - Pairing, when used, keeps each image a separate block (see Feishu table-cell recipe below), pairs
    by section semantics, left = earlier in reading order, and requires similar heights (±20%);
    a tall frame next to a short one looks worse than either alone.
- **Optimize the frame before the layout.** Most "ugly narrow" problems come from the crop, not the
  layout: excluding long lines to avoid white space, or cutting a segment that would have been wide
  enough. Choose the segment by how much behavior it explains, then let the aspect ratio decide layout.

## Side-by-side (only when the frame shape calls for it): Feishu table cells

This is one option, not the default. Use it when a frame is genuinely tall-narrow and an adjacent
frame pairs well; otherwise keep single-column images. When pairing is warranted, do not fuse two
frames into one bitmap in a Feishu doc — keep each image a
separate block so readers can click/zoom individually, and place them in a borderless 1x2 table:

1. `docs +update --command block_insert_after --content '<table border="0" header-row="false"><colgroup><col width="440"/><col width="440"/></colgroup><tr><td><p>__LEFT__</p></td><td><p>__RIGHT__</p></td></tr></table>'`
2. `docs +media-insert` each image (width ~420 — half of the 900 doc width), then
   `block_move_after --block-id <cell placeholder p id> --src-block-ids <img block id>`
   (an img block CAN be moved into a table cell; verified in Feishu docx).
3. Delete the two placeholder paragraphs, refetch, verify each `<img>` sits between `<td` and `</td>`.
   `caption` survives inside the cell (renders under the image).

Gotcha that cost a long debug: `re.findall(r'<img id="([^"]+)" name="([^"]+)"')` yields `(id, name)`;
building `dict(findall(...))` makes block ids the keys. Map with `{name: bid}` explicitly.

## Visual quality bar (editorial figures)

These numbers exist because "looks off" complaints repeat otherwise. Apply them to every figure
intended for a report or article, not only IDA shots.

**Composition**
- Crop to content, then add a uniform **12 px white padding** and a **1 px border #D6D8DC**. Every
  figure in one deliverable uses the same padding/border so a page of figures reads as one set.
- Never ship a widget grab that still contains the right-hand scrollbar, the status bar, or a blank
  half-canvas: exclude the rightmost ~40 px when measuring the content edge; cap the bottom by line
  count (top + lines x pitch) instead of trusting the last dark pixel.
- Start the crop at the first **meaningful** line (after declarations/zero-init). Do not trust a fixed
  pixel offset: after computing `top = (line-1)*pitch - 5`, walk upward until the row above is blank
  (no dark pixels across the code area) and use that row. A sliced first line (half-height glyphs or
  a cut green comment) fails review.
- Display width = native pixel width, capped at **900 px**. Do not upscale narrow shots to a common
  width (fonts then differ between figures); do not downscale below 0.9x. Consistent *font size*
  reads as consistent sizing even when image widths differ.
- One figure per section paragraph; two figures only when the section genuinely has two subjects, and
  then both must share the same crop scale.

**Explanation channel (no duplicate layers)**
- All explanation goes into the **IDB** — a function-level comment in plain language at the top plus
  short line comments on the key statements. The screenshot then carries its own Chinese explanation.
- Do **not** add a PIL header band, side label column, or footer legend on top of IDB comments: that
  duplicates the same facts twice and is the most common "looks unprofessional" complaint.
- Line comments attach to **statements** (`op >= 71`) and render at ITP_SEMI. Comments placed on
  `if`/`switch` condition statements commonly fail to render or render on the wrong row — attach to
  the assignment/call statement inside the branch instead, or to the function comment.
- Caption in the document: one short line ("图：<what it shows>（绿色为逐行中文注释）"). No full
  sentence duplicated from the body text.

**Annotation audit gate**
- `ida_capture_session.ps1` runs `annotate_audit` and blocks on failure. Its defaults (density 0.25,
  no generic callee names) target L3 evidence figures. For editorial figures that need only 2-3
  comments per frame, set `"audit": {"mode": "warn", "min_density": 0.08}` in the shot plan and say
  why in the delivery note — do not silently disable auditing.

## Recover a stale IDA viewport

If `jumpto()` changes the address but the visible viewport does not move, create and activate a fresh disassembly view instead of repeatedly scrolling the stale view:

```python
import ida_kernwin

w = ida_kernwin.open_disasm_window("RegistryBehavior", None)
ida_kernwin.activate_widget(w, True)
ida_kernwin.jumpto(0x10002E40)
ida_kernwin.process_ui_action("GraphFlatView")
ida_kernwin.jumpto(0x10002E40)
ida_kernwin.refresh_idaview_anyway()
```

Use a second focused view when producer and consumer code cannot both remain readable in one frame.

## Scripted pseudocode capture: UI actions must run after the UI is ready

`ida_shot_plan.py` 已经内置了下面的定时器机制——**不要为每帧另写 `-S` 脚本**，用上面的单实例通道。这一节只在排查运行器或需要自定义帧时才需要看。

An `-S"script.py <EA>"` script runs during IDA startup, before the desktop layout is realized: calling `open_pseudocode` + `activate_widget` + `close_widget` at script time reports success but the visible state is later restored by the default layout, and the capture shows the old view again. Schedule the UI work in a one-shot `register_timer` callback:

```python
import ida_hexrays, ida_kernwin

def show(ea):
    ida_hexrays.open_pseudocode(ea, 0)
    w = ida_kernwin.find_widget("Pseudocode-A")  # vdui_t 不能直接传给 activate_widget
    iva = ida_kernwin.find_widget("IDA View-A")
    if iva:
        ida_kernwin.close_widget(iva, 0)         # 关掉竞争标签，让伪代码成为唯一编辑区视图
    if w:
        ida_kernwin.activate_widget(w, True)
    return -1  # 一次性定时器

ida_kernwin.register_timer(8000, show)  # 启动约 8 秒、布局就绪后再执行
```

Lessons from real captures: `open_pseudocode` returns a `vdui_t`, which `activate_widget` rejects — fetch the widget by title with `find_widget("Pseudocode-A")`; for the default 1382x893 window the client crop is `Left=430, Top=231`. If the key call sequence sits below the fold with a long declaration block above it, scroll the pseudocode view (Hex-Rays `Ctrl+G` + line number) so the declarations leave the frame before capturing, or capture a two-frame set.

## Preserve Chinese comments

If an MCP wrapper or PowerShell path stores Chinese comments as `????`, inspect the value with `ida_bytes.get_cmt`. Write the comment through IDAPython using ASCII `\uXXXX` escapes, refresh the disassembly, and verify the text in the real IDA window before capture. Keep comments short enough to fit the crop.

示例：

```powershell
$cap = "skills\ida-window-screenshot\scripts\capture_window.ps1"
$crop = "skills\ida-window-screenshot\scripts\crop_ida_client.ps1"
powershell -ExecutionPolicy Bypass -File $cap -ProcessId 74912 `
  -OutputDir C:\case\screenshots -OutputFile ida-e7-raw.png
powershell -ExecutionPolicy Bypass -File $crop `
  -InputFile C:\case\screenshots\ida-e7-raw.png `
  -OutputFile C:\case\screenshots\ida-e7-client.png `
  -Left 20 -Top 231
```

## Script

Live-window capture from PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File skills\ida-window-screenshot\scripts\capture_window.ps1 -ListWindows
powershell -ExecutionPolicy Bypass -File skills\ida-window-screenshot\scripts\capture_window.ps1 -ProcessName ida -TitleRegex "pecode|IDA|Hex-Rays" -OutputDir C:\case\screenshots -OutputFile ida-pecode.png
```

Scripted batch capture (one launch, all frames):

```powershell
powershell -ExecutionPolicy Bypass -File skills\ida-window-screenshot\scripts\ida_capture_session.ps1 `
  -Database E:\virus\case\sample.i64 `
  -Plan C:\case\screenshots\shot_plan.json
```

Copy `scripts/shot_plan.example.json` as the starting plan, set `out_dir`, and list every frame under `shots`. The runner writes `_capture_manifest.json` next to the PNGs; a nonzero exit code means at least one frame failed validation (missing, blank, or too small) and must be fixed in the plan — not by relaunching per frame.

The live-window script captures visible screen pixels for the chosen top-level window. It does not interact with or execute the analyzed program; it only brings the GUI window forward and copies the displayed pixels.

可选：**默认不标注**。只有红框能像素级精确对准目标行、且确实比 IDB 行注释更清楚时，才考虑加；坐标必须按裁剪后的像素实测。无法保证对齐就直接省略，不要为了“看起来有标注”而硬画。

```powershell
python skills\ida-window-screenshot\scripts\annotate_ida_screenshot.py `
  C:\case\screenshots\ida-e7-client.png C:\case\screenshots\ida-e7-final.png `
  --box "60,120,360,150" --label "ROR13 哈希解析 API" `
  --box "60,300,420,332" --label "生成 16 字节反 Hook 跳板" `
  --label-pos "-1,-1" --label-pos "640,640"
```

`--label-pos x,y` places that label at absolute pixels (put it on blank space); `-1,-1` keeps auto placement below/above the box. Keep 2-3 annotations per image; when no target deserves a box, add none.

## Report Guidance

When adding screenshots to a malware-analysis report, caption each image with the behavior it shows, for example:

- IDA export/function view showing the MSI custom action entry.
- Decompiled loader logic showing the decryption key or callback execution.
- Final payload strings or named functions showing persistence or network-configuration behavior.

Keep captions concise and behavioral. The report text before the image should explain what the function reads, transforms, creates, calls, or passes onward so the analysis remains searchable. Avoid proof-status labels, confidence grading, or evaluative wording around screenshots.

Use identifiable user-provided runtime screenshots in the corresponding behavior section. Do not substitute unrelated case images or generic detection pages.

Review all related report screenshots together after any screenshot correction. Check that every image has enough code, important visible callees are renamed, Chinese comments match exact lines, captions match the shown function, and dense producer/consumer behavior is split into ordered images when needed.

Reject any remote-thread screenshot whose caption claims injection while the image
shows only an import, string, unresolved wrapper, or generic `T1055` label. The
caption must identify the visible step in the concrete source-to-target chain.

For Feishu documents, insert searchable analysis text before the image, upload the image, move its block into the intended section, refetch that section, and verify the final order and that no uploaded image remains appended at the document end.
### Function-name consistency

Screenshot review must cover the call chain, not only the displayed entry function. Rename important visible callees in IDA using semantic ASCII names derived from their APIs, parameters, branches, strings, and xrefs. This applies especially to directory creation and cleanup, decryption, file writes, network, registry, process, and persistence functions. The code pane, title, caption, and explanation panel must use the same names; retain `sub_<address>` only when its role remains unclear.
