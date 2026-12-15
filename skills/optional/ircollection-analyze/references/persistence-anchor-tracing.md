# 持久化锚点前溯

用于服务、Run、计划任务、WMI 或其他持久化项已出现，需要追踪此前约半小时的二/三阶段落地和入口的场景。示例名称和路径均为占位符。

## 锚点和窗口

- 记录持久化证据位置、键/值或任务动作、原始时间字段和时区。
- 将 hive key last-write 称为最早保留的持久化相关时间，不当作服务创建或首次感染时间。
- 默认窗口为锚点前 30 分钟至后 10 分钟；按事件覆盖、浏览器数据库范围、休眠或循环覆盖扩展。
- UTC、本地偏移、浏览器 epoch、FILETIME 和 hive 时间分别说明解码方式。

## 文件元数据

对 Metadata/files.jsonl 流式查询时间窗口，再筛选 Downloads、Temp、SystemTemp、Users\Public、AppData\Local\Temp、ProgramData、Startup、Tasks、Desktop、Recent 和 ImagePath 同目录。按以下关系聚簇：

- 创建时间相差数秒至数分钟；
- 文件大小完全相同或扩展组合一致；
- 同一父目录，随后迁移到另一个短名目录；
- 与压缩包、Recent LNK 或服务 ImagePath 在时间上相邻。

把结果写成文件簇、复制或解压线索，不写成已执行。记录命中数、坏行、截断和 FILEINFO 覆盖限制。

## 浏览器和 LNK

对 Chrome、Edge、Firefox 同时导出 downloads 与 visits。保留下载开始/结束、目标路径、状态、危险类型、referrer、tab URL 和完整 URL chain。关注仿冒登录、AI、更新页面、短链和 download/load 路径。

Recent LNK/JumpList 应提取目标绝对路径、LNK 创建/修改时间、目标大小、工作目录和参数。LNK 证明 Shell/用户活动引用，不等于解压、执行或服务创建。失败或重复下载要与没有记录区分。

## 执行和库存

- Prefetch：记录版本、内部运行槽和引用路径；不支持的版本列为缺口。
- Amcache：保留路径、程序名、大小、ProgramId、FileId；FileId 是取证检索标识，不能替代完整文件哈希。
- BAM/Shimcache：作为执行/兼容性旁证，不解释为精确运行时间；脏 hive 和未重放 LOG1/LOG2 必须说明。
- 4688/Sysmon/EDR：核对命令行、父进程、PID 创建时间和用户；只有直接证据才建立父子实线。
- PowerShell/WMI/7045/4697/任务事件：使用锚点前后窄窗口查询客户端 PID、脚本和动作。

只有 FILEINFO、LNK 和 Amcache 时，应写落地/交互强支持、直接执行未确认。

## Defender

查询 Windows Defender Operational 的 5007、1116-1119。把 Old/New Value 与文件簇和持久化时间对齐，重点关注根目录、Users、ProgramData、Program Files 等大范围排除和可疑目录排除。MPLog 当前 exclusions 只证明采集时状态，不能单独回推添加时间或修改者。

## 证据链

推荐拆成：

投递（浏览器/邮件/共享/管理平台） -> 压缩包或载荷落地 -> 复制/解压文件簇 -> 访问或执行 -> 持久化 -> 防护规避

直接事件或完整实物为已确认；多源时间/路径/库存旁证为强支持；缺少服务端、发送方、账号或父进程时写明未知和补采对象。报告引用事件文件、record ID、JSONL 行号或 hive 键/值，并区分文件本体未采集和文件未存在。
