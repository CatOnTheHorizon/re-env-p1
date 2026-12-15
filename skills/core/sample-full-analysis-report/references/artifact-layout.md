# 产物目录约定

```
<case-root>/sample-analysis/
├── samples/            # 原始文件副本（只读）+ 工作副本；命名保留原始文件名
├── report/
│   ├── 样本分析报告.md          # 主报告（分析中状态起步，逐步充实）
│   ├── 样本分析报告.docx        # 最终交付（documents:docx 生成）
│   ├── 样本可视化分析报告.html  # 可选，visualize skill 生成
│   ├── 沙箱分析报告.md          # 通道 A/B 动态分报告
│   ├── 逆向分析报告.md          # IDA/dnSpy 分报告
│   ├── 情报分析报告.md          # 拓线与溯源分报告
│   └── middle_files.tar.gz     # 中间产物归档（可选）
├── scripts/            # 本次分析实际使用的脚本与命令记录（含复现命令清单）
├── rules/
│   ├── *.yar *.yml             # YARA / Sigma 规则
│   └── known-clean/            # 干净样本库（误报回测）
└── artifacts/
    ├── static_triage.md        # static_triage.py 输出
    ├── pcap_triage.md          # pcap_triage.py 输出
    ├── tip_summary.md          # tip_result_summary.py 输出
    ├── raw-tip/                # TIP 原始 JSON（upload/task/artifact 全留档）
    ├── dumps/                  # 内存转储 / PE-sieve dump
    └── poc/                    # 解密/解包中间文件
```

## 规则

- 原始样本入库前先算哈希；`samples/` 下文件保持只读属性。
- `artifacts/raw-tip/` 保留 TIP 上传响应、task result、artifact 下载尝试的原始 JSON（密钥与密码除外，永远不入产物）。
- `rules/known-clean/` 基线：System32 常见签名 EXE/DLL ≥10 个 + .NET 系统程序集 ≥5 个；每次回测结果计入规则验证记录。
- 报告附录"产物清单"逐条列出相对路径；"使用的工具"记录工具名 + 版本号。

## 干净样本库初始化

全局基线已就绪（12 个 System32 签名文件 + manifest.json），直接引用即可：

```text
skills\sample-full-analysis-report\known-clean-baseline
```

validate_rules.py 的 `--clean-dir` 默认指向它；如案件需要专属基线再按下方步骤扩充：

```powershell
mkdir sample-analysis\rules\known-clean
copy C:\Windows\System32\notepad.exe sample-analysis\rules\known-clean\
copy C:\Windows\System32\cmd.exe     sample-analysis\rules\known-clean\
# … 补足 ≥10 个签名系统文件；记录每个文件的 SHA256
```
