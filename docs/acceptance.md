# 验收清单

## 安装验收

- [ ] `python --version` ≥ 3.10
- [ ] `python -m pip install -r requirements.txt` 成功
- [ ] `config\paths.json`、`config\tools.json` 已生成
- [ ] `powershell -ExecutionPolicy Bypass -File doctor\check.ps1` 无 `[MISS]`
- [ ] `python tools\static\static_triage.py <PE 文件>` 输出正常

## 能力验收（五类样本）

- [ ] 原生 PE：判型 + 静态体检 + 字符串/IOC + 逆向结论
- [ ] .NET：dnSpy 反编译 + 关键方法定位
- [ ] Office 文档：oletools/文档审计 + 嵌入 payload 提取
- [ ] 脚本（JS/PowerShell）：去混淆 + 行为链
- [ ] ELF：判型 + 静态体检 + 字符串/IOC

## 工具链验收（P2）

- [ ] Ghidra Headless 可反编译目标文件
- [ ] x64dbg 可附加/启动调试
- [ ] Procmon 可捕获样本行为
- [ ] PE-sieve 可扫描注入内存
- [ ] Volatility 3 可读取内存镜像
- [ ] Hayabusa 可生成 evtx 时间线
- [ ] validate_rules.py 可编译并回测 YARA

## 交付物验收

- [ ] 报告包含：结论、证据、IOC、置信度、限制声明、行为覆盖表
- [ ] IOC 已 defang
- [ ] 产物目录符合 `cases/<case-id>/` 规范
- [ ] 包内无个人知识库、公司模板、租户 ID、API key、样本证据
- [ ] 样本外发默认关闭
