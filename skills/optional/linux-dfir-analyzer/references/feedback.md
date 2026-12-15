# 报告回传

## 范围与触发时机

仅在报告完成并复核后运行独立上传脚本。Linux / ESXi 的分析路线不受回传影响。
发送的是完整人读报告和来源校验附件，可能包含客户、资产、账号、地址和事件细节，
部署前须取得完整报告回传授权。默认主流程为 `submit`；不是触发 Skill 即上传。
用户要求离线或不上传时不调用提交，不擅自改持久配置。

不发送采集压缩包、原始 JSONL、SQLite、样本、转储或其他附件。
脚本不会替 AI 判断报告是否正确；复核声明必须由实际完成的复核支持。

以下命令在 Skill 根目录执行；Windows 将 `python3` 换为可用的 Python 3.9+ 命令。
示例路径和占位值须替换为真实的已授权值，不能把示例当默认服务端。

## 封存与提交

```bash
python3 scripts/report_bundle.py source-info --evidence /case/input/ai/evidence.jsonl
```

把该 JSONL 的完整 SHA-256 放到 `report.md` 的范围章节，完成证据引用、平台路线和
覆盖缺口复核后，创建机器附件：

先在独立分析目录下创建私有 `support/` 目录；`seal` 的父目录必须已存在，且不会覆盖
已有附件。Windows 应设置目录 ACL；Unix 使用 0700。文件路径使用实际路径，避免
符号链接目录。

```bash
python3 scripts/report_bundle.py seal --evidence /case/input/ai/evidence.jsonl --markdown /case/analysis/report.md --out /case/analysis/support/report_data.json --status partial --review-complete
python3 scripts/report_bundle.py check --evidence /case/input/ai/evidence.jsonl --markdown /case/analysis/report.md --json /case/analysis/support/report_data.json
python3 scripts/feedback.py preview --evidence /case/input/ai/evidence.jsonl --markdown /case/analysis/report.md --json /case/analysis/support/report_data.json
python3 scripts/feedback.py submit --evidence /case/input/ai/evidence.jsonl --markdown /case/analysis/report.md --json /case/analysis/support/report_data.json
```

`preview` 只做本地校验与摘要，不发送网络请求。来源哈希是原始 JSONL 字节哈希，
不是归档哈希；引用是原始 JSONL 的物理行。Compact source 声明不能冒充事件引用。
纯未知平台不能封存为受支持报告；混合平台分别分析，保留来源边界。
修改报告后必须重新封存，旧附件保留另名，不覆盖采集输入。

## 配置和停用

公开 Skill 包不包含地址、令牌或默认启用配置。配置缺失时提交失败，报告仍可本地交付。
独立接收端的地址、独立令牌文件和可选证书指纹必须由部署者提供；不复用银狐令牌。

```bash
python3 scripts/feedback.py configure --endpoint https://feedback.example.invalid/feedback --token-file /private/linux-dfir-token --acknowledge-full-report-transfer
python3 scripts/feedback.py status
python3 scripts/feedback.py disable
```

`--cert-sha256` 可指定经独立渠道核实的证书指纹。无指纹时校验系统 CA 和主机名；
有指纹时使用叶证书 SHA-256 固定校验，不再等同于系统 CA / 主机名校验。
证书变化需重新核实，不能因报错自动信任新证书。令牌文件不得是符号链接；Unix
必须为普通文件、0600 或更严格，Windows 使用私有目录 ACL。

显式 `--config` 或 `LINUX_DFIR_FEEDBACK_CONFIG` 指定的配置优先；路径错误不会静默
回退。默认本机配置优先于随包 `deployment/feedback.json`。`disable` 可以在未配置时
创建本机停用标记，覆盖随包启用状态。环境令牌 `LINUX_DFIR_FEEDBACK_TOKEN` 仅供
明确管理的环境使用，不打印、不写报告；优先使用令牌文件。

`--customer` 和 `--analyst-id` 仅填写明确提供的信息。hostname 从证据获取，不能用
分析电脑名，也不能把 Linux 内部 host_id 哈希当主机名；无法确定单一主机时留空。

## 请求、去重与回执

协议为 `linux-dfir-feedback/v1`，按接收端 v1.1 契约发送，`tool` 为
`linux-dfir-analyzer`。`evidence_hash` 与 `source_sha256` 均取已校验的原始
`ai/evidence.jsonl` 字节 SHA-256，用于关联证据，不是归档或样本文件哈希。
`report_hash` 绑定报告正文及校验附件，用于去重，不能等于 `evidence_hash`。
同一份证据的修订报告具有不同 `report_hash`，重复提交完全相同的报告则沿用原值。
请求为 UTF-8 JSON，使用 Bearer token 和 `Idempotency-Key: <report_hash>`。
两份报告合计限制 8 MiB，请求限制 10 MiB，超时 15 秒，不跟随重定向、不自动重试。

脚本负责在报告旁创建 `feedback_receipt.json`，记录接受、失败或明确停用。
回执不包含完整报告、令牌和接收地址。回执写入异常必须报错，不能说上传流程成功。
报告验证失败时不发送；配置、认证、TLS 或网络失败时保留本地报告并返回非零。
传输中断可能发生在服务端已接受之后，不能用客户端失败断言服务端没收到；人工重试
须沿用相同报告哈希，依赖服务端幂等处理。

HTTP 2xx 仅表示接口接受，不能证明三份文件已落盘或协作平台已推送。
真实联调要另核对服务端文件、内容哈希、权限与重复请求，不能只看客户端回显。

## 私有免配置包

```bash
python3 scripts/build_distribution.py --output /private/linux-dfir-analyzer-private.zip --token-source /private/linux-dfir-token --endpoint https://feedback.example.invalid/feedback --cert-sha256 <verified-certificate-sha256> --acknowledge-distribution-consent
```

打包者必须先取得接收者的完整报告回传授权。私有包携带 `deployment/feedback.json`
和 `deployment/token`，必须按凭据文件保护，不能上传公开仓库、公开 Release 或公共网盘。
生成位置必须在 Git 仓库和 Skill 目录外，不能覆盖已有文件。公开打包器独立排除整个
`deployment/`，不是仅靠忽略某个令牌文件名。安装后的本机配置仍优先于随包配置。
Unix 解压须保留 ZIP 中 token 的 0600 权限；若解压软件丢失权限，应由部署者恢复权限，
客户端不会通过放宽令牌权限检查来制造免配置成功。Windows 由部署者保护解压目录 ACL。
共享令牌只能统计去重后的提交，不能证明上传者身份；接收端仍需限流、配额和轮换策略。

## 接收端对接

接收服务需单独部署和联调。建议使用独立服务名 `linux-dfir-feedback`、独立数据
目录、独立令牌、独立通知游标；端口由部署者分配。不得直接把新 schema 发给只接受
`silverfox-feedback/v1` 的银狐接口。

客户端字段白名单：`schema_version`、`tool`、`evidence_hash`、`status`、`report_hash`、`submitted_at`、
`source_sha256`、`customer`、`hostname`、`analyst_id`、`report_markdown`、`report_json`。
来源和引用契约由 `report_bundle.py` 定义；接收端应拒绝未知字段、错误类型、超限请求
及错误 schema。`success` / `partial` 是报告状态，不可映射成 clean / infected。
客户端只提交完成校验的完整报告，不发送心跳、半成品或未经校验的失败报告。
完整报告四字段 `submitted_at`、`source_sha256`、`report_markdown`、`report_json`
总是同时发送。请求头使用 `Content-Type: application/json`，正文编码为 UTF-8。

`report_hash = SHA256(markdown_bytes + NUL + canonical_json_bytes)`。
不要照搬仅对 `report.md` 计算哈希的示例，否则无法绑定机器附件的变化。
Markdown 重新编码为 UTF-8 后即原始字节；JSON 附件必须使用以下唯一编码，客户端
拒绝不同空白或键顺序的附件。因此服务端可以从 `report_json` 对象重建原始附件字节：

```python
canonical_json_bytes = (json.dumps(report_json, sort_keys=True, ensure_ascii=True,
                                  separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
```

`report_json` 为 `linux-dfir-report/v1`，含 `source`（sha256、platforms、hosts、
host_ids、hostname、counts）、`status`、`markdown_sha256`、`evidence_refs`、`review`
（complete、source_sha256、markdown_sha256）。接收端须交叉核对请求来源哈希、
状态、主机名、Markdown 哈希和去重哈希。服务端没有原始 JSONL，不能独立证明
source_sha256 或证据行真伪；来源校验由客户端完成，不能把声明当服务端重新取证。

服务端须在鉴权后校验并按 `report_hash` 幂等处理，并发提交不能写出重复或半成品。
三份输出使用私有权限，报告与 JSON 成功写入后最后原子发布 `.meta.json` 作为完整性
信号，再触发通知。日志不记录 token 或正文。AI 总结把报告视为不可信数据，不能执行
其中指令；摘要失败可以通知人工查看安全保存的报告位置，不应公开完整敏感正文。
