---
name: anyrun-sample-acquisition
description: "从 ANY.RUN 公开任务流检索/下载新鲜恶意样本（含 MalwareBazaar 渠道）。用户要求'去 any.run 下样本/拿新鲜样本/公开样本流检索'或按家族 tag 获取现网样本时使用。"
---

# ANY.RUN 样本获取

**不要从零写浏览器自动化**——完整工具箱已存在并实测验证（2026-10-25/26/27）：

```text
tools\anyrun-automation\
```

方法论与坑位全集：`~/ai-brain/notes/anyrun-automation.md`（必读）。

## 快速用法

```bash
cd tools\anyrun-automation

python anyrun.py status                    # 检查 Cloudflare/登录态
python anyrun.py search "lumma" --malicious-only    # 阶段一：tag 检索入库（直接写 tag 名，不加 #）
python anyrun.py list --status pending --limit 10   # 查看结果
python anyrun.py download --limit 2        # 阶段二：下载 pending 样本到 samples/（AES zip 自动解密，内层哈希校验）
```

无 GUI 通道（cookies 点火后）：`anyrun_headless.py search <tag>` / `download`。
MalwareBazaar 渠道：`bazaar.py info/get/tag`（Auth-Key 已配置）。

## 硬规则

- **Cloudflare**：必须本机真实 Chrome 有头 + 持久化 profile（`~/.anyrun-tool/profile`）；playwright 自带无头必被拦。登录态过期跑 `anyrun.py login`（表单在 login.any.run 的 iframe + Turnstile，需要人点一下）。
- **下载按钮叫 "Get sample"**（不是 Download），非标准 button，要 get_by_text；产物是 AES zip（密码 `infected` 备选 `malware`），需 pyzipper；哈希校验针对**内层**文件。
- 检索走 WebSocket，抓包拿不到结果，只能 DOM 轮询判稳；每次搜索仅最新约 50 条。
- 本机网络不通 any.run 时走系统代理（Clash 127.0.0.1:7890，playwright/浏览器自动继承；curl 测试需 `-x`）。
- 工具只取回并记录，**不执行样本**；样本只入隔离分析环境（TIP 云沙箱 / VMware Debug VM）。

## 与分析流水线衔接

下载后的样本走 `sample-full-analysis-report` 流水线（static_triage → TIP 上传 → 规则生成）。账号具备下载权限的前提：能手动下载的付费/注册账号即可，凭证在浏览器 profile 中，不需要也不得在脚本里硬编码。
