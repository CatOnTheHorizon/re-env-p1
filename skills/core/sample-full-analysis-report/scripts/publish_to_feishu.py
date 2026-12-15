#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""publish_to_feishu.py — 一键把分析报告 markdown 发布为飞书云文档（含图片自动归位）。

用法:
  python publish_to_feishu.py --md <report.md> --title "<标题>" [--images-dir <截图目录>] [--width 900]

流程（固化自 2026-10-30 SHS 报告发布的实操经验）:
  1. markdown 转义（代码块/反引号 span 跳过；\\ [ ] 转义；图片行 → 占位符）
  2. docs +create --doc-format markdown（标题走 --title，正文不带重复 # 标题）
  3. 逐图 media-insert（对齐 center、带 caption），从输出解析 block_id（兼容前置进度文本）
  4. fetch with-ids 拿占位符块 ID → block_move_after 图片归位 → block_delete 占位符
  5. 全文校验：img 块数 == 占位数、零占位残留

依赖: lark-cli 已登录（user 身份）；--file/--content @file 仅接受 cwd 相对路径（脚本自动 cd）。
"""
import argparse, json, os, re, shutil, subprocess, sys, tempfile

# Windows 下 lark-cli 常是 .cmd shim，CreateProcess 不带扩展名解析不到，必须 which 出全路径
LARK_EXE = shutil.which("lark-cli") or "lark-cli"

def run_lark(args, cwd=None, retries=3):
    """lark-cli 调用，网络类失败自动重试（退避 5s/15s/30s）。"""
    env = dict(os.environ, LARKSUITE_CLI_NO_UPDATE_NOTIFIER="1")
    delays = (0, 5, 15, 30)
    last = (1, "", "no attempt")
    for attempt in range(min(retries + 1, len(delays))):
        if delays[attempt]:
            import time as _t
            _t.sleep(delays[attempt])
        try:
            r = subprocess.run([LARK_EXE] + args, capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=cwd, env=env, timeout=300)
        except subprocess.TimeoutExpired:
            last = (1, "", "timeout after 300s"); continue
        last = (r.returncode, r.stdout, r.stderr)
        blob = (r.stdout or "") + (r.stderr or "")
        if r.returncode == 0:
            return last
        # 网络/网关类错误才重试；权限/参数/确认类错误不重试
        transient = any(k in blob.lower() for k in ("timeout", "econn", "enet", "refused", "reset",
                                                    "502", "503", "504", "temporary", "unavailable"))
        if not transient:
            break
    return last

def parse_json_tail(text):
    """lark-cli 输出可能带进度文本：取最后一个完整 JSON 对象（括号配对扫描，容忍嵌套）。"""
    cand = []
    for start in (m.start() for m in re.finditer(r"\{", text)):
        depth, instr, esc = 0, False, False
        for i in range(start, len(text)):
            ch = text[i]
            if instr:
                if esc: esc = False
                elif ch == "\\": esc = True
                elif ch == '"': instr = False
                continue
            if ch == '"': instr = True
            elif ch == "{": depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    cand.append(text[start:i + 1]); break
    for blob in reversed(cand):
        try:
            obj = json.loads(blob)
        except Exception:
            continue
        if isinstance(obj, dict) and "ok" in obj:
            return obj
    for blob in reversed(cand):
        try:
            return json.loads(blob)
        except Exception:
            continue
    raise RuntimeError("输出中未找到可解析 JSON: " + text[:300])

def esc_text(text):
    """跳过反引号 span，转义 \\ [ ]。"""
    parts = re.split(r"(`[^`]*`)", text)
    buf = []
    for p in parts:
        if p.startswith("`") and p.endswith("`"):
            buf.append(p)
        else:
            buf.append(p.replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]"))
    return "".join(buf)

def transform(md_path, out_path, placeholder_fmt):
    lines = open(md_path, encoding="utf-8").read().splitlines()
    out, in_code, first_h, placeholders, images = [], False, False, [], []
    for line in lines:
        if line.strip().startswith("```"):
            in_code = not in_code
            out.append(line); continue
        if in_code:
            out.append(line); continue
        m = re.match(r"!\[([^\]]*)\]\(([^)]+)\)", line.strip())
        if m:
            img = m.group(2).split("/")[-1]
            key = os.path.splitext(img)[0]
            placeholders.append(key)
            images.append(img)
            out.append(placeholder_fmt.format(key=key))
            continue
        if not first_h and line.startswith("# "):
            first_h = True
            continue  # 标题走 --title
        m2 = re.match(r"^(#{1,3}\s+)(.*)", line)
        if m2:
            out.append(m2.group(1) + esc_text(m2.group(2))); continue
        if line.startswith(">"):
            out.append("> " + esc_text(line[2:]) if len(line) > 1 else line); continue
        if line.startswith("|"):
            cells = line.split("|")
            out.append("|".join(esc_text(c) if idx not in (0, len(cells) - 1) else c for idx, c in enumerate(cells)))
            continue
        m3 = re.match(r"^(\s*-\s+)(.*)", line)
        if m3:
            out.append(m3.group(1) + esc_text(m3.group(2))); continue
        out.append(esc_text(line))
    open(out_path, "w", encoding="utf-8").write("\n".join(out))
    return placeholders, images

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--md", required=True)
    ap.add_argument("--title", required=True)
    ap.add_argument("--images-dir", default=".")
    ap.add_argument("--width", default="900")
    ap.add_argument("--caption-prefix", default="证据截图")
    ap.add_argument("--parent-token", default=None, help="可选父文件夹 token")
    a = ap.parse_args()

    md_abs = os.path.abspath(a.md)
    workdir = tempfile.mkdtemp(prefix="feishu_pub_")
    ph_fmt = "【图片占位：{key}】"
    feishu_md = os.path.join(workdir, "feishu_report.md")
    placeholders, images = transform(md_abs, feishu_md, ph_fmt)
    print(f"[1] 转义完成：占位 {len(placeholders)} 个，图片 {len(images)} 张")

    args = ["docs", "+create", "--doc-format", "markdown", "--as", "user", "--title", a.title, "--content", "@" + os.path.basename(feishu_md)]
    if a.parent_token:
        args += ["--parent-token", a.parent_token]
    code, out, err = run_lark(args, cwd=workdir)
    created = parse_json_tail(out if out.strip() else err)
    if not created.get("ok"):
        print("[!] create 失败：", (created.get("error") or {}).get("message", "")[:200])
        print("[!] code=", code, " out=", (out or "")[:300], " err=", (err or "")[:300]); return 1
    doc_id = created["data"]["document"]["document_id"]
    url = created["data"]["document"].get("url", "")
    print(f"[2] 文档已创建：{doc_id} {url}")

    img_block_ids, img_failures = [], []
    for key in placeholders:
        img_path = os.path.basename(images[placeholders.index(key)])
        code, out, err = run_lark(["docs", "+media-insert", "--doc", doc_id, "--file", img_path,
                                   "--align", "center", "--caption", f"{a.caption_prefix}：{key}", "--width", a.width],
                                  cwd=a.images_dir)
        try:
            j = parse_json_tail(out if out.strip() else err)
            img_block_ids.append(j["data"]["block_id"])
            print(f"[3] 图片 {img_path} → block {j['data']['block_id']}")
        except Exception as e:
            print(f"[!] media-insert 解析失败（{key}）：{e}\n原始输出尾部：{(out or err)[-300:]}")
            img_failures.append(key)  # 单图失败不中断：继续后续图，失败占位符保留人工补

    if img_failures:
        print(f"[!] {len(img_failures)} 张图片插入失败：{img_failures}（占位符将保留在文档中供人工补图）")

    moved_ok = []
    if img_block_ids:
        code, out, err = run_lark(["docs", "+fetch", "--doc", doc_id, "--detail", "with-ids", "--scope", "keyword",
                                   "--keyword", "图片占位", "--as", "user"])
        ph_ids = dict(re.findall(r'<p id=\\?"([^"\\]+)\\?">【[^】]*：([^】]+)】', out.replace('\\"', '"') if '\\"' in out else out))
        id_by_key = {v: k for k, v in ph_ids.items()}
        ok_keys = [k for k in placeholders if k not in img_failures]
        for key, img_bid in zip(ok_keys, [b for k, b in zip(placeholders, img_block_ids) if k not in img_failures]):
            ph_id = id_by_key.get(key)
            if not ph_id:
                print(f"[!] 占位符未找到：{key}"); continue
            code, out, err = run_lark(["docs", "+update", "--doc", doc_id, "--command", "block_move_after",
                                       "--block-id", ph_id, "--src-block-ids", img_bid, "--as", "user"])
            print(f"[4] 归位 {key}: {'ok' if '\"result\": \"success\"' in out else out[-200:]}")
            if '"result": "success"' in out:
                moved_ok.append(ph_id)
    # 只删除已归位图片对应的占位符；失败图的占位符保留供人工补图
    if moved_ok:
        code, out, err = run_lark(["docs", "+update", "--doc", doc_id, "--command", "block_delete",
                                   "--block-id", ",".join(moved_ok), "--as", "user"])
        print(f"[5] 占位符清理：{'ok' if '\"result\": \"success\"' in out else out[-200:]}")
        code, out, err = run_lark(["docs", "+update", "--doc", doc_id, "--command", "block_delete",
                                   "--block-id", ",".join(id_by_key.values()), "--as", "user"])
        print(f"[5] 占位符删除：{'ok' if '\"result\": \"success\"' in out else out[-200:]}")

    code, out, err = run_lark(["docs", "+fetch", "--doc", doc_id, "--as", "user"])
    content = parse_json_tail(out)["data"]["document"]["content"]
    n_img = len(re.findall(r"<img ", content))
    n_ph = content.count("图片占位")
    print(f"[6] 校验：img 块 {n_img}，占位残留 {n_ph}")
    print(f"完成：{url}")
    return 0 if (n_img == len(placeholders) and n_ph == 0) else 3

if __name__ == "__main__":
    sys.exit(main())
