#!/usr/bin/env python3
"""tip_result_summary.py — 把 TIP task result JSON 规范化为 markdown（报告"云查杀"与限制清单数据源）。

用法: python tip_result_summary.py <task_result.json>

说明：
- TIP 字段名可能随版本变化，本脚本做大小写不敏感的宽容解析；解析不到的字段以 "-" 占位，
  一切以 artifacts/raw-tip/ 里的原始 JSON 为准，不得为对齐而改写原始响应。
- 引擎错误/不支持必须保留为"限制"，不得当作 clean。
"""
import sys, os, json, re

def find_key(d, *names):
    """大小写不敏感地找键（含下划线/驼峰变体）。"""
    if not isinstance(d, dict): return None
    norm = {re.sub(r"[_\s]", "", k).lower(): k for k in d}
    for n in names:
        k = norm.get(re.sub(r"[_\s]", "", n).lower())
        if k is not None: return d[k]
    return None

def esc(s): return str(s).replace("|", "\\|").replace("\n", " ")

def main(path):
    raw = open(path, "r", encoding="utf-8", errors="replace").read()
    print(f"# TIP task result 摘要：{os.path.basename(path)}\n")
    print(f"> 原始响应留档：`artifacts/raw-tip/{os.path.basename(path)}`；本摘要为规范化视图，冲突时以原始 JSON 为准。\n")
    try:
        doc = json.loads(raw)
    except Exception as e:
        # 容忍服务端转义问题：原样保留，提示人工处理
        print(f"⚠ JSON 解析失败（{e}）。不要修改原始文件，人工检查转义问题后重试。"); return 1
    code, msg = find_key(doc, "code"), find_key(doc, "message")
    print(f"- 信封：code={code}, message={msg}" + ("" if str(code) == "200" else " ⚠ 非 200，以下内容可能不完整"))
    data = find_key(doc, "data") or []
    if isinstance(data, dict): data = [data]
    if not isinstance(data, list): data = [data]
    for i, item in enumerate(data, 1):
        fname = find_key(item, "filename", "file_name", "name") or f"文件{i}"
        print(f"\n## {i}. {esc(fname)}\n")
        print("| 字段 | 值 |\n| --- | --- |")
        for label, *keys in [("文件类型", "filetype", "file_type", "type"),
                             ("大小", "size", "file_size"),
                             ("MD5", "md5"), ("SHA1", "sha1"), ("SHA256", "sha256"),
                             ("首次分析", "first_analysis_time", "first_seen"),
                             ("最近分析", "last_analysis_time", "last_seen")]:
            v = find_key(item, *keys)
            if v is not None: print(f"| {label} | {esc(v)} |")
        stats = find_key(item, "last_analysis_stats", "analysis_stats", "stats")
        if isinstance(stats, dict):
            print(f"| 检出统计 | {esc(' / '.join(f'{k}={v}' for k, v in stats.items()))} |")
        # 引擎结果：多种可能结构
        engines = find_key(item, "engine_results", "engines", "engine_result", "virus_engines", "detect_engines", "results")
        rows = []
        if isinstance(engines, list):
            for e in engines:
                if not isinstance(e, dict): continue
                en = find_key(e, "engine", "engine_name", "name", "av") or "?"
                res = find_key(e, "result", "detect", "verdict", "signature", "malware_name")
                rows.append((en, res if res not in (None, "", "clean", "undetected") else (res or "未检出")))
        elif isinstance(engines, dict):
            for en, res in engines.items():
                if isinstance(res, dict): res = find_key(res, "result", "detect", "verdict") or "?"
                rows.append((en, res if res not in (None, "", "clean", "undetected") else "未检出"))
        if rows:
            print("\n### 引擎检出\n")
            print("| 引擎 | 结果 |\n| --- | --- |")
            for en, res in rows: print(f"| {esc(en)} | {esc(res)} |")
        urls = find_key(item, "report_url", "report_urls", "urls")
        if urls:
            print("\n### 报告 URL（artifact 下载用）\n")
            for u in (urls if isinstance(urls, list) else [urls]):
                print(f"- {u}")
        errs = find_key(item, "errors", "error", "error_msg")
        if errs:
            print(f"\n⚠ 引擎错误/不支持（记录为限制，不作 clean 处理）：{esc(errs if isinstance(errs, str) else '; '.join(map(str, errs)))}")
    print("\n> 红线：空/不支持 ≠ clean；本摘要不含也不得包含 TIP-KEY、密码、内部凭据。")
    return 0

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__); sys.exit(2)
    sys.exit(main(sys.argv[1]))
