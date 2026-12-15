#!/usr/bin/env python3
"""tip_submit_and_poll.py — TIP 云沙箱提交与轮询（字段名/语义已在 2026-10-29 实测验证）。

用法:
  # 异步提交（推荐）：秒级返回，之后用 tip_poll.py 后台轮询
  python tip_submit_and_poll.py <raw输出目录> <加密zip> --submit-only
  # 兼容旧行为：提交后原地轮询到窗口结束
  python tip_submit_and_poll.py <raw输出目录> <加密zip> [轮询窗口秒数，默认540]

两种模式都会写 <raw输出目录>/tip-task.json（task_id、压缩包哈希、引擎选项、状态、
时间戳、结果文件路径），作为幂等键与跨会话续查依据。--submit-only 只写 status=submitted。

已验证事实（详见 ~/ai-brain/decisions/2026-10-28-sample-full-analysis-pipeline.md）：
- 上传 multipart 字段：source=ANALYSIS_WEB、password=<压缩密码>、
  engine_options=static,dynamic,ioa,cape,local_cloud,machine、file=<加密zip>
- task_id = 上传压缩包的 SHA256（64 hex），因此同一压缩包重复提交是幂等的
- 轮询 HTTP 400 + {"status":"PROCESSING"} 属正常中间态，继续重试
- 产物下载：GET /api/tip/analysis/artifact/download?type=cape_report|ioa_report|static_strings
  &sha256=<文件sha256>（相对 report_url 直接拼 BASE）

红线：API-only、trust_env=False 直连不走代理、TIP_API_KEY 从环境变量读、绝不打印、密码不入产物。
"""
import hashlib, io, json, os, sys, time, uuid, urllib.request, urllib.error
from datetime import datetime

BASE = "https://analysis.tip.asiainfo-sec.com"
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
ENGINE_OPTIONS = "static,dynamic,ioa,cape,local_cloud,machine"


def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def req(url, data=None, headers=None, timeout=120):
    r = urllib.request.Request(url, data=data, headers=headers or {})
    with OPENER.open(r, timeout=timeout) as resp:
        return resp.status, resp.read()


def multipart(fields, files):
    bound = uuid.uuid4().hex
    buf = io.BytesIO()
    for name, value in fields.items():
        buf.write(f"--{bound}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n".encode())
    for name, (fname, payload, ctype) in files.items():
        buf.write(f"--{bound}\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"{fname}\"\r\n"
                  f"Content-Type: {ctype}\r\n\r\n".encode())
        buf.write(payload); buf.write(b"\r\n")
    buf.write(f"--{bound}--\r\n".encode())
    return buf.getvalue(), f"multipart/form-data; boundary={bound}"


def task_file(raw_dir: str) -> str:
    return os.path.join(raw_dir, "tip-task.json")


def write_task(raw_dir: str, record: dict) -> None:
    """原子写 tip-task.json，避免轮询进程读到半截文件。"""
    path = task_file(raw_dir)
    tmp = path + ".tmp"
    record["updated_at"] = now()
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(record, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    os.replace(tmp, path)


def read_task(raw_dir: str) -> dict | None:
    try:
        with open(task_file(raw_dir), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None


def is_complete(item: dict) -> bool:
    """完成态判据：实测 API 返回 `last_analysis_date`，`last_analysis_time` 恒为 null。"""
    return bool(item.get("last_analysis_date") or item.get("last_analysis_time"))


def poll_once(task_id: str, key: str):
    """返回 (raw_bytes|None, parsed|None)；PROCESSING 视为 None。"""
    try:
        status, raw = req(f"{BASE}/api/tip/analysis/get/task/result?task_id={task_id}",
                          headers={"TIP-KEY": key})
    except urllib.error.HTTPError as e:
        err = e.read()
        if b"PROCESSING" in err:
            return None, None
        raise
    return raw, json.loads(raw)


def main() -> int:
    args = sys.argv[1:]
    submit_only = "--submit-only" in args
    args = [a for a in args if a != "--submit-only"]
    if len(args) < 2:
        print(__doc__)
        return 1
    raw_dir, archive = args[0], args[1]
    window = int(args[2]) if len(args) > 2 else 540
    key = os.environ.get("TIP_API_KEY")
    if not key:
        print("错误：TIP_API_KEY 未设置"); return 1
    password = os.environ.get("TIP_UPLOAD_PASSWORD", "virus")
    os.makedirs(raw_dir, exist_ok=True)
    payload = open(archive, "rb").read()
    task_id = hashlib.sha256(payload).hexdigest()

    # 幂等：同一压缩包已提交且状态未失败时，跳过重复上传。
    prev = read_task(raw_dir)
    reuse = bool(prev and prev.get("task_id") == task_id
                 and prev.get("status") in ("submitted", "processing", "done"))
    if reuse:
        print(f"已存在同哈希任务（status={prev['status']}），跳过重复上传：task_id={task_id}")
        print(f"状态文件：{task_file(raw_dir)}")
        if submit_only or prev["status"] == "done":
            return 0 if prev["status"] == "done" else 2
        record = prev  # 直接进入轮询，不再上传
    else:
        record = {}

    print(f"压缩包：{os.path.basename(archive)}，{len(payload):,} B，task_id(=SHA256)={task_id}（密码不入记录）")

    if not reuse:
        body, ctype = multipart(
            {"source": "ANALYSIS_WEB", "password": password, "engine_options": ENGINE_OPTIONS},
            {"file": (os.path.basename(archive), payload, "application/zip")})
        try:
            status, raw = req(f"{BASE}/api/tip/analysis/upload", data=body,
                              headers={"TIP-KEY": key, "Content-Type": ctype}, timeout=300)
        except urllib.error.HTTPError as e:
            err = e.read()
            print(f"upload：HTTP {e.code}，错误体前 400 字节：{err[:400]}")
            open(os.path.join(raw_dir, "upload_response_error.json"), "wb").write(err)
            return 1
        open(os.path.join(raw_dir, "upload_response.json"), "wb").write(raw)
        up = json.loads(raw)
        print(f"upload：HTTP {status}，code={up.get('code')}，msg={up.get('msg') or up.get('message')}")
        if str(up.get("code")) != "200":
            return 1

        record = {
            "task_id": task_id,
            "archive": os.path.basename(archive),
            "archive_sha256": task_id,
            "archive_bytes": len(payload),
            "engine_options": ENGINE_OPTIONS,
            "status": "submitted",
            "submitted_at": now(),
            "updated_at": now(),
            "raw_dir": os.path.abspath(raw_dir),
            "result_file": "",
            "attempts": 0,
            "last_error": "",
        }
        write_task(raw_dir, record)
        print(f"已提交（submit-only={'是' if submit_only else '否'}），状态文件：{task_file(raw_dir)}")

    if submit_only:
        print(f"后台轮询：python {os.path.basename(__file__).replace('tip_submit_and_poll', 'tip_poll')} "
              f"{task_id} {os.path.join(raw_dir, 'task_result.json')} --window 1800 --task-file {task_file(raw_dir)}")
        return 0

    deadline = time.time() + window
    last = None
    while time.time() < deadline:
        record["attempts"] = record.get("attempts", 0) + 1
        try:
            raw, result = poll_once(task_id, key)
        except urllib.error.HTTPError as e:
            record["last_error"] = f"HTTP {e.code}: {e.read()[:200].decode('utf-8', 'replace')}"
            write_task(raw_dir, record)
            print(f"  poll：{record['last_error']}"); time.sleep(45); continue
        if result is None:
            record["status"] = "processing"
            write_task(raw_dir, record)
            print("  poll：任务处理中（PROCESSING）…")
            time.sleep(45); continue
        open(os.path.join(raw_dir, "task_result.json"), "wb").write(raw)
        items = result.get("data") or []
        line = f"  poll：{len(items)} 文件，" + json.dumps([it.get("last_analysis_stats") for it in items])
        if line != last:
            print(line); last = line
        if items and all(is_complete(it) for it in items):
            record.update(status="done", result_file=os.path.abspath(os.path.join(raw_dir, "task_result.json")),
                          last_error="")
            write_task(raw_dir, record)
            print("  任务完成 ✓（原始响应留档 task_result.json）")
            print("  下载产物示例：GET /api/tip/analysis/artifact/download?type=cape_report&sha256=<文件sha256>")
            return 0
        record["status"] = "processing"
        write_task(raw_dir, record)
        time.sleep(45)
    print(f"  轮询窗口 {window}s 结束，保留最后快照；续查：python tip_poll.py {task_id} "
          f"{os.path.join(raw_dir, 'task_result.json')} --task-file {task_file(raw_dir)}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
