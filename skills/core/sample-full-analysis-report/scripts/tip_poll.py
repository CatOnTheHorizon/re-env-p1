#!/usr/bin/env python3
"""tip_poll.py — TIP 任务后台轮询（配合 tip_submit_and_poll.py --submit-only 异步提交使用）。

用法:
  python tip_poll.py <task_id> <out.json> [--window 1800] [--task-file <tip-task.json>] [--force]

退出码：0 = 已完成；2 = 窗口结束仍在处理（可再次调用续查）；1 = 参数/凭据错误。

设计要点：
- 供 run_in_background 托管，窗口默认 1800s（后台任务不受前台 Bash 600s 上限约束）。
- 单一轮询者锁：<out.json>.lock，避免两个进程抢写同一结果文件；陈旧锁（>1h）可用 --force 接管。
- 与 tip-task.json 联动：status=done 直接返回 0；本轮结束回写 status/attempts/last_error。
- PROCESSING（HTTP 400 + body 含 PROCESSING）为正常中间态。
"""
import argparse
import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime

BASE = "https://analysis.tip.asiainfo-sec.com"
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def load_json(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return {}


def save_json(path: str, data: dict) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    os.replace(tmp, path)


def take_lock(lock: str, force: bool) -> bool:
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError:
        try:
            age = time.time() - os.path.getmtime(lock)
        except OSError:
            age = 999999
        if force or age > 3600:
            print(f"接管陈旧锁（{int(age)}s）：{lock}")
            os.replace(lock, lock + ".stale")
        else:
            print(f"已有轮询进程持有锁（{int(age)}s）：{lock}；确认无进程后用 --force 接管")
            return False
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            print(f"锁竞争失败：{lock}")
            return False
    with os.fdopen(fd, "w") as fh:
        fh.write(json.dumps({"pid": os.getpid(), "started_at": now()}))
    return True


def release_lock(lock: str) -> None:
    try:
        os.unlink(lock)
    except OSError:
        pass


class PollError(RuntimeError):
    """非 PROCESSING 的轮询失败，携带截断后的响应体（原异常体已被读取）。"""


def is_complete(item: dict) -> bool:
    """完成态判据。

    实测（13/13 真实 task_result.json）：API 返回的字段是 `last_analysis_date`，
    `last_analysis_time` 恒为 null。旧脚本只判 time 字段，导致完成检测永不命中、
    只能等满轮询窗口——这是"等 TIP 很久"的成因之一。两字段任一/兼有均视为完成。
    """
    return bool(item.get("last_analysis_date") or item.get("last_analysis_time"))


def poll(task_id: str, key: str):
    """返回 (raw|None, parsed|None)；PROCESSING 时为 (None, None)。"""
    r = urllib.request.Request(f"{BASE}/api/tip/analysis/get/task/result?task_id={task_id}",
                               headers={"TIP-KEY": key})
    try:
        with OPENER.open(r, timeout=120) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as e:
        err = e.read()
        if b"PROCESSING" in err:
            return None, None
        raise PollError(f"HTTP {e.code}: {err[:200].decode('utf-8', 'replace')}") from None
    return raw, json.loads(raw)


def main() -> int:
    ap = argparse.ArgumentParser(description="TIP 任务后台轮询")
    ap.add_argument("task_id")
    ap.add_argument("out")
    ap.add_argument("--window", type=int, default=1800, help="轮询窗口秒数，默认 1800")
    ap.add_argument("--interval", type=int, default=45, help="轮询间隔秒数，默认 45")
    ap.add_argument("--task-file", default="", help="tip-task.json 路径，用于状态回写")
    ap.add_argument("--force", action="store_true", help="接管现存轮询锁")
    args = ap.parse_args()

    key = os.environ.get("TIP_API_KEY")
    if not key:
        print("错误：TIP_API_KEY 未设置"); return 1

    rec = load_json(args.task_file) if args.task_file else {}
    if rec.get("status") == "done":
        print(f"任务已完成（{args.task_file}）：{rec.get('result_file') or args.out}")
        return 0

    lock = args.out + ".lock"
    if not take_lock(lock, args.force):
        return 2

    try:
        deadline = time.time() + args.window
        last = None
        attempts = int(rec.get("attempts") or 0)
        while time.time() < deadline:
            attempts += 1
            try:
                raw, result = poll(args.task_id, key)
            except PollError as e:
                print(str(e))
                if args.task_file:
                    rec.update(status="processing", attempts=attempts, last_error=str(e), updated_at=now())
                    save_json(args.task_file, rec)
                time.sleep(args.interval); continue

            if result is None:
                print("poll：任务处理中（PROCESSING）…")
                if args.task_file:
                    rec.update(status="processing", attempts=attempts, last_error="", updated_at=now())
                    save_json(args.task_file, rec)
                time.sleep(args.interval); continue

            code, msg = result.get("code"), result.get("message")
            items = result.get("data") or []
            stats = json.dumps([it.get("last_analysis_stats") for it in items
                                if isinstance(items, list)])[:200]
            line = f"code={code} msg={msg} items={len(items)}"
            if line + stats != last:
                print(line, stats); last = line + stats
                save_json(args.out, result)

            done = code == 200 and bool(items) and all(is_complete(it) for it in items)
            if args.task_file:
                rec.update(status="done" if done else "processing", attempts=attempts,
                           result_file=os.path.abspath(args.out) if done else rec.get("result_file", ""),
                           last_error="", updated_at=now())
                save_json(args.task_file, rec)
            if done:
                print("任务完成（留档完成态）")
                return 0
            time.sleep(args.interval)

        print(f"轮询窗口 {args.window}s 结束，保留最后快照；可再次调用续查")
        if args.task_file:
            rec.update(status="processing", attempts=attempts, updated_at=now())
            save_json(args.task_file, rec)
        return 2
    finally:
        release_lock(lock)


if __name__ == "__main__":
    raise SystemExit(main())
