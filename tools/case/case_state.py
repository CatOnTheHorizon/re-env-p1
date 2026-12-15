#!/usr/bin/env python3
"""Create and maintain a case handoff pair: state.json (machine) + findings.md (human).

Usage:
  python case_state.py init   --case-dir <dir> --case-id CASE-0000 [--title "..."]
  python case_state.py update --case-dir <dir> --phase report --add-next "生成 DOCX"
  python case_state.py prompt --case-dir <dir>
  python case_state.py show   --case-dir <dir>
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime
from pathlib import Path

SKILL_ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = SKILL_ROOT / "references" / "findings-handoff.md"


def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def load_state(case_dir: Path) -> dict:
    path = case_dir / "state.json"
    if not path.exists():
        raise SystemExit(f"state.json not found in {case_dir}; run init first")
    return json.loads(path.read_text(encoding="utf-8"))


def save_state(case_dir: Path, state: dict) -> None:
    state["updated_at"] = now()
    (case_dir / "state.json").write_text(
        json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def cmd_init(args: argparse.Namespace) -> int:
    case_dir = Path(args.case_dir).resolve()
    case_dir.mkdir(parents=True, exist_ok=True)
    state_path = case_dir / "state.json"
    findings_path = case_dir / "findings.md"

    if state_path.exists() and not args.force:
        print(f"exists: {state_path} (use --force to overwrite)")
        return 1

    state = {
        "case_id": args.case_id,
        "title": args.title or "",
        "phase": "analysis",
        "created_at": now(),
        "updated_at": now(),
        "artifacts": {"sample": "", "logs": "", "report_md": "", "report_docx": ""},
        "pending_tip": None,
        "conclusions": [],
        "open_questions": [],
        "next": ["完成分析并确认结论", "写 findings.md", "另起会话生成 DOCX"],
        "constraints": [],
    }
    save_state(case_dir, state)

    if TEMPLATE.exists():
        body = TEMPLATE.read_text(encoding="utf-8")
        body = body.replace(
            "# 分析结论交接单（findings.md）",
            f"# {args.case_id} 分析结论交接单",
            1,
        )
    else:
        body = f"# {args.case_id} 分析结论交接单\n\n## 1. 案件与样本\n\n## 2. 关键结论\n\n## 3. 时间线\n\n## 4. IOC\n\n## 5. 机制与取证链\n\n## 6. 处置建议\n\n## 7. 限制与未确认项\n\n## 8. 报告写作约束\n"
    header = f"> case_id: {args.case_id}　machine-readable state: state.json"
    findings_path.write_text(body.lstrip() + "\n", encoding="utf-8")
    # Put the machine-readable header after the first heading.
    text = findings_path.read_text(encoding="utf-8")
    lines = text.splitlines()
    if lines:
        lines.insert(1, "")
        lines.insert(2, header.rstrip())
    findings_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"created: {state_path}")
    print(f"created: {findings_path}")
    return 0


def read_tip_task(task_file: Path) -> dict | None:
    try:
        return json.loads(task_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def sync_pending_tip(state: dict, case_dir: Path) -> dict:
    """若 state 记了 pending_tip，用 tip-task.json 的实际状态刷新它。"""
    pending = state.get("pending_tip")
    if not isinstance(pending, dict):
        return pending
    task_file = Path(pending.get("task_file") or "")
    if not task_file.exists():
        pending["status"] = "task_file_missing"
        return pending
    rec = read_tip_task(task_file) or {}
    for key in ("status", "attempts", "last_error", "result_file", "updated_at"):
        if key in rec:
            pending[key] = rec[key]
    return pending


def cmd_update(args: argparse.Namespace) -> int:
    case_dir = Path(args.case_dir).resolve()
    state = load_state(case_dir)
    if args.phase:
        state["phase"] = args.phase
    if args.add_next:
        state["next"] = list(args.add_next)
    for key, attr in (
        ("conclusions", "add_conclusion"),
        ("open_questions", "add_open_question"),
        ("constraints", "add_constraint"),
    ):
        for value in getattr(args, attr) or []:
            state.setdefault(key, []).append(value)
    for item in args.artifact or []:
        if "=" not in item:
            raise SystemExit(f"--artifact expects key=path, got: {item}")
        key, value = item.split("=", 1)
        state.setdefault("artifacts", {})[key] = value
    if args.tip_task_file:
        state["pending_tip"] = {
            "task_file": str(Path(args.tip_task_file).resolve()),
            "status": "submitted",
            "registered_at": now(),
        }
    if args.tip_clear:
        state["pending_tip"] = None
    state["pending_tip"] = sync_pending_tip(state, case_dir)
    save_state(case_dir, state)
    print(json.dumps(state, ensure_ascii=False, indent=2))
    return 0


def cmd_prompt(args: argparse.Namespace) -> int:
    case_dir = Path(args.case_dir).resolve()
    state = load_state(case_dir)
    findings = case_dir / "findings.md"
    if not findings.exists():
        raise SystemExit(f"findings.md not found in {case_dir}")
    phase = state.get("phase") or "analysis"
    next_items = state.get("next") or ["按 findings.md 继续"]
    print(
        f"读下面两份文件，从「{phase}」阶段继续：\n"
        f"- findings: {findings}\n"
        f"- state:    {case_dir / 'state.json'}\n\n"
        "原始日志、样本、截图不要重读，除非需要交叉验证；"
        "需要证据时按 state.json 的 artifacts 路径取。\n"
    )
    for title, key in (("已完成结论", "conclusions"),
                       ("待确认", "open_questions"),
                       ("约束", "constraints")):
        items = state.get(key) or []
        if items:
            print(f"{title}：")
            for item in items:
                print(f"- {item}")
            print()
    print("下一步：")
    for item in next_items:
        print(f"- {item}")

    pending = sync_pending_tip(state, case_dir)
    if isinstance(pending, dict):
        print("\nTIP 后台任务（与静态/逆向并行，汇合点需其结果）：")
        print(f"- status: {pending.get('status')}")
        print(f"- task_file: {pending.get('task_file')}")
        if pending.get("result_file"):
            print(f"- result: {pending.get('result_file')}")
        if pending.get("last_error"):
            print(f"- last_error: {pending.get('last_error')}")
        if pending.get("status") in ("submitted", "processing"):
            print("- 续查：python tip_poll.py <task_id> <out.json> --window 1800 "
                  f"--task-file \"{pending.get('task_file')}\"（一个任务只允许一个轮询者）")
            print("- 汇合点未到不得伪造动态章节；可先完成静态/逆向章节并在报告中声明 TIP 结果待补")
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    state = load_state(Path(args.case_dir).resolve())
    print(json.dumps(state, ensure_ascii=False, indent=2))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="case state.json / findings.md helper")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init")
    p.add_argument("--case-dir", required=True)
    p.add_argument("--case-id", required=True)
    p.add_argument("--title", default="")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("update")
    p.add_argument("--case-dir", required=True)
    p.add_argument("--phase")
    p.add_argument("--add-conclusion", action="append")
    p.add_argument("--add-open-question", action="append")
    p.add_argument("--add-next", action="append")
    p.add_argument("--add-constraint", action="append")
    p.add_argument("--artifact", action="append", help="key=path")
    p.add_argument("--tip-task-file", help="登记 TIP 后台任务（analysis/tip-task.json）")
    p.add_argument("--tip-clear", action="store_true", help="清除已完成的 TIP 后台任务记录")
    p.set_defaults(func=cmd_update)

    p = sub.add_parser("prompt")
    p.add_argument("--case-dir", required=True)
    p.set_defaults(func=cmd_prompt)

    p = sub.add_parser("show")
    p.add_argument("--case-dir", required=True)
    p.set_defaults(func=cmd_show)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
