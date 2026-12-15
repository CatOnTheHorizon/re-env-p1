# -*- coding: utf-8 -*-
"""Single-launch multi-frame IDA capture runner.

Runs INSIDE IDA GUI, launched once by ``ida_capture_session.ps1``:

    ida.exe -A -S"<this file>" <database.i64>

The plan path is passed through the ``IDA_SHOT_JOB`` environment variable
(falling back to the first ``-S`` script argument).  All frames in the plan are
captured in this one process, then the database is optionally saved and IDA
exits exactly once.  This replaces the old "one IDA launch per screenshot"
loop, which cold-started auto-analysis for every frame.

Plan schema (JSON, UTF-8)::

    {
      "out_dir": "C:/case/screenshots",
      "start_delay_ms": 6000,      # wait for desktop layout after auto-analysis
      "settle_ms": 400,            # per-frame repaint settle
      "close_functions": true,     # close the Functions pane before capturing
      "graph_flat": false,         # force flat (text-like) graph layout
      "save_db": false,            # save the database before exit
      "prep_script": "",           # optional in-process prep script (renames/comments)
      "audit": true,               # pre-capture annotation gate (see annotate_audit.py)
      "shots": [
        {"kind": "disasm", "ea": "0x140014495", "out": "ida-machine-guid.png"},
        {"kind": "pseudo", "ea": "0x14000A630", "focus_ea": "0x14000AB24",
         "out": "ida-bootstrap.png"}
      ]
    }

Every shot is written next to ``out_dir/_capture_manifest.json``; the launcher
validates the manifest and refuses to report success when a frame is missing,
blank, or too small.
"""

import json
import os
import sys
import time
import traceback

import ida_auto
import ida_kernwin

try:
    import ida_hexrays
except Exception:  # decompiler missing / not a supported processor
    ida_hexrays = None

try:
    from PyQt5 import QtWidgets
except Exception:
    QtWidgets = None

MANIFEST_NAME = "_capture_manifest.json"
START_DELAY_MS = 8000
WATCHDOG_SEC = 900


def _pump(times=3, delay=0.12):
    if QtWidgets is None:
        return
    for _ in range(times):
        QtWidgets.QApplication.processEvents()
        time.sleep(delay)


def _load_plan():
    path = os.environ.get("IDA_SHOT_JOB", "").strip().strip('"')
    if not path:
        args = (ida_kernwin.get_script_args() or "").strip()
        if args:
            path = args.split()[0].strip('"')
    if not path or not os.path.isfile(path):
        raise RuntimeError(
            "shot plan not found; set IDA_SHOT_JOB or pass it as -S script argument"
        )
    with open(path, "r", encoding="utf-8") as fh:
        plan = json.load(fh)
    plan["_save_db_explicit"] = "save_db" in plan
    plan.setdefault("out_dir", os.path.dirname(os.path.abspath(path)))
    plan.setdefault("start_delay_ms", START_DELAY_MS)
    plan.setdefault("settle_ms", 400)
    plan.setdefault("close_functions", True)
    plan.setdefault("graph_flat", False)
    plan.setdefault("save_db", False)
    plan.setdefault("prep_script", "")
    plan.setdefault("audit", True)
    plan.setdefault("shots", [])
    return path, plan


def _ea(value):
    return int(str(value), 0)


def _close_pane(title):
    tw = ida_kernwin.find_widget(title)
    if tw:
        try:
            ida_kernwin.close_widget(tw, 0)
        except Exception:
            pass


def _trace(out_dir, message):
    try:
        os.makedirs(out_dir, exist_ok=True)
        with open(os.path.join(out_dir, "_capture_trace.log"), "a", encoding="utf-8") as fh:
            fh.write("%s\t%s\n" % (time.strftime("%H:%M:%S"), message))
    except Exception:
        pass


def _grab(widget_or_title, out_path):
    if isinstance(widget_or_title, str):
        tw = ida_kernwin.find_widget(widget_or_title)
    else:
        tw = widget_or_title
    if not tw:
        raise RuntimeError("widget not found: %s" % widget_or_title)
    qw = ida_kernwin.PluginForm.TWidgetToPyQtWidget(tw)
    if qw is None:
        raise RuntimeError("widget not convertible: %s" % widget_or_title)
    _pump()
    pix = qw.grab()
    if pix.width() < 300 or pix.height() < 150:
        raise RuntimeError(
            "widget too small (%dx%d): %s" % (pix.width(), pix.height(), widget_or_title)
        )
    parent = os.path.dirname(out_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    if not pix.save(out_path):
        raise RuntimeError("failed to save: %s" % out_path)
    return pix.width(), pix.height()


def _do_disasm(shot, index, graph_flat):
    ea = _ea(shot["ea"])
    focus = _ea(shot.get("focus_ea") or shot["ea"])
    widget = ida_kernwin.find_widget("IDA View-A")
    if widget is None or shot.get("new_window"):
        # A fresh named view is the fallback for a stale viewport. It can take
        # a moment to be laid out, so allow the extra settle time below.
        title = "Shot-%02d" % index
        _close_pane(title)
        widget = ida_kernwin.open_disasm_window(title, None)
        if widget:
            ida_kernwin.activate_widget(widget, True)
            time.sleep(1.5)
            _pump(times=5)
    else:
        ida_kernwin.activate_widget(widget, True)
    if graph_flat:
        try:
            ida_kernwin.process_ui_action("GraphFlatView")
        except Exception:
            pass
    ida_kernwin.jumpto(ea)
    ida_kernwin.jumpto(focus)
    ida_kernwin.refresh_idaview_anyway()
    _pump()
    return widget


def _do_pseudo(shot, index):
    if ida_hexrays is None:
        raise RuntimeError("Hex-Rays decompiler is not available")
    ea = _ea(shot["ea"])
    focus = _ea(shot.get("focus_ea") or shot["ea"])
    ida_hexrays.open_pseudocode(ea, 0)
    widget = ida_kernwin.find_widget("Pseudocode-A")
    if not widget:
        raise RuntimeError("Pseudocode-A widget did not open")
    ida_kernwin.activate_widget(widget, True)
    ida_kernwin.jumpto(focus)
    _pump()
    return widget


def _run_prep(plan):
    prep = (plan.get("prep_script") or "").strip()
    if not prep:
        return None
    if not os.path.isfile(prep):
        raise RuntimeError("prep_script not found: %s" % prep)
    with open(prep, "r", encoding="utf-8") as fh:
        code = fh.read()
    namespace = {"__name__": "__ida_prep__", "__file__": prep}
    exec(compile(code, prep, "exec"), namespace)  # noqa: S102 - local skill asset
    return prep


def _save_database():
    try:
        import ida_loader

        # Synchronous save of the current database; process_ui_action("SaveBase")
        # is posted asynchronously and can be lost if we exit immediately.
        return bool(ida_loader.save_database(None, 0))
    except Exception:
        try:
            ida_kernwin.process_ui_action("SaveBase")
            return True
        except Exception:
            return False


def _run_audit(plan, out_dir):
    """Pre-capture annotation gate.

    Runs ``annotate_audit`` in this same IDA process (never a second launch) so
    the rename/comment state produced by ``prep_script`` is what gets checked.
    Returns (blocked, summary).
    """
    cfg = plan.get("audit")
    if not cfg:
        return False, None
    cfg = dict(cfg) if isinstance(cfg, dict) else {}
    try:
        here = os.path.dirname(os.path.abspath(__file__))
        if here not in sys.path:
            sys.path.insert(0, here)
    except NameError:
        pass
    try:
        import annotate_audit
        report = annotate_audit.audit_shots(plan.get("shots", []), cfg)
        json_path, txt_path = annotate_audit.write_report(report, out_dir)
        annotate_audit.print_report(report)
    except Exception as exc:
        traceback.print_exc()
        return False, {"ok": None, "error": "%s: %s" % (type(exc).__name__, exc)}
    summary = {
        "ok": report.get("ok"),
        "blocking": report.get("blocking"),
        "json": json_path,
        "txt": txt_path,
    }
    _trace(out_dir, "annotation audit ok=%s blocking=%s" % (summary["ok"], summary["blocking"]))
    return bool(report.get("blocking")), summary


def _run():
    plan_path, plan = _load_plan()
    out_dir = os.path.abspath(plan["out_dir"])
    os.makedirs(out_dir, exist_ok=True)

    manifest = {
        "plan": plan_path,
        "ida_pid": os.getpid(),
        "out_dir": out_dir,
        "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "prep_script": None,
        "saved_db": False,
        "audit": None,
        "shots": [],
        "errors": [],
    }
    _trace(out_dir, "plan loaded: %d shot(s)" % len(plan["shots"]))

    try:
        if plan.get("prep_script"):
            manifest["prep_script"] = _run_prep(plan)
            # A prep script that renames/comments dirties the DB; save unless
            # the plan explicitly set "save_db": false.
            if plan.get("save_db") or not plan["_save_db_explicit"]:
                manifest["saved_db"] = _save_database()

        blocked, audit_summary = _run_audit(plan, out_dir)
        if audit_summary is not None:
            manifest["audit"] = audit_summary
        if blocked:
            manifest["blocked_by_audit"] = True
            manifest["errors"].append("annotation audit failed; capture skipped")
            print("CAPTURE BLOCKED: annotation audit failed (see _annotate_audit.txt)")
            _trace(out_dir, "capture blocked by annotation audit")
            return

        if plan.get("close_functions"):
            _close_pane("Functions")

        total = len(plan["shots"])
        for index, shot in enumerate(plan["shots"], 1):
            entry = {
                "index": index,
                "kind": shot.get("kind", "disasm"),
                "ea": shot.get("ea", ""),
                "focus_ea": shot.get("focus_ea", ""),
                "out": shot.get("out", ""),
                "path": "",
                "width": 0,
                "height": 0,
                "ok": False,
                "error": "",
            }
            try:
                out_name = shot.get("out") or ("shot-%02d.png" % index)
                out_path = os.path.join(out_dir, out_name)
                entry["path"] = out_path
                _trace(out_dir, "shot %d/%d start %s" % (index, total, entry["kind"]))
                if entry["kind"] == "pseudo":
                    title = _do_pseudo(shot, index)
                else:
                    title = _do_disasm(shot, index, bool(plan.get("graph_flat")))
                time.sleep(float(plan.get("settle_ms", 400)) / 1000.0)
                width, height = _grab(title, out_path)
                entry["width"] = width
                entry["height"] = height
                entry["ok"] = True
                _trace(out_dir, "shot %d/%d ok %dx%d" % (index, total, width, height))
                print("SHOT %d/%d OK %s (%dx%d)" % (index, total, out_path, width, height))
            except Exception as exc:
                entry["error"] = "%s: %s" % (type(exc).__name__, exc)
                manifest["errors"].append(entry["error"])
                _trace(out_dir, "shot %d/%d FAIL %s" % (index, total, entry["error"]))
                print("SHOT %d/%d FAIL %s" % (index, total, entry["error"]))
            manifest["shots"].append(entry)

        if plan.get("save_db") and not manifest["saved_db"]:
            manifest["saved_db"] = _save_database()

        if plan.get("shots"):
            _close_pane("Shot-%02d" % len(plan["shots"]))
    except Exception as exc:
        manifest["errors"].append("%s: %s" % (type(exc).__name__, exc))
        print("PLAN ERROR: %s" % exc)
        traceback.print_exc()
    finally:
        manifest["finished_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        manifest["ok"] = bool(manifest["shots"]) and all(
            shot.get("ok") for shot in manifest["shots"]
        )
        manifest_path = os.path.join(out_dir, MANIFEST_NAME)
        with open(manifest_path, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, ensure_ascii=False, indent=2)
        _trace(out_dir, "manifest written ok=%s" % manifest["ok"])
        print("MANIFEST %s ok=%s" % (manifest_path, manifest["ok"]))


def _entry():
    try:
        ida_auto.auto_wait()
        _run()
    except Exception:
        traceback.print_exc()
    finally:
        # qexit() can block forever on a modal/busy GUI (observed in IDA 9.2
        # under -A). The manifest is flushed and any requested save already
        # happened, so terminate directly and deterministically.
        os._exit(0)


def _watchdog():
    print("WATCHDOG: capture exceeded %ds, forcing exit" % WATCHDOG_SEC)
    os._exit(1)


def _plan_delay():
    try:
        _path, plan = _load_plan()
        return max(500, int(plan.get("start_delay_ms", START_DELAY_MS)))
    except Exception:
        return START_DELAY_MS


# UI work must run after the desktop layout is realized; doing it at -S time is
# silently reverted by the default layout (see SKILL.md).
ida_kernwin.register_timer(_plan_delay(), lambda *args: (_entry(), -1)[1])
ida_kernwin.register_timer(WATCHDOG_SEC * 1000, lambda *args: (_watchdog(), -1)[1])
