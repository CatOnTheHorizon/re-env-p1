# -*- coding: utf-8 -*-
"""Pre-capture annotation audit for IDA report screenshots.

Runs INSIDE an already-open IDA session (never launch a second IDA just to
audit -- see SKILL.md "单实例截图纪律").  Two entry points:

* imported by ``ida_shot_plan.py`` as the pre-flight gate of a capture run::

      import annotate_audit
      report = annotate_audit.audit_shots(plan["shots"], cfg)

* called from the live GUI session (Python console / MCP ``py_eval``) after
  ``exec(open(<this file>, encoding="utf-8").read())``::

      report = annotate_audit.audit_eas(["0x14000A630"], kind="pseudo")
      annotate_audit.print_report(report)

What it checks, per frame, inside the visible window (``focus_ea`` .. function
end, capped at ``max_statements``):

1. entry function no longer carries a generic name (``sub_*`` / ``unknown_*``);
2. the function has a function-level comment;
3. Chinese line-comment density reaches ``min_density`` for both pseudocode
   (``treeloc_t`` user comments) and disassembly (instruction comments);
4. no direct callee visible in the window is still ``sub_*`` (exemptable);
5. comments are not mojibake (``???`` / U+FFFD / NUL) -- a wrong comment is
   worse than no comment;
6. comments are not verbatim restatements of the call ("调用 X" / "call X");
7. user-comment anchors exist inside the function (obvious orphans);
8. the same text is not written twice as instruction comment + user comment.

Thresholds are deliberately mechanical: the point of this script is that "are
the annotations good enough" stops being a self-assessment.  Quality still
needs the visual gate; this gate only removes the "too few / not renamed"
failure mode that kept coming back.

Stdout is ASCII-only (the capture launcher's console mangles Chinese); the
full UTF-8 detail goes to ``_annotate_audit.txt`` and ``_annotate_audit.json``.
"""

import json
import os
import re
import time

import ida_bytes
import ida_funcs
import ida_name
import ida_ua

from ida_idaapi import BADADDR

try:
    import ida_hexrays
except Exception:  # decompiler missing / unsupported processor
    ida_hexrays = None

GENERIC_NAME_RE = re.compile(r"^(sub|unknown|nullsub|j_sub|nullsub)_[0-9A-Fa-f]+$")
MOJIBAKE_RE = re.compile(r"(\?{3,}|\ufffd|\x00)")

# "调用 VirtualAlloc" / "call VirtualAlloc" adds nothing the line does not say.
RESTATE_RE = re.compile(
    r"^(调用|执行|call|invoke|calls)\s*[:：]?\s*[A-Za-z_][\w@?$]*\s*[;。]?$",
    re.IGNORECASE,
)

DEFAULT_CFG = {
    "mode": "fail",                  # fail | warn
    "min_density": 0.25,             # comments per statement/instruction
    "max_statements": 40,            # approximate "what fits in one frame"
    "min_statements": 5,             # below this, skip the density check
    "require_func_comment": True,
    "allow_sub_entry": [],           # EAs/name fragments exempted from check 1
    "allow_sub_callees": [],         # EAs/name fragments exempted from check 4
    "check_orphans": True,
    "check_duplicates": True,
}


# ---------------------------------------------------------------- helpers

def _cfg(base=None, override=None):
    cfg = dict(DEFAULT_CFG)
    for src in (base, override):
        if not src:
            continue
        if not isinstance(src, dict):
            continue
        cfg.update({k: v for k, v in src.items() if v is not None})
    for key in ("allow_sub_entry", "allow_sub_callees"):
        value = cfg.get(key) or []
        cfg[key] = [value] if isinstance(value, str) else list(value)
    return cfg


def _as_ea(value):
    if value in (None, ""):
        return BADADDR
    if isinstance(value, int):
        return value
    return int(str(value), 0)


def _hex(ea):
    return "0x%X" % ea if ea not in (None, BADADDR) else ""


def _name_of(ea):
    try:
        return ida_funcs.get_func_name(ea) or ida_name.get_name(ea) or ""
    except Exception:
        return ""


def _is_generic(name):
    return not name or bool(GENERIC_NAME_RE.match(name))


def _exempt(ea, name, allow):
    target = _hex(ea).lower()
    for item in allow:
        text = str(item).strip().lower()
        if not text:
            continue
        if text == target or (name and text in name.lower()):
            return True
    return False


def _func_comment(func):
    for repeatable in (0, 1):
        try:
            text = ida_funcs.get_func_cmt(func, repeatable) or ""
        except Exception:
            text = ""
        if text.strip():
            return text.strip()
    return ""


_STMT_OPS = None


def _stmt_ops():
    global _STMT_OPS
    if _STMT_OPS is None:
        ops = set()
        if ida_hexrays is not None:
            for attr in (
                "cit_block", "cit_expr", "cit_if", "cit_for", "cit_while",
                "cit_do", "cit_switch", "cit_break", "cit_continue",
                "cit_return", "cit_goto", "cit_asm",
            ):
                value = getattr(ida_hexrays, attr, None)
                if value is not None:
                    ops.add(value)
        _STMT_OPS = ops or set(range(70, 84))
    return _STMT_OPS


def _walk_statements(item, out, depth=0):
    """Collect statement citems (calls/branches/loops/returns) depth-first."""
    if item is None or depth > 40:
        return
    ops = _stmt_ops()
    if getattr(item, "op", -1) in ops:
        out.append(item)
    try:
        op = item.op
        if op == ida_hexrays.cit_block:
            for sub in item.cblock:
                _walk_statements(sub, out, depth + 1)
        elif op == ida_hexrays.cit_if:
            _walk_statements(getattr(item.cif, "then", None), out, depth + 1)
            _walk_statements(getattr(item.cif, "else_", None), out, depth + 1)
        elif op == ida_hexrays.cit_for:
            _walk_statements(getattr(item.cfor, "body", None), out, depth + 1)
        elif op == ida_hexrays.cit_while:
            _walk_statements(getattr(item.cwhile, "body", None), out, depth + 1)
        elif op == ida_hexrays.cit_do:
            _walk_statements(getattr(item.cdo, "body", None), out, depth + 1)
        elif op == ida_hexrays.cit_switch:
            for case in item.cswitch:
                _walk_statements(case, out, depth + 1)
    except Exception:
        return


def _window_items(items, start_ea, limit):
    if start_ea in (None, BADADDR):
        selected = list(items)
    else:
        selected = [i for i in items if getattr(i, "ea", 0) >= start_ea]
        if not selected:
            selected = list(items)[-limit:]
    selected.sort(key=lambda i: getattr(i, "ea", 0))
    return selected[:limit]


def _line_comments(cfunc):
    """treeloc_t -> text, as written by cfunc.set_user_cmt()."""
    out = {}
    if cfunc is None or ida_hexrays is None:
        return out
    try:
        for tl in cfunc.user_cmts:
            item = cfunc.user_cmts.at(tl)
            text = item.c_str() if item is not None else ""
            if text:
                out[(tl.ea, tl.itp)] = text
    except Exception:
        return out
    return out


def _insn_comments(lo, hi):
    out = {}
    ea = ida_bytes.get_item_head(lo)
    while ea != BADADDR and ea < hi:
        for repeatable in (0, 1):
            try:
                text = ida_bytes.get_cmt(ea, repeatable) or ""
            except Exception:
                text = ""
            if text.strip():
                out[(ea, repeatable)] = text.strip()
        ea = ida_bytes.next_head(ea, hi)
    return out


def _direct_callees(lo, hi):
    callees = []
    seen = set()
    ea = ida_bytes.get_item_head(lo)
    while ea != BADADDR and ea < hi:
        try:
            if ida_ua.print_insn_mnem(ea) == "call":
                insn = ida_ua.insn_t()
                if ida_ua.decode_insn(insn, ea) > 0:
                    op = insn.ops[0]
                    if op.type in (ida_ua.o_near, ida_ua.o_far):
                        target = op.addr
                        if target not in seen:
                            seen.add(target)
                            callees.append((ea, target))
        except Exception:
            pass
        ea = ida_bytes.next_head(ea, hi)
    return callees


def _callee_info(call_ea, target):
    name = _name_of(target)
    func = None
    try:
        func = ida_funcs.get_func(target)
    except Exception:
        func = None
    lib = False
    if func is not None:
        flags = getattr(func, "flags", 0)
        lib = bool(flags & getattr(ida_funcs, "FUNC_LIB", 0x4)) or bool(
            flags & getattr(ida_funcs, "FUNC_THUNK", 0x80)
        )
    return {
        "call_ea": _hex(call_ea),
        "ea": _hex(target),
        "name": name,
        "external_or_lib": func is None or lib,
        "generic": _is_generic(name),
    }


# ---------------------------------------------------------------- audit core

def audit_function(ea, kind="pseudo", focus_ea=None, cfg=None, label=""):
    cfg = _cfg(cfg)
    ea = _as_ea(ea)
    focus = _as_ea(focus_ea) if focus_ea not in (None, "") else BADADDR
    entry = {"out": label, "kind": kind, "ea": _hex(ea), "failures": [],
             "warnings": [], "ok": False}

    func = None
    try:
        func = ida_funcs.get_func(ea)
    except Exception:
        func = None
    if func is None:
        if kind == "pseudo":
            entry["failures"].append("no function at %s" % _hex(ea))
            return entry
        entry["warnings"].append("no function at %s (data frame)" % _hex(ea))
        entry["ok"] = True
        entry["stats_source"] = "data"
        return entry

    name = _name_of(ea) or _name_of(func.start_ea)
    entry["name"] = name
    entry["func_start"] = _hex(func.start_ea)
    entry["func_end"] = _hex(func.end_ea)

    # 1. entry naming
    if _is_generic(name) and not _exempt(ea, name, cfg["allow_sub_entry"]):
        entry["failures"].append("entry still generic: %s" % (name or "<unnamed>"))

    # 2. function comment
    fcmt = _func_comment(func)
    entry["func_comment_chars"] = len(fcmt)
    if cfg["require_func_comment"] and not fcmt:
        entry["failures"].append("no function comment")
    if fcmt and MOJIBAKE_RE.search(fcmt):
        entry["failures"].append("function comment mojibake")

    lo = func.start_ea if focus in (None, BADADDR) else max(focus, func.start_ea)
    if lo >= func.end_ea:
        lo = func.start_ea
    hi = func.end_ea

    # 3. density + anchors
    stmt_count = 0
    comments = {}
    stmt_ea_set = set()
    window_end = hi
    if kind == "pseudo":
        cfunc = None
        if ida_hexrays is not None:
            try:
                cfunc = ida_hexrays.decompile(ea)
            except Exception:
                cfunc = None
        if cfunc is None:
            entry["warnings"].append("decompile failed; density not measured")
            entry["stats_source"] = "unavailable"
        else:
            items = []
            _walk_statements(cfunc.body, items)
            stmt_ea_set = {getattr(i, "ea", 0) for i in items}
            window = _window_items(items, lo, int(cfg["max_statements"]))
            stmt_count = len(window)
            window_end = min(hi, getattr(window[-1], "ea", hi) + 16) if window else hi
            window_lo = getattr(window[0], "ea", lo) if window else lo
            comments = {
                k: v
                for k, v in _line_comments(cfunc).items()
                if window_lo <= k[0] < window_end
            }
            entry["stats_source"] = "hexrays"
    else:
        heads = list(_heads(lo, hi))[: int(cfg["max_statements"])]
        stmt_count = len(heads)
        window_end = min(hi, heads[-1] + 16) if heads else hi
        comments = _insn_comments(lo, window_end)
        entry["stats_source"] = "disasm"

    entry["statements"] = stmt_count
    entry["comments"] = len(comments)
    if stmt_count >= int(cfg["min_statements"]):
        density = float(len(comments)) / float(stmt_count)
        entry["density"] = round(density, 3)
        if density < float(cfg["min_density"]):
            entry["failures"].append(
                "comment density %.2f < %.2f (%d comments / %d statements)"
                % (density, float(cfg["min_density"]), len(comments), stmt_count)
            )

    # 4. unnamed callees inside the window
    unnamed = []
    for call_ea, target in _direct_callees(lo, window_end):
        info = _callee_info(call_ea, target)
        if info["external_or_lib"]:
            continue
        if info["generic"] and not _exempt(target, info["name"], cfg["allow_sub_callees"]):
            unnamed.append(info)
    entry["unnamed_callees"] = unnamed
    if unnamed:
        entry["failures"].append(
            "%d unnamed callee(s): %s"
            % (len(unnamed), ", ".join(i["name"] for i in unnamed[:6]))
        )

    # 5/6. comment text quality
    mojibake = [k for k, v in comments.items() if MOJIBAKE_RE.search(v)]
    weak = [v for v in comments.values() if RESTATE_RE.match(v.strip()) or len(v.strip()) < 6]
    if mojibake:
        entry["failures"].append("mojibake comment at %d anchor(s)" % len(mojibake))
    entry["weak_comments"] = weak[:10]
    if weak:
        entry["warnings"].append(
            "%d comment(s) restate the call or are too short" % len(weak)
        )

    # 7. anchors outside the function = definite orphans
    if kind == "pseudo" and cfg["check_orphans"]:
        outside = [k for k in comments if k[0] < func.start_ea or k[0] >= func.end_ea]
        unanchored = [k for k in comments if k[0] not in stmt_ea_set and k[0] not in outside]
        if outside:
            entry["failures"].append(
                "%d user comment(s) anchored outside the function (orphan block)"
                % len(outside)
            )
        if unanchored:
            entry["warnings"].append(
                "%d user comment anchor(s) not on a statement; check for orphan render"
                % len(unanchored)
            )

    # 8. same text twice (instruction comment + user comment)
    if kind == "pseudo" and cfg["check_duplicates"]:
        try:
            insn_text = {v.strip() for v in _insn_comments(lo, hi).values()}
            dup = [v for v in comments.values() if v.strip() in insn_text]
        except Exception:
            dup = []
        if dup:
            entry["warnings"].append(
                "%d comment(s) also present as instruction comment (orphan risk)"
                % len(dup)
            )

    entry["ok"] = not entry["failures"]
    return entry


def _heads(lo, hi):
    ea = ida_bytes.get_item_head(lo)
    while ea != BADADDR and ea < hi:
        yield ea
        ea = ida_bytes.next_head(ea, hi)


def audit_shots(shots, cfg=None):
    """Audit every shot in a capture plan. Returns the report dict."""
    cfg = _cfg(cfg)
    frames = []
    for index, shot in enumerate(shots or [], 1):
        kind = shot.get("kind", "pseudo")
        label = shot.get("out") or ("shot-%02d" % index)
        frames.append(
            audit_function(
                shot.get("ea"),
                kind=kind,
                focus_ea=shot.get("focus_ea"),
                cfg=cfg,
                label=label,
            )
        )
    report = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "config": cfg,
        "frames": frames,
        "ok": all(frame.get("ok") for frame in frames) if frames else False,
    }
    report["blocking"] = bool(frames) and not report["ok"] and cfg.get("mode", "fail") == "fail"
    return report


def audit_eas(eas, kind="pseudo", focus_ea=None, cfg=None):
    shots = [{"ea": ea, "kind": kind, "focus_ea": focus_ea} for ea in eas]
    return audit_shots(shots, cfg)


# ---------------------------------------------------------------- output

def print_report(report):
    """ASCII-only stdout summary; UTF-8 detail is written to file by callers."""
    for frame in report.get("frames", []):
        status = "PASS" if frame.get("ok") else "FAIL"
        print(
            "[%s] %s %s %s stmts=%s comments=%s density=%s"
            % (
                status,
                frame.get("kind"),
                frame.get("ea"),
                frame.get("out") or "",
                frame.get("statements", "-"),
                frame.get("comments", "-"),
                frame.get("density", "-"),
            )
        )
        for message in frame.get("failures", []):
            print("       FAIL: %s" % message)
        for message in frame.get("warnings", []):
            print("       warn: %s" % message)
    print("AUDIT RESULT: %s" % ("PASS" if report.get("ok") else "FAIL"))


def write_report(report, out_dir, stem="_annotate_audit"):
    os.makedirs(out_dir, exist_ok=True)
    json_path = os.path.join(out_dir, stem + ".json")
    txt_path = os.path.join(out_dir, stem + ".txt")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)
    lines = ["annotation audit %s" % report.get("generated_at", ""), ""]
    for frame in report.get("frames", []):
        lines.append(
            "[%s] %s %s %s"
            % (
                "PASS" if frame.get("ok") else "FAIL",
                frame.get("kind"),
                frame.get("ea"),
                frame.get("out") or "",
            )
        )
        lines.append(
            "  name=%s  func_comment=%s chars  stmts=%s  comments=%s  density=%s"
            % (
                frame.get("name", ""),
                frame.get("func_comment_chars", 0),
                frame.get("statements", "-"),
                frame.get("comments", "-"),
                frame.get("density", "-"),
            )
        )
        for message in frame.get("failures", []):
            lines.append("  FAIL: %s" % message)
        for message in frame.get("warnings", []):
            lines.append("  warn: %s" % message)
        for callee in frame.get("unnamed_callees", []):
            lines.append("    unnamed callee %s %s (called from %s)"
                         % (callee["ea"], callee["name"], callee["call_ea"]))
        for text in frame.get("weak_comments", []):
            lines.append("    weak comment: %r" % text)
        lines.append("")
    with open(txt_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return json_path, txt_path


def audit_plan_file(plan_path, cfg=None, out_dir=None):
    with open(plan_path, "r", encoding="utf-8") as fh:
        plan = json.load(fh)
    merged = _cfg(plan.get("audit") if isinstance(plan.get("audit"), dict) else None, cfg)
    report = audit_shots(plan.get("shots", []), merged)
    target = out_dir or plan.get("out_dir") or os.path.dirname(os.path.abspath(plan_path))
    print_report(report)
    write_report(report, target)
    return report


if __name__ == "__main__":
    # Only for an already-open session (console / py_eval). Do not launch a
    # second IDA for this: single-instance discipline applies to audits too.
    job = (os.environ.get("IDA_AUDIT_JOB") or "").strip().strip('"')
    if job:
        audit_plan_file(job)
    else:
        print("annotate_audit: imported. Call audit_eas([...]) or audit_plan_file(path).")
