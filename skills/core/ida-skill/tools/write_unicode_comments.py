"""
Write IDA comments through an ASCII-only transport.

The script is intended to be loaded by exec_ida.py. Chinese text must be
passed as Python-style Unicode escapes, for example:
    --text-escaped "\u6267\u884c iptables -F"

This avoids code-page and GUI input-method corruption. Every write is read
back from IDA before the script reports success.
"""

import argparse
import codecs
import json


def decode_escaped_text(value):
    """Decode an ASCII-only string containing \\uXXXX/\\UXXXXXXXX escapes."""
    if not isinstance(value, str):
        raise TypeError("text must be a string")
    if any(ord(ch) > 127 for ch in value):
        raise ValueError("text transport must be ASCII; use \\uXXXX escapes")
    try:
        text = codecs.decode(value, "unicode_escape")
    except UnicodeDecodeError as exc:
        raise ValueError("invalid Unicode escape sequence: %s" % exc)
    validate_text(text)
    return text


def validate_text(text):
    """Reject common signs that a comment was already corrupted."""
    if "\x00" in text:
        raise ValueError("comment contains NUL")
    if "\ufffd" in text:
        raise ValueError("comment contains Unicode replacement character")
    if "???" in text:
        raise ValueError("comment contains a likely mojibake marker: ???")
    return text


def _parse_ea(value):
    if isinstance(value, int):
        return value
    return int(str(value), 0)


def _refresh_pseudocode(func_ea):
    import ida_hexrays

    try:
        ida_hexrays.mark_cfunc_dirty(func_ea, True)
    except Exception:
        pass
    try:
        view = ida_hexrays.open_pseudocode(func_ea, 0)
        if view:
            view.refresh_ctext()
            view.refresh_view(True)
    except Exception:
        # Headless IDA has no pseudocode widget; the persisted comment is
        # still valid and can be refreshed when the GUI view is opened.
        pass


def _set_name(ea, name):
    import idc

    if any(ord(ch) > 127 for ch in name):
        raise ValueError("function names must use ASCII identifiers")
    old_name = idc.get_name(ea)
    if not idc.set_name(ea, name, idc.SN_NOWARN):
        raise RuntimeError("IDA rejected function rename at 0x%x" % ea)
    new_name = idc.get_name(ea)
    if new_name != name:
        raise RuntimeError("function rename read-back mismatch: %r" % new_name)
    return {"old_name": old_name, "new_name": new_name}


def _set_regular_comment(ea, text, scope, repeatable):
    import idc

    if scope == "func":
        idc.set_func_cmt(ea, text, repeatable)
        read_back = idc.get_func_cmt(ea, repeatable)
    else:
        idc.set_cmt(ea, text, repeatable)
        read_back = idc.get_cmt(ea, repeatable)
    validate_text(read_back or "")
    if read_back != text:
        raise RuntimeError("IDA comment read-back mismatch: %r" % read_back)
    return {"scope": scope, "read_back": read_back}


def _set_pseudocode_comment(ea, text, func_ea, append):
    import ida_funcs
    import ida_hexrays

    if func_ea is None:
        func = ida_funcs.get_func(ea)
        if not func:
            raise RuntimeError("0x%x is not inside an IDA function" % ea)
        func_ea = func.start_ea
    else:
        func_ea = _parse_ea(func_ea)

    cfunc = ida_hexrays.decompile(func_ea)
    if not cfunc:
        raise RuntimeError("Hex-Rays could not decompile 0x%x" % func_ea)

    loc = ida_hexrays.treeloc_t()
    loc.ea = ea
    loc.itp = ida_hexrays.ITP_SEMI
    old_text = _read_saved_pseudocode_comment(func_ea, ea)
    final_text = (old_text + "\n" + text) if append and old_text else text
    validate_text(final_text)
    cfunc.set_user_cmt(loc, final_text)
    cfunc.save_user_cmts()
    try:
        ida_hexrays.mark_cfunc_dirty(func_ea, True)
    except Exception:
        pass

    # Read the persisted user-comment map instead of a cfunc cache. IDA 9.2
    # can assert if get_user_cmt() is called on a freshly decompiled object.
    read_back = _read_saved_pseudocode_comment(func_ea, ea)
    validate_text(read_back)
    if read_back != final_text:
        raise RuntimeError("Hex-Rays comment read-back mismatch: %r" % read_back)
    _refresh_pseudocode(func_ea)
    return {
        "scope": "pseudocode",
        "func_ea": "0x%x" % func_ea,
        "read_back": read_back,
    }


def _read_saved_pseudocode_comment(func_ea, ea):
    """Read a Hex-Rays comment from the IDB user-comment map."""
    import ida_hexrays

    comments = ida_hexrays.restore_user_cmts(func_ea)
    if not comments:
        return ""
    try:
        iterator = ida_hexrays.user_cmts_begin(comments)
        end = ida_hexrays.user_cmts_end(comments)
        while iterator != end:
            loc = ida_hexrays.user_cmts_first(iterator)
            if loc.ea == ea and loc.itp == ida_hexrays.ITP_SEMI:
                value = ida_hexrays.user_cmts_second(iterator)
                return value.c_str()
            iterator = ida_hexrays.user_cmts_next(iterator)
        return ""
    finally:
        ida_hexrays.user_cmts_free(comments)


def write_item(item):
    """Write one item; item values are intentionally transport-safe."""
    ea = _parse_ea(item["ea"])
    text = decode_escaped_text(item.get("text_escaped", ""))
    scope = item.get("scope", "line")
    if scope not in ("line", "func", "pseudocode"):
        raise ValueError("scope must be line, func, or pseudocode")

    result = {"ea": "0x%x" % ea}
    if item.get("name") is not None:
        result["rename"] = _set_name(ea, item["name"])
    if scope == "pseudocode":
        result["comment"] = _set_pseudocode_comment(
            ea,
            text,
            item.get("func_ea"),
            bool(item.get("append")),
        )
    else:
        result["comment"] = _set_regular_comment(
            ea,
            text,
            scope,
            bool(item.get("repeatable")),
        )
    return result


def apply_items(items, save=True):
    """Apply a list of items and optionally save the IDB."""
    import ida_loader

    results = [write_item(item) for item in items]
    if save:
        if not ida_loader.save_database(None, 0):
            raise RuntimeError("IDA failed to save the database")
    return results


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--ea")
    parser.add_argument("--text-escaped")
    parser.add_argument("--scope", choices=("line", "func", "pseudocode"), default="line")
    parser.add_argument("--func-ea")
    parser.add_argument("--name")
    parser.add_argument("--append", action="store_true")
    parser.add_argument("--repeatable", action="store_true")
    parser.add_argument("--manifest", help="UTF-8 JSON file containing an items array")
    parser.add_argument("--no-save", action="store_true")
    args = parser.parse_args(argv)

    if args.manifest:
        with open(args.manifest, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
        items = payload["items"] if isinstance(payload, dict) else payload
    else:
        if not args.ea or args.text_escaped is None:
            parser.error("--ea and --text-escaped are required unless --manifest is used")
        items = [{
            "ea": args.ea,
            "text_escaped": args.text_escaped,
            "scope": args.scope,
            "func_ea": args.func_ea,
            "name": args.name,
            "append": args.append,
            "repeatable": args.repeatable,
        }]

    result = apply_items(items, save=not args.no_save)
    print(json.dumps({"ok": True, "items": result}, ensure_ascii=True))


if "idc" in globals() and getattr(idc, "ARGV", None) and idc.ARGV[0] == "tool":
    # exec_ida.py injects ['tool', ...] into idc.ARGV.
    main(list(idc.ARGV[1:]))
