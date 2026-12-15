"""Parse Prefetch or query offline registry hives without loading them into Windows."""

import argparse
import ctypes
import hashlib
import json
import os
import re
import struct
from pathlib import Path

from ir_common import (
    clip, emit_jsonl, filetime, iso_utc, matches_terms, open_new,
    output_dir, searchable, walk_files, write_json,
)


def decompress_prefetch(raw, maximum=32 * 1024 * 1024):
    if raw[:3] != b"MAM":
        return raw
    if len(raw) < 12 or raw[3] & 0x7F != 4:
        raise ValueError("Unsupported MAM header")
    expected = struct.unpack_from("<I", raw, 4)[0]
    if expected < 84 or expected > maximum:
        raise ValueError("Unreasonable decompressed Prefetch size")
    compressed = raw[12 if raw[3] & 0x80 else 8:]
    if os.name == "nt":
        library = ctypes.WinDLL("ntdll")
        get_workspace = library.RtlGetCompressionWorkSpaceSize
        get_workspace.argtypes = [ctypes.c_ushort, ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_ulong)]
        get_workspace.restype = ctypes.c_long
        decompress = library.RtlDecompressBufferEx
        decompress.argtypes = [ctypes.c_ushort, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p]
        decompress.restype = ctypes.c_long
        workspace_size, fragment_size = ctypes.c_ulong(), ctypes.c_ulong()
        result = get_workspace(4, ctypes.byref(workspace_size), ctypes.byref(fragment_size))
        if result:
            raise ValueError(f"Workspace query failed: {result & 0xffffffff:08x}")
        workspace = ctypes.create_string_buffer(workspace_size.value)
        target = ctypes.create_string_buffer(expected)
        source = ctypes.create_string_buffer(compressed)
        final_size = ctypes.c_ulong()
        result = decompress(4, target, expected, source, len(compressed), ctypes.byref(final_size), workspace)
        if result or final_size.value != expected:
            raise ValueError(f"Prefetch decompression failed: {result & 0xffffffff:08x}, size={final_size.value}/{expected}")
        return target.raw[:final_size.value]
    from dissect.util.compression import lzxpress_huffman
    result = lzxpress_huffman.decompress(compressed)
    if len(result) < expected:
        raise ValueError("Truncated decompressed Prefetch")
    return result[:expected]


def parse_prefetch(path):
    if path.stat().st_size > 8 * 1024 * 1024:
        raise ValueError("Prefetch exceeds input size limit")
    raw = path.read_bytes()
    data = decompress_prefetch(raw)
    if len(data) < 120 or data[4:8] != b"SCCA":
        raise ValueError("Invalid SCCA header")
    version = struct.unpack_from("<I", data, 0)[0]
    if version not in {17, 23, 26, 30}:
        raise ValueError(f"Unsupported Prefetch version {version}")
    declared = struct.unpack_from("<I", data, 12)[0]
    if declared != len(data):
        raise ValueError(f"SCCA size mismatch: {declared} != {len(data)}")
    executable = data[16:76].decode("utf-16le", errors="replace").rstrip("\x00")
    strings_offset, strings_size = struct.unpack_from("<II", data, 100)
    if strings_size % 2 or strings_offset < 84 or strings_offset + strings_size > len(data):
        raise ValueError("Invalid Prefetch filename-string bounds")
    strings = [value for value in data[strings_offset:strings_offset + strings_size].decode("utf-16le", errors="replace").split("\x00") if value]
    timestamp_offset, slots = (120, 1) if version == 17 else (128, 1 if version == 23 else 8)
    if timestamp_offset + 8 * slots > len(data):
        raise ValueError("Truncated Prefetch execution timestamps")
    runs = []
    for index in range(slots):
        raw_time = struct.unpack_from("<Q", data, timestamp_offset + 8 * index)[0]
        if raw_time:
            runs.append({"slot": index, "filetime": raw_time, "utc": filetime(raw_time)})
    return {
        "evidence": str(path), "evidence_sha256": hashlib.sha256(raw).hexdigest(),
        "version": version, "executable_header": executable,
        "retained_runs": runs, "referenced_paths": strings,
        "limitations": "Header executable name may be truncated. Referenced files are not parent/child edges or proof of file creation. Retained runs are not the full execution history.",
    }


def prefetch(args):
    source = Path(args.input).resolve()
    out = output_dir(args.output, [source])
    errors, parsed, selected, written = [], 0, 0, 0
    with open_new(out / "prefetch_hits.jsonl") as hits:
        for path in walk_files(source, errors):
            if path.suffix.casefold() != ".pf":
                continue
            try:
                result = parse_prefetch(path)
                parsed += 1
                terms = matches_terms(searchable(result), args.term)
                if args.term and not terms:
                    continue
                selected += 1
                if written < args.max_hits:
                    result["matched_terms"] = terms
                    emit_jsonl(hits, result)
                    written += 1
            except Exception as error:
                errors.append({"evidence": str(path), "error": str(error)})
    summary = {"parsed": parsed, "matched": selected, "written": written, "truncated": selected > written, "errors": errors}
    write_json(out / "prefetch_summary.json", summary)
    print(json.dumps({**summary, "errors": len(errors), "output": str(out)}))


def registry(args):
    from Registry import Registry

    if not args.term and not args.key:
        raise ValueError("Use --term or a specific --key; avoid dumping whole hives")
    source = Path(args.input).resolve()
    out = output_dir(args.output, [source])
    hive = Registry.Registry(str(source))
    root = hive.open(args.key) if args.key else hive.root()
    stack, errors, scanned, matched, written = [root], [], 0, 0, 0
    with open_new(out / "registry_hits.jsonl") as hits:
        while stack:
            key = stack.pop()
            scanned += 1
            try:
                key_terms = matches_terms(key.path(), args.term)
                value_hits = []
                for value in key.values():
                    name = value.name() or "(Default)"
                    if args.value and name.casefold() not in {item.casefold() for item in args.value}:
                        continue
                    try:
                        data = value.value()
                        binary = isinstance(data, bytes)
                        text = name + "\n"
                        strings = []
                        if binary:
                            if args.binary_strings:
                                if len(data) <= args.max_binary:
                                    for encoding in ("utf-16le", "utf-8"):
                                        decoded = data.decode(encoding, errors="replace")
                                        for segment in re.split(r"[\x00-\x1f\ufffd]+", decoded):
                                            if len(segment) >= 4 and matches_terms(segment, args.term):
                                                strings.append(clip(segment, args.max_chars))
                                    text += "\n".join(strings)
                                else:
                                    errors.append({"key": key.path(), "value": name, "error": f"Binary string scan skipped above {args.max_binary} bytes"})
                        else:
                            text += searchable(data)
                        terms = matches_terms(text, args.term)
                        if args.term and not key_terms and not terms:
                            continue
                        item = {"name": name, "type": value.value_type_str(), "matched_terms": terms}
                        if binary:
                            item.update({"binary_length": len(data), "binary_sha256": hashlib.sha256(data).hexdigest()})
                            if args.binary_strings:
                                item["matching_inert_strings"] = strings[:20]
                            if args.hex_preview:
                                item["hex_prefix"] = data[:args.hex_preview].hex()
                                item["hex_truncated"] = len(data) > args.hex_preview
                        elif isinstance(data, (str, list, tuple)):
                            rendered = json.dumps(data, ensure_ascii=False)
                            item["data"] = data if len(rendered) <= args.max_chars else clip(rendered, args.max_chars)
                            item["truncated"] = len(rendered) > args.max_chars
                        else:
                            item["data"] = data
                        value_hits.append(item)
                    except Exception as error:
                        errors.append({"key": key.path(), "value": name, "error": str(error)})
                if key_terms or value_hits or (args.key and not args.term and not args.value):
                    matched += 1
                    if written < args.max_hits:
                        emit_jsonl(hits, {"evidence": str(source), "key": key.path(), "key_last_write_utc": iso_utc(key.timestamp()), "key_terms": key_terms, "values": value_hits})
                        written += 1
                if not args.key or args.recurse:
                    stack.extend(reversed(key.subkeys()))
            except Exception as error:
                errors.append({"key": key.path(), "error": str(error)})
    header = source.open("rb")
    with header:
        raw_header = header.read(12)
    dirty = len(raw_header) == 12 and struct.unpack_from("<I", raw_header, 4)[0] != struct.unpack_from("<I", raw_header, 8)[0]
    summary = {"source": str(source), "keys_scanned": scanned, "matched": matched, "written": written, "truncated": matched > written, "dirty_sequence_numbers": dirty, "transaction_logs_replayed": False, "errors": errors, "limitations": "Key last-write is not value creation time. No transaction logs were replayed. Names/publishers from Amcache are metadata, not verified signatures; Amcache FileId may hash only the first ~30 MiB."}
    write_json(out / "registry_summary.json", summary)
    print(json.dumps({**summary, "errors": len(errors), "output": str(out)}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, callback in (("prefetch", prefetch), ("registry", registry)):
        command = commands.add_parser(name)
        command.add_argument("input")
        command.add_argument("--output", required=True)
        command.add_argument("--term", action="append", default=[])
        command.add_argument("--max-hits", type=int, default=500)
        command.set_defaults(run=callback)
        if name == "registry":
            command.add_argument("--key")
            command.add_argument("--value", action="append", default=[])
            command.add_argument("--recurse", action="store_true")
            command.add_argument("--binary-strings", action="store_true")
            command.add_argument("--max-binary", type=int, default=65536)
            command.add_argument("--max-chars", type=int, default=2000)
            command.add_argument("--hex-preview", type=int, default=0)
    args = parser.parse_args()
    if args.max_hits < 1 or getattr(args, "max_binary", 1) < 1 or getattr(args, "max_chars", 1) < 1 or getattr(args, "hex_preview", 0) < 0:
        parser.error("Invalid size or result limit")
    args.run(args)


if __name__ == "__main__":
    main()
