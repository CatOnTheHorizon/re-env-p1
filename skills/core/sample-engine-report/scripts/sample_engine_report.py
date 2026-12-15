#!/usr/bin/env python3
"""Build sample metadata and AV engine detection reports for a batch directory."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

import pefile
from openpyxl import Workbook, load_workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter


HEADER_FILL = PatternFill("solid", fgColor="D9EAF7")


def sha_file(path: Path) -> Tuple[str, str]:
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            sha1.update(chunk)
            sha256.update(chunk)
    return sha1.hexdigest(), sha256.hexdigest()


def detect_suffix(path: Path) -> str:
    with path.open("rb") as f:
        data = f.read(8192)

    if data.startswith(b"MZ"):
        return "exe"
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        lower_name = path.name.lower()
        if lower_name.endswith((".docx", ".xlsx", ".pptx", ".apk")):
            return lower_name.rsplit(".", 1)[1]
        if b"AndroidManifest.xml" in data:
            return "apk"
        return "zip"
    if data.startswith((b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")):
        return "rar"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if data.startswith(b"%PDF-"):
        return "pdf"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if data.startswith(b"BM"):
        return "bmp"
    if data.startswith(b"\xca\xfe\xba\xbe"):
        return "class"
    if data.startswith(b"dex\n"):
        return "dex"
    if data.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    if data.startswith((b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")):
        return "macho"
    if data[:4] in (b"\x00\x00\x01\x00", b"\x00\x00\x02\x00"):
        return "ico"
    if data[:2] == b"\x1f\x8b":
        return "gz"
    if data.startswith(b"<?xml"):
        return "xml"
    stripped = data.lstrip()
    if stripped.startswith((b"<html", b"<!doctype html", b"<!DOCTYPE html")):
        return "html"
    if data and all((b in b"\t\r\n" or 32 <= b <= 126) for b in data[: min(len(data), 512)]):
        return "txt"
    return "unknown"


def choose_child_dir(root: Path, preferred_glob: str, forbidden_names: Iterable[str]) -> Path:
    forbidden = {x.lower() for x in forbidden_names}
    candidates = [
        p
        for p in root.iterdir()
        if p.is_dir() and p.name.lower() not in forbidden and p.match(preferred_glob)
    ]
    if candidates:
        return sorted(candidates, key=lambda p: p.name)[0]

    candidates = [p for p in root.iterdir() if p.is_dir() and p.name.lower() not in forbidden]
    if len(candidates) == 1:
        return candidates[0]
    raise SystemExit(f"Cannot auto-detect {preferred_glob} directory under {root}")


def choose_sample_dir(root: Path) -> Path:
    zip_matched_dirs = []
    for zip_path in sorted(root.glob("*.zip")):
        candidate = root / zip_path.stem
        if candidate.is_dir():
            zip_matched_dirs.append(candidate)

    if len(zip_matched_dirs) == 1:
        return zip_matched_dirs[0]
    if len(zip_matched_dirs) > 1:
        names = ", ".join(p.name for p in zip_matched_dirs)
        raise SystemExit(f"Multiple sample directories match zip names under {root}: {names}")

    return choose_child_dir(root, "*_finish", {"result"})


def read_text_lines(path: Path) -> List[str]:
    raw = path.read_bytes()
    for enc in ("utf-8-sig", "utf-16", "gb18030", "cp1252"):
        try:
            return raw.decode(enc).splitlines()
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="ignore").splitlines()


def collect_known_modules(sample_dir: Path) -> set[str]:
    dirs = [
        Path(os.environ.get("SystemRoot", r"C:\Windows")),
        Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32",
        Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers",
        Path(os.environ.get("SystemRoot", r"C:\Windows")) / "SysWOW64",
        sample_dir,
    ]
    for item in os.environ.get("PATH", "").split(os.pathsep):
        if item:
            dirs.append(Path(item))

    modules: set[str] = set()
    patterns = ("*.dll", "*.drv", "*.exe", "*.ocx", "*.cpl", "*.sys", "*.mui")
    for directory in dirs:
        if not directory.is_dir():
            continue
        try:
            for pattern in patterns:
                for module in directory.glob(pattern):
                    modules.add(module.name.lower())
        except OSError:
            continue
    return modules


def exists_by_everything(module_name: str) -> bool:
    try:
        proc = subprocess.run(
            ["es.exe", "-name", "-n", "50", module_name],
            text=True,
            encoding="utf-8",
            errors="replace",
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False

    wanted = module_name.lower()
    for line in proc.stdout.splitlines():
        candidate = line.strip().strip('"')
        if candidate and Path(candidate).name.lower() == wanted:
            return True
    return False


def pe_import_note(path: Path, known_modules: set[str]) -> str:
    if detect_suffix(path) != "exe":
        return ""
    try:
        pe = pefile.PE(str(path), fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    except pefile.PEFormatError:
        return "PE解析失败"
    except Exception as exc:
        return f"PE导入表解析失败: {exc}"

    imports = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
    missing = []
    for entry in imports:
        dll_name = entry.dll.decode("utf-8", errors="ignore").lower()
        if dll_name and dll_name not in known_modules and not exists_by_everything(dll_name):
            missing.append(dll_name)
    pe.close()

    if missing:
        return "缺失导入DLL: " + "; ".join(sorted(set(missing)))
    return ""


def run_vtsc(sample_dir: Path) -> Dict[str, str]:
    try:
        proc = subprocess.run(
            ["vtsc", ".", "-p"],
            cwd=str(sample_dir),
            text=True,
            encoding="utf-8",
            errors="replace",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=600,
            check=False,
        )
    except FileNotFoundError:
        return {}
    except subprocess.TimeoutExpired:
        return {}

    results: Dict[str, str] = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        parts = line.split(":")
        if len(parts) >= 2:
            name = parts[0].strip()
            verdict = parts[1].strip()
            if name:
                results[name] = verdict or "unknown"
    return results


def sanitize_sheet_name(name: str, used: set[str]) -> str:
    cleaned = re.sub(r"[\[\]\:\*\?\/\\]", "_", name).strip() or "engine"
    cleaned = cleaned[:31]
    candidate = cleaned
    idx = 2
    while candidate in used:
        suffix = f"_{idx}"
        candidate = f"{cleaned[:31 - len(suffix)]}{suffix}"
        idx += 1
    used.add(candidate)
    return candidate


def extract_threat_from_header(header: str) -> str:
    text = header.strip().strip("[]")
    if "_" in text:
        return text.split("_", 1)[1]
    parts = text.split("-", 2)
    return parts[-1] if parts else text


def find_samples_in_text(text: str, sample_aliases: Iterable[str], marker_name: str) -> List[str]:
    hits = []
    lower_text = text.lower()
    if marker_name.lower() in lower_text:
        normalized = lower_text.replace("/", "\\")
        pattern = re.compile(re.escape(marker_name) + r"\\+([^\\<;>\s\"']+)", re.IGNORECASE)
        for match in pattern.finditer(normalized):
            hits.append(match.group(1).strip().lower())

    for sample_alias in sample_aliases:
        if sample_alias in lower_text:
            hits.append(sample_alias)
    return list(dict.fromkeys(hits))


def parse_pccnt_line(line: str, sample_aliases: set[str], marker_name: str) -> List[Tuple[str, str]]:
    parts = line.split("<;>")
    threat = parts[2].strip() if len(parts) > 2 else ""
    hits = []
    if len(parts) > 7 and marker_name.lower() in parts[6].lower():
        candidate = parts[7].strip().lower()
        if candidate:
            hits.append(candidate)
    for sample_alias in find_samples_in_text(line, sample_aliases, marker_name):
        hits.append(sample_alias)
    return [(alias, threat) for alias in dict.fromkeys(hits)]


def parse_engine_logs(engine_dir: Path, alias_to_sample: Dict[str, str], marker_name: str) -> Dict[str, List[dict]]:
    detections: Dict[str, List[dict]] = defaultdict(list)
    sample_aliases = set(alias_to_sample)

    for log_path in sorted(p for p in engine_dir.rglob("*") if p.is_file()):
        current_threat = ""
        for line_number, line in enumerate(read_text_lines(log_path), 1):
            stripped = line.strip()
            if stripped.startswith("[") and stripped.endswith("]"):
                current_threat = extract_threat_from_header(stripped)

            lower_line = line.lower()
            if marker_name.lower() not in lower_line and not any(alias in lower_line for alias in sample_aliases):
                continue

            if "<;>" in line:
                parsed = parse_pccnt_line(line, sample_aliases, marker_name)
            else:
                parsed = [(alias, current_threat) for alias in find_samples_in_text(line, sample_aliases, marker_name)]

            for sample_alias, threat in parsed:
                sample_name = alias_to_sample.get(sample_alias.lower())
                if not sample_name:
                    continue
                detections[sample_name].append(
                    {
                        "engine": engine_dir.name,
                        "sample": sample_name,
                        "threat": threat or current_threat,
                        "log_file": str(log_path),
                        "line": line_number,
                        "evidence": line.strip()[:500],
                    }
                )
    return detections


def find_engine_log_dirs(logs_dir: Path) -> List[Path]:
    child_dirs = sorted(p for p in logs_dir.iterdir() if p.is_dir())
    if child_dirs:
        return child_dirs
    if any(p.is_file() for p in logs_dir.iterdir()):
        return [logs_dir]
    return []


def collect_samples(sample_dir: Path) -> List[dict]:
    vt_results = run_vtsc(sample_dir)
    known_modules = collect_known_modules(sample_dir)
    samples = []
    for path in sorted(p for p in sample_dir.rglob("*") if p.is_file()):
        suffix = detect_suffix(path)
        sha1, sha256 = sha_file(path)
        samples.append(
            {
                "样本名": path.name,
                "sha1": sha1,
                "sha256": sha256,
                "样本后缀": suffix,
                "文件大小": path.stat().st_size,
                "VT报毒": vt_results.get(path.name, ""),
                "备注": pe_import_note(path, known_modules) if suffix == "exe" else "",
            }
        )
    return samples


def style_sheet(ws) -> None:
    ws.freeze_panes = "A2"
    for cell in ws[1]:
        cell.font = Font(bold=True)
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="center")
    for column_cells in ws.columns:
        max_len = max(len(str(cell.value or "")) for cell in column_cells)
        ws.column_dimensions[get_column_letter(column_cells[0].column)].width = min(max(max_len + 2, 10), 80)


def write_workbook(path: Path, sheets: Dict[str, Tuple[List[str], List[dict]]]) -> None:
    wb = Workbook()
    wb.remove(wb.active)
    used_names: set[str] = set()

    for sheet_name, (headers, rows) in sheets.items():
        ws = wb.create_sheet(sanitize_sheet_name(sheet_name, used_names))
        ws.append(headers)
        for row in rows:
            ws.append([row.get(header, "") for header in headers])
        style_sheet(ws)
    wb.save(path)


def write_workbook_with_locked_fallback(path: Path, sheets: Dict[str, Tuple[List[str], List[dict]]], timestamp: str) -> Path:
    try:
        write_workbook(path, sheets)
        return path
    except PermissionError:
        fallback = path.with_name(f"{path.stem}_{timestamp}{path.suffix}")
        write_workbook(fallback, sheets)
        return fallback


def workbook_has_headers(path: Path, headers: List[str]) -> bool:
    if not path.exists():
        return False
    try:
        wb = load_workbook(path, read_only=True)
        ws = wb[wb.sheetnames[0]]
        existing = [cell.value for cell in next(ws.iter_rows(max_row=1))]
        wb.close()
        return existing == headers
    except Exception:
        return False


def build_reports(root: Path, sample_dir: Optional[Path], logs_dir: Optional[Path]) -> Tuple[Path, Path]:
    if not root.exists():
        raise SystemExit(f"Batch root does not exist: {root}")
    sample_dir = sample_dir or choose_sample_dir(root)
    logs_dir = logs_dir or choose_child_dir(root, "*logs", {"result", sample_dir.name})

    result_dir = root / "result"
    result_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    samples = collect_samples(sample_dir)
    if not samples:
        raise SystemExit(f"No sample files found in {sample_dir}")

    base_headers = ["样本名", "sha1", "sha256", "样本后缀", "文件大小", "VT报毒", "备注"]
    base_xlsx = result_dir / "样本基础信息.xlsx"
    base_xlsx = write_workbook_with_locked_fallback(base_xlsx, {"样本基础信息": (base_headers, samples)}, timestamp)

    alias_to_sample = {}
    for row in samples:
        sample_name = row["样本名"]
        for alias in (sample_name, row["sha1"], row["sha256"]):
            if alias:
                alias_to_sample[alias.lower()] = sample_name
    marker_name = sample_dir.name
    engine_dirs = find_engine_log_dirs(logs_dir)
    all_engine_hits: Dict[str, Dict[str, List[dict]]] = {}
    for engine_dir in engine_dirs:
        all_engine_hits[engine_dir.name] = parse_engine_logs(engine_dir, alias_to_sample, marker_name)

    summary_rows = []
    for sample in samples:
        row = {"样本名": sample["样本名"]}
        detected_count = 0
        for engine_name in all_engine_hits:
            hits = all_engine_hits[engine_name].get(sample["样本名"], [])
            threats = sorted({hit["threat"] for hit in hits if hit["threat"]})
            row[engine_name] = "; ".join(threats)
            detected_count += int(bool(hits))
        row["检出引擎数"] = detected_count
        summary_rows.append(row)

    summary_headers = ["样本名", *all_engine_hits.keys(), "检出引擎数"]
    sheets: Dict[str, Tuple[List[str], List[dict]]] = {"总表": (summary_headers, summary_rows)}

    per_engine_headers = ["样本名", "检出名", "日志文件", "行号", "证据"]
    for engine_name, hits_by_sample in all_engine_hits.items():
        rows = []
        for sample in samples:
            hits = hits_by_sample.get(sample["样本名"], [])
            threats = sorted({hit["threat"] for hit in hits if hit["threat"]})
            log_files = sorted({Path(hit["log_file"]).name for hit in hits})
            lines = sorted({str(hit["line"]) for hit in hits})
            rows.append(
                {
                    "样本名": sample["样本名"],
                    "检出名": "; ".join(threats),
                    "日志文件": "; ".join(log_files),
                    "行号": "; ".join(lines),
                    "证据": " || ".join(hit["evidence"] for hit in hits[:3]),
                }
            )
        sheets[engine_name] = (per_engine_headers, rows)

    detection_xlsx = result_dir / f"样本检出情况_{timestamp}.xlsx"
    write_workbook(detection_xlsx, sheets)
    return base_xlsx, detection_xlsx


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate sample metadata and engine detection reports.")
    parser.add_argument("root", help=r"批次工作目录，例如 E:\virus\case\202606\JR0609-SR-191416")
    parser.add_argument("--samples", help="样本目录；不传时自动匹配 zip 同名目录，再回退到 *_finish")
    parser.add_argument("--logs", help="日志目录；不传时自动选择 *logs")
    args = parser.parse_args()

    base_xlsx, detection_xlsx = build_reports(
        Path(args.root),
        Path(args.samples) if args.samples else None,
        Path(args.logs) if args.logs else None,
    )
    print(f"基础信息表: {base_xlsx}")
    print(f"检出情况表: {detection_xlsx}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
