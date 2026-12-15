#!/usr/bin/env python3
"""Select or create a password-protected TIP upload archive.

The script deliberately uses 7-Zip for testing and extraction because Python's
standard zipfile module cannot validate AES-encrypted ZIP archives.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


HASH_NAME = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
ALLOWED_MANIFEST_NAMES = {"download_manifest.txt", "manifest.txt", "manifest.json"}
ARCHIVE_SUFFIXES = {".zip", ".7z", ".rar", ".tar", ".gz", ".bz2", ".xz"}


def fail(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(2)


def resolved(path: Path) -> Path:
    return path.expanduser().resolve(strict=False)


def inside(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def digest(path: Path, algorithm: str) -> str:
    h = hashlib.new(algorithm)
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def find_7z() -> str:
    for name in ("7z", "7zz", "7za"):
        found = shutil.which(name)
        if found:
            return found
    candidates = [
        Path(os.environ.get("ProgramFiles", "")) / "7-Zip" / "7z.exe",
        Path(os.environ.get("ProgramW6432", "")) / "7-Zip" / "7z.exe",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    fail("7-Zip is required to validate or create AES-encrypted ZIP archives")


def run_7z(executable: str, args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    # Do not print args: they contain the archive password.
    return subprocess.run(
        [executable, *args],
        cwd=str(cwd) if cwd else None,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def sample_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    return sorted(
        item for item in directory.iterdir()
        if item.is_file() and HASH_NAME.fullmatch(item.name)
    )


def candidate_directories(input_path: Path) -> list[Path]:
    if input_path.is_file():
        return [input_path.parent]
    dirs = [input_path]
    for child in sorted(input_path.iterdir()) if input_path.is_dir() else []:
        if child.is_dir():
            dirs.append(child)
    return dirs


def locate_samples(input_path: Path) -> tuple[Path, list[Path]]:
    options = [(directory, sample_files(directory)) for directory in candidate_directories(input_path)]
    options = [(directory, files) for directory, files in options if files]
    if not options:
        fail("No direct child files named as MD5, SHA-1, or SHA-256 values were found")
    # Prefer the directory with the largest complete-looking set, then the
    # shallowest directory. This prevents an outer case directory from winning
    # when it contains a small unrelated sample set.
    options.sort(key=lambda item: (-len(item[1]), len(item[0].parts), str(item[0]).lower()))
    return options[0]


def source_metadata(files: list[Path]) -> list[dict[str, object]]:
    records = []
    for path in files:
        records.append({
            "filename": path.name,
            "size": path.stat().st_size,
            "sha1": digest(path, "sha1"),
            "sha256": digest(path, "sha256"),
            "md5": digest(path, "md5"),
        })
    return records


def archive_candidates(input_path: Path, sample_dir: Path) -> list[Path]:
    roots = []
    if input_path.is_file():
        roots.append(input_path.parent)
    else:
        roots.extend([input_path, input_path.parent])
    roots.extend([sample_dir, sample_dir.parent])
    candidates = set()
    for root in roots:
        if not root.is_dir():
            continue
        for item in root.iterdir():
            if item.is_file() and item.suffix.lower() in ARCHIVE_SUFFIXES:
                candidates.add(resolved(item))
    # ZIP candidates outside the sample directory are preferred. Remaining
    # ordering is deterministic and independent of file timestamps.
    return sorted(candidates, key=lambda p: (p.parent == sample_dir, len(p.parts), str(p).lower()))


def extracted_files(root: Path) -> list[Path]:
    return sorted(item for item in root.rglob("*") if item.is_file())


def validate_archive(archive: Path, sample_records: list[dict[str, object]], executable: str, password: str) -> dict[str, object]:
    result: dict[str, object] = {
        "path": str(archive),
        "sha256": digest(archive, "sha256"),
        "valid": False,
        "encrypted_and_password_tested": False,
        "inner_files": [],
        "errors": [],
    }
    test = run_7z(executable, ["t", "-y", f"-p{password}", str(archive)])
    if test.returncode != 0:
        result["errors"] = ["7z_integrity_or_password_failed"]
        return result
    result["encrypted_and_password_tested"] = True
    with tempfile.TemporaryDirectory(prefix="tip-archive-check-") as temp:
        target = Path(temp)
        extraction = run_7z(executable, ["x", "-y", f"-p{password}", f"-o{target}", str(archive)])
        if extraction.returncode != 0:
            result["errors"] = ["7z_extraction_failed"]
            return result
        inner = []
        for path in extracted_files(target):
            relative = path.relative_to(target).as_posix()
            inner.append({
                "path": relative,
                "size": path.stat().st_size,
                "sha256": digest(path, "sha256"),
                "sha1": digest(path, "sha1"),
            })
        result["inner_files"] = inner
        expected = Counter(str(record["sha256"]) for record in sample_records)
        actual = Counter(str(item["sha256"]) for item in inner)
        missing = list((expected - actual).elements())
        if missing:
            result["errors"] = ["inner_sha256_coverage_incomplete"]
            result["missing_sha256"] = missing
            return result
        result["valid"] = True
    return result


def create_archive(archive: Path, sample_dir: Path, files: list[Path], executable: str, password: str) -> None:
    archive.parent.mkdir(parents=True, exist_ok=True)
    args = ["a", "-tzip", "-y", "-mem=AES256", f"-p{password}", str(archive)]
    args.extend(path.name for path in files)
    result = run_7z(executable, args, cwd=sample_dir)
    if result.returncode != 0 or not archive.is_file():
        fail("7-Zip failed to create the TIP archive")
    check = validate_archive(archive, source_metadata(files), executable, password)
    if not check["valid"]:
        fail("Newly created TIP archive failed post-creation validation")


def main() -> int:
    parser = argparse.ArgumentParser(description="Select or create a password-protected TIP sample archive")
    parser.add_argument("--path", required=True, help="Sample directory, its parent directory, or an existing archive")
    parser.add_argument("--case-root", required=True, help="Approved case root; all inputs and outputs must stay below it")
    parser.add_argument("--password", default="virus", help=argparse.SUPPRESS)
    parser.add_argument("--output", help="Output ZIP if repacking is required")
    parser.add_argument("--manifest", required=True, help="Sanitized JSON preparation manifest")
    args = parser.parse_args()

    input_path = resolved(Path(args.path))
    case_root = resolved(Path(args.case_root))
    manifest_path = resolved(Path(args.manifest))
    if not inside(input_path, case_root):
        fail("Input path is outside the approved case root")
    if not inside(manifest_path, case_root):
        fail("Manifest path is outside the approved case root")
    if not input_path.exists():
        fail("Input path does not exist")

    sample_dir, files = locate_samples(input_path)
    records = source_metadata(files)
    executable = find_7z()
    candidates = archive_candidates(input_path, sample_dir)
    validations = []
    selected = None
    for candidate in candidates:
        if not inside(candidate, case_root):
            continue
        validation = validate_archive(candidate, records, executable, args.password)
        validations.append(validation)
        if validation["valid"] and selected is None:
            selected = candidate

    repacked = False
    if selected is None:
        if args.output:
            selected = resolved(Path(args.output))
        else:
            selected = sample_dir.parent / f"{sample_dir.name}.tip.zip"
        if not inside(selected, case_root):
            fail("Output archive is outside the approved case root")
        if selected.exists():
            fail("Output archive already exists; pass an explicit new --output path or remove it after review")
        create_archive(selected, sample_dir, files, executable, args.password)
        repacked = True

    final_validation = validate_archive(selected, records, executable, args.password)
    if not final_validation["valid"]:
        fail("Selected TIP archive did not pass final validation")

    output = {
        "schema_version": 1,
        "prepared_at": datetime.now(timezone.utc).isoformat(),
        "input_path": str(input_path),
        "sample_directory": str(sample_dir),
        "sample_count": len(records),
        "source_samples": records,
        "archive_path": str(selected),
        "archive_filename": selected.name,
        "archive_sha256": digest(selected, "sha256"),
        "archive_size": selected.stat().st_size,
        "repacked": repacked,
        "candidate_validations": validations,
        "selected_archive_contents": final_validation["inner_files"],
        "password_stored": False,
    }
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "archive_path": str(selected),
        "archive_sha256": output["archive_sha256"],
        "sample_count": len(records),
        "repacked": repacked,
        "manifest": str(manifest_path),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
