#!/usr/bin/env python3
"""Download TIP samples by hash and verify the extracted payloads."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid


DEFAULT_BASE_URL = "https://analysis.tip.asiainfo-sec.com"
HASH_PATTERN = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f])")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Retrieve encrypted TIP sample archives by hash.")
    parser.add_argument("--hash", dest="hashes", action="append", default=[], help="MD5, SHA1, or SHA256; repeatable")
    parser.add_argument("--hash-file", help="Text file containing one or more hashes")
    parser.add_argument("--case-root", required=True, help="Verified SR case directory")
    parser.add_argument("--download-dir", default="analysis/tip-downloads", help="Directory under case root")
    parser.add_argument("--sample-dir", default="analysis/tip-samples", help="Extraction directory under case root")
    parser.add_argument("--manifest", default="analysis/tip-download-manifest.json", help="Manifest path under case root")
    parser.add_argument("--base-url", default=os.environ.get("TIP_BASE_URL", DEFAULT_BASE_URL))
    parser.add_argument("--api-key-env", default="TIP_API_KEY")
    parser.add_argument("--password-env", default="TIP_DOWNLOAD_PASSWORD")
    parser.add_argument("--seven-zip", default=os.environ.get("WORKORDER_7ZIP_PATH"))
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--overwrite-download", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args()


def collect_hashes(values: list[str], hash_file: str | None) -> list[str]:
    found: list[str] = []
    for value in values:
        found.extend(match.group(0).lower() for match in HASH_PATTERN.finditer(value))
    if hash_file:
        text = Path(hash_file).read_text(encoding="utf-8-sig")
        found.extend(match.group(0).lower() for match in HASH_PATTERN.finditer(text))
    unique = list(dict.fromkeys(found))
    if not unique:
        raise ValueError("No valid MD5, SHA1, or SHA256 value was supplied")
    return unique


def resolve_under(root: Path, value: str) -> Path:
    candidate = Path(value)
    resolved = (candidate if candidate.is_absolute() else root / candidate).resolve()
    if resolved != root and root not in resolved.parents:
        raise ValueError(f"Path escapes case root: {value}")
    return resolved


def origin(url: str) -> tuple[str, str, int | None]:
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80 if scheme == "http" else None
    return scheme, (parsed.hostname or "").lower(), port


def open_same_origin(url: str, headers: dict[str, str], base_origin: tuple[str, str, int | None], timeout: int):
    # TIP must bypass system/environment proxies (persistent user preference).
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
    current = url
    for _ in range(4):
        if origin(current) != base_origin:
            raise RuntimeError("TIP returned a cross-origin URL; credential forwarding was refused")
        request = urllib.request.Request(current, headers=headers, method="GET")
        try:
            return opener.open(request, timeout=timeout)
        except urllib.error.HTTPError as exc:
            if exc.code not in {301, 302, 303, 307, 308}:
                raise
            location = exc.headers.get("Location")
            if not location:
                raise RuntimeError(f"TIP redirect {exc.code} did not include Location") from exc
            current = urllib.parse.urljoin(current, location)
    raise RuntimeError("TIP returned too many redirects")


def get_json(url: str, headers: dict[str, str], base_origin: tuple[str, str, int | None], timeout: int) -> tuple[int, dict]:
    with open_same_origin(url, headers, base_origin, timeout) as response:
        status = int(response.status)
        payload = response.read(2 * 1024 * 1024)
    return status, json.loads(payload.decode("utf-8"))


def download_file(url: str, destination: Path, headers: dict[str, str], base_origin: tuple[str, str, int | None], timeout: int) -> tuple[int, int, str]:
    partial = destination.with_name(destination.name + ".partial")
    digest = hashlib.sha256()
    size = 0
    try:
        with open_same_origin(url, headers, base_origin, timeout) as response, partial.open("wb") as output:
            status = int(response.status)
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                output.write(chunk)
                digest.update(chunk)
                size += len(chunk)
        if status != 200:
            raise RuntimeError(f"TIP download returned HTTP {status}")
        os.replace(partial, destination)
        return status, size, digest.hexdigest()
    finally:
        if partial.exists():
            partial.unlink()


def find_seven_zip(configured: str | None) -> str:
    candidates = [configured, shutil.which("7z"), shutil.which("7z.exe"), r"C:\Program Files\7-Zip\7z.exe"]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return str(Path(candidate).resolve())
    raise RuntimeError("7-Zip was not found; configure WORKORDER_7ZIP_PATH")


def run_7z(executable: str, arguments: list[str]) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        [executable, *arguments],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=300,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"7-Zip failed with exit code {result.returncode}")
    return result


def archive_members(executable: str, archive: Path, password: str) -> list[str]:
    listing = run_7z(executable, ["l", "-slt", f"-p{password}", str(archive)]).stdout
    members: list[str] = []
    for block in re.split(r"\r?\n\s*\r?\n", listing):
        fields: dict[str, str] = {}
        for line in block.splitlines():
            if " = " in line:
                key, value = line.split(" = ", 1)
                fields[key.strip()] = value.strip()
        if "Path" in fields and "Folder" in fields:
            members.append(fields["Path"])
    if not members:
        raise RuntimeError("TIP archive contained no file entries")
    for member in members:
        normalized = member.replace("\\", "/")
        parts = [part for part in normalized.split("/") if part not in {"", "."}]
        if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized) or ".." in parts or "\x00" in normalized:
            raise RuntimeError(f"Unsafe archive member path was rejected: {member}")
    return members


def hashes_for_file(path: Path) -> dict[str, str]:
    digests = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}  # noqa: S324
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            for digest in digests.values():
                digest.update(chunk)
    return {name: digest.hexdigest() for name, digest in digests.items()}


def inspect_payloads(directory: Path, requested_hash: str) -> tuple[list[dict], list[dict]]:
    files: list[dict] = []
    matches: list[dict] = []
    for path in sorted(item for item in directory.rglob("*") if item.is_file()):
        resolved = path.resolve()
        if directory.resolve() not in resolved.parents:
            raise RuntimeError(f"Extracted path escaped destination: {resolved}")
        file_hashes = hashes_for_file(resolved)
        row = {
            "relative_path": str(resolved.relative_to(directory.resolve())),
            "size": resolved.stat().st_size,
            **file_hashes,
        }
        files.append(row)
        if requested_hash in file_hashes.values():
            matches.append(row)
    return files, matches


def write_manifest(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(temporary, path)


def main() -> int:
    args = parse_args()
    try:
        hashes = collect_hashes(args.hashes, args.hash_file)
    except (OSError, ValueError) as exc:
        raise SystemExit(str(exc)) from exc
    case_root = Path(args.case_root).resolve()
    if not case_root.is_dir():
        raise SystemExit(f"Verified case root does not exist: {case_root}")

    try:
        download_dir = resolve_under(case_root, args.download_dir)
        sample_dir = resolve_under(case_root, args.sample_dir)
        manifest_path = resolve_under(case_root, args.manifest)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    base_url = args.base_url.rstrip("/")
    parsed_base = urllib.parse.urlparse(base_url)
    if parsed_base.scheme != "https" or not parsed_base.hostname:
        raise SystemExit("TIP base URL must be an absolute HTTPS URL")

    dry_run = {
        "ok": True,
        "dry_run": True,
        "hashes": hashes,
        "case_root": str(case_root),
        "download_dir": str(download_dir),
        "sample_dir": str(sample_dir),
        "manifest": str(manifest_path),
        "base_url": base_url,
        "api_key_configured": bool(os.environ.get(args.api_key_env)),
        "password_configured": bool(os.environ.get(args.password_env)),
    }
    if args.dry_run:
        print(json.dumps(dry_run, indent=2))
        return 0

    api_key = os.environ.get(args.api_key_env)
    password = os.environ.get(args.password_env)
    if not api_key:
        raise SystemExit(f"{args.api_key_env} is not configured")
    if not password:
        raise SystemExit(f"{args.password_env} is not configured")
    seven_zip = find_seven_zip(args.seven_zip)
    headers = {"TIP-KEY": api_key, "Accept": "application/json, application/zip"}
    base_origin = origin(base_url)
    download_dir.mkdir(parents=True, exist_ok=True)
    sample_dir.mkdir(parents=True, exist_ok=True)

    results: list[dict] = []
    for requested_hash in hashes:
        row: dict = {"requested_hash": requested_hash, "ok": False}
        try:
            prepare_url = f"{base_url}/api/v1/download/zip/prepare?hash={urllib.parse.quote(requested_hash)}"
            prepare_status, envelope = get_json(prepare_url, headers, base_origin, args.timeout)
            data = envelope.get("data") or {}
            row["prepare_status"] = prepare_status
            row["prepare"] = {
                key: data.get(key)
                for key in ("download_id", "expires_at", "filename", "size", "success", "skipped", "failed")
                if key in data
            }
            if prepare_status != 200 or envelope.get("code") != 200 or not data.get("download_url"):
                raise RuntimeError(f"TIP prepare failed: HTTP {prepare_status}, code={envelope.get('code')}")

            download_url = urllib.parse.urljoin(base_url + "/", str(data["download_url"]))
            if origin(download_url) != base_origin:
                raise RuntimeError("TIP returned a cross-origin download URL")
            archive = download_dir / f"{requested_hash}.zip"
            if archive.exists() and not args.overwrite_download:
                row["download_reused"] = True
                row["archive_size"] = archive.stat().st_size
                row["archive_sha256"] = hashes_for_file(archive)["sha256"]
            else:
                status, size, archive_sha256 = download_file(download_url, archive, headers, base_origin, args.timeout)
                row.update({"download_status": status, "archive_size": size, "archive_sha256": archive_sha256})
            row["archive_path"] = str(archive)

            target = sample_dir / requested_hash
            if target.exists():
                files, matches = inspect_payloads(target, requested_hash)
                if not matches:
                    raise RuntimeError("Existing extraction directory does not contain the requested hash")
                row["extraction_reused"] = True
            else:
                members = archive_members(seven_zip, archive, password)
                row["archive_members"] = members
                run_7z(seven_zip, ["t", f"-p{password}", str(archive)])
                temporary = sample_dir / f".{requested_hash}.extracting-{uuid.uuid4().hex}"
                temporary.mkdir(parents=True)
                try:
                    run_7z(seven_zip, ["x", "-y", f"-p{password}", f"-o{temporary}", str(archive)])
                    files, matches = inspect_payloads(temporary, requested_hash)
                    if not matches:
                        failed = sample_dir / f"{requested_hash}.failed-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
                        temporary.replace(failed)
                        row["failed_extraction_path"] = str(failed)
                        raise RuntimeError("Extracted payload hashes do not match the requested hash")
                    temporary.replace(target)
                finally:
                    if temporary.exists() and not any(temporary.iterdir()):
                        temporary.rmdir()

            row["sample_directory"] = str(target)
            row["files"] = files
            row["matches"] = matches
            row["ok"] = True
        except urllib.error.HTTPError as exc:
            row["error"] = f"TIP HTTP {exc.code}"
        except Exception as exc:  # Keep batch processing and preserve a sanitized per-hash failure.
            row["error"] = str(exc)
        results.append(row)

    manifest = {
        "schema_version": 1,
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "case_root": str(case_root),
        "base_url": base_url,
        "prepare_endpoint": "/api/v1/download/zip/prepare",
        "requested_count": len(hashes),
        "succeeded_count": sum(1 for row in results if row["ok"]),
        "results": results,
    }
    write_manifest(manifest_path, manifest)
    summary = {
        "ok": manifest["succeeded_count"] == manifest["requested_count"],
        "requested_count": manifest["requested_count"],
        "succeeded_count": manifest["succeeded_count"],
        "manifest": str(manifest_path),
    }
    print(json.dumps(summary, indent=2))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
