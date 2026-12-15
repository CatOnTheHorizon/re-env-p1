"""Read-only evidence helpers shared by the IRCollection analyzers."""

import datetime as dt
import hashlib
import json
import os
import stat
from pathlib import Path


UTC = dt.timezone.utc


def evidence_root(path):
    path = Path(path).resolve()
    for candidate in [path, *path.parents]:
        if candidate.is_dir() and (candidate / "case_info.json").is_file():
            return candidate
    return path if path.is_dir() else path.parent


def output_dir(destination, sources):
    destination = Path(destination).resolve()
    for source in sources:
        root = evidence_root(source)
        if destination == root or root in destination.parents:
            raise ValueError(f"Output must be outside evidence: {root}")
    destination.mkdir(parents=True, exist_ok=True)
    return destination


def open_new(path):
    return Path(path).open("x", encoding="utf-8", newline="\n")


def write_json(path, payload):
    with open_new(path) as stream:
        json.dump(payload, stream, ensure_ascii=False, indent=2)
        stream.write("\n")


def emit_jsonl(stream, payload):
    stream.write(json.dumps(payload, ensure_ascii=False) + "\n")


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def walk_files(root, errors):
    root = Path(root).resolve()
    if root.is_file():
        yield root
        return

    def onerror(error):
        errors.append({"path": error.filename, "error": str(error)})

    for parent, directories, names in os.walk(root, onerror=onerror, followlinks=False):
        for name in directories[:]:
            path = Path(parent) / name
            try:
                flags = getattr(path.lstat(), "st_file_attributes", 0)
                if path.is_symlink() or flags & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    directories.remove(name)
                    errors.append({"path": str(path), "error": "Reparse directory skipped"})
            except OSError as error:
                directories.remove(name)
                onerror(error)
        for name in sorted(names):
            path = Path(parent) / name
            try:
                flags = getattr(path.lstat(), "st_file_attributes", 0)
                if path.is_symlink() or flags & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    errors.append({"path": str(path), "error": "Reparse file skipped"})
                    continue
                yield path
            except OSError as error:
                onerror(error)


def iso_utc(value):
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def explicit_datetime(value):
    if value is None:
        return None
    result = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError(f"Timestamp requires an explicit offset or Z: {value}")
    return result


def filetime(value):
    if not value:
        return None
    return iso_utc(dt.datetime(1601, 1, 1, tzinfo=UTC) + dt.timedelta(microseconds=value // 10))


def matches_terms(text, terms):
    return [term for term in terms if term.casefold() in text.casefold()]


def searchable(value):
    """Search decoded values, not JSON-escaped representations of Windows paths."""
    if isinstance(value, dict):
        return "\n".join(str(key) + "\n" + searchable(item) for key, item in value.items())
    if isinstance(value, (list, tuple)):
        return "\n".join(searchable(item) for item in value)
    return str(value)


def clip(text, maximum=500):
    text = str(text)
    return text if len(text) <= maximum else text[:maximum] + "...[truncated]"
