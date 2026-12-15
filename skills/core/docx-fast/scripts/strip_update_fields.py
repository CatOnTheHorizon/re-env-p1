#!/usr/bin/env python3
"""Remove <w:updateFields> from a DOCX so Word/WPS does not prompt to update
fields on first open. Cached TOC page numbers (already refreshed by Word COM
during rendering) are preserved.

Usage: python strip_update_fields.py report.docx [more.docx ...]
"""
import os
import re
import sys
import zipfile


def strip(path: str) -> bool:
    tmp = path + ".tmp"
    removed = 0
    with zipfile.ZipFile(path, "r") as zin, zipfile.ZipFile(
        tmp, "w", zipfile.ZIP_DEFLATED
    ) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "word/settings.xml":
                text = data.decode("utf-8")
                text, removed = re.subn(r"<w:updateFields[^>]*/>", "", text)
                data = text.encode("utf-8")
            zout.writestr(item, data)
    os.replace(tmp, path)
    return bool(removed)


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__.strip())
        return 2
    for path in sys.argv[1:]:
        if not os.path.isfile(path):
            print(f"[skip] not found: {path}")
            continue
        print(f"[{'ok' if strip(path) else 'no-op'}] {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
