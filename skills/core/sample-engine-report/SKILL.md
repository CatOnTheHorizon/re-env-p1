---
name: sample-engine-report
description: Use when processing malware sample batch folders that contain a sample directory or zip plus engine scan logs, and the user needs Excel reports for sample metadata, VirusTotal/vtsc detections, missing imported modules, and per-engine detection summaries. Trigger for requests mentioning sample batches, engine detection logs, VT/vtsc report aggregation, 样本基础信息, 样本检出情况, or paths like E:\virus\case\YYYYMM\...
---

# Sample Engine Report

## Purpose

Generate repeatable Excel reports for a malware sample batch directory:

- `result\样本基础信息.xlsx`
- `result\样本检出情况_<timestamp>.xlsx`

Use the bundled script whenever possible instead of reimplementing the parser.

## Workflow

1. Inspect the batch root with `Get-ChildItem`.
2. Run:

```powershell
python "$env:USERPROFILE\.dsh\skills\sample-engine-report\scripts\sample_engine_report.py" "<batch_root>"
```

3. Verify the output workbooks with `openpyxl`:
   - Basic workbook should have columns: `样本名, sha1, sha256, 样本后缀, 文件大小, VT报毒, 备注`.
   - Detection workbook should include `总表` and one sheet per detected engine/log directory.
   - Row count should match sample file count.
4. Report the generated file paths and a short count summary to the user.

## Directory Heuristics

The script auto-detects:

- Sample directory: directory matching a root zip stem, otherwise `*_finish`, otherwise the only remaining non-result directory.
- Log directory: `*logs`, otherwise the only remaining non-sample directory.
- Engine logs: child directories under the log directory; if no child directories exist, the log directory itself is treated as one engine.

Manual overrides:

```powershell
python "$env:USERPROFILE\.dsh\skills\sample-engine-report\scripts\sample_engine_report.py" "<batch_root>" --samples "<sample_dir>" --logs "<logs_dir>"
```

## External Tools

- `vtsc`: run by the script as `vtsc . -p` from the sample directory. Output like `sample:21/76:` fills `VT报毒`.
- `es.exe`: used as a filename-exact fallback when checking imported PE modules. The script compares `Path(result).name.lower()` to the imported module name, so substring hits do not count.

## Notes

- The basic workbook is refreshed on each run because VT and local environment checks can change.
- Detection workbooks are timestamped so repeated runs keep prior versions.
- If `vtsc` or `es.exe` is unavailable, the script still produces reports; VT may be blank and module checking falls back to local known paths.
