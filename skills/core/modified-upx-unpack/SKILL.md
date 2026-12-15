---
name: modified-upx-unpack
description: Safely triage and unpack modified UPX or UPX-like Windows PE malware using static PE inspection plus Unicorn CPU emulation. Use when the agent is asked to analyze, unpack, dump, rebuild, or create tooling for packed PE samples with UPX0/UPX1 sections, broken UPX headers, high-entropy loader sections, custom UPX, 魔改UPX, or samples where standard `upx -d` fails. Do not use for VMProtect, Themida, Enigma, or other unrelated protectors.
---

# Modified UPX Unpack

## Overview

Use this skill for modified UPX/UPX-like PE unpacking without natively executing malware. Prefer static inspection first, then emulate the unpacking stub with `scripts/unpack_modified_upx.py`, dump the unpacked image, rebuild an analysis PE, and verify the result with strings/PE metadata/IDA.

VMProtect 3.x is a separate workflow. Route it to `vmp-lazy-unpack`; this skill's UPX section heuristics, unpacking stub assumptions, and rebuilt-image logic do not model VMProtect's virtualized loader or dynamic import resolver.

## Workflow

1. Copy the suspect sample into a working analysis directory if needed.
2. Run quick static triage:
   - Check PE architecture, entry point, section names, section entropy, import table.
   - Treat `UPX0` raw size 0 + high-entropy `UPX1`, missing `UPX!`, or failed `upx -d` as modified-UPX indicators.
3. Run the bundled emulator without a manual OEP first:
   ```powershell
   python <HOME>\.dsh\skills\modified-upx-unpack\scripts\unpack_modified_upx.py sample.exe -o .\unpack_out
   ```
   The default auto-stop watches for unpacker writes into the PE image, then stops when execution transfers into a written image page. It also keeps the older cross-section OEP heuristic as a fallback.
4. If auto-stop misses the OEP or stops too early, rerun with a manual stop:
   ```powershell
   python <HOME>\.dsh\skills\modified-upx-unpack\scripts\unpack_modified_upx.py sample.exe -o .\unpack_out --stop-rva 0x10B0BC
   ```
5. Validate the rebuilt file:
   - Check that strings and RTTI/API references are richer than the packed file.
   - Check that entry point is inside the unpacked code section.
   - Load the rebuilt file into IDA for function-level analysis.
6. After unpacking, explicitly inspect the reachable execution flow for direct,
   dynamically resolved, wrapped, or syscall-level remote-thread creation, APC,
   thread-context hijacking, hollowing, and remote section mapping. If found or
   suspected, invoke `remote-thread-analysis` and hand the rebuilt image plus any
   reconstructed payload bytes to `ida-mcp-analyze` or `ida-skill`. The unpacker
   trace, API stub name, import, or string alone does not confirm injection; when
   the start routine exists only at runtime, route to an authorized isolated
   dynamic-analysis Skill and specify the required dump metadata.

## Safety Rules

- Do not run the malware natively on the host.
- Do not call sample code through Windows process creation, debugging, or DLL loading unless the user explicitly requests a controlled dynamic run.
- The bundled script uses Unicorn emulation and fake API stubs. It is intended for static/offline analysis output, not for producing a production-runnable executable.
- Treat rebuilt PE files as analysis artifacts. Do not execute them.

## Tool Notes

- Script: `scripts/unpack_modified_upx.py`
- Main outputs:
  - `<sample>.unpacked_image.bin`: memory image at stop point
  - `<sample>.unpacked_rebuild.exe`: rebuilt analysis PE
  - `<sample>.unpack_log.json`: emulation trace, API stub summary, auto-OEP reason, and written image page sample
- Read `references/workflow.md` when the sample needs manual OEP selection, import-stub tuning, or report wording.

## Reporting

In user-facing Chinese reports, clearly separate:

- packed-file indicators
- unpacking method and safety boundary
- OEP/stop point
- rebuilt artifact path
- post-unpack capability findings
- residual limits, such as unresolved IAT or non-runnable rebuilt PE
- remote-thread chain and start-routine findings, or the exact dynamic evidence
  still required; never report only an injection API name or `T1055`
