---
name: die-binary-triage
description: Identify malware and other binary file formats, architectures, managed-code status, compiler or packer indicators with the user's fixed Detect It Easy CLI before selecting a specialized analyzer. Use for binary triage, sample intake, unpacked or recovered files, misleading extensions, and work-order attachments containing executable objects. 触发词：判型、DIE 查一下、这是什么文件、样本判别。
---

# DIE Binary Triage

Use this exact CLI executable:

```text
tools\die_win64_portable_3.10_x64\diec.exe
```

For an ordinary scan, run the fixed command directly:

```powershell
& 'tools\die_win64_portable_3.10_x64\diec.exe' '<absolute-target-path>'
```

## Required behavior

1. Run DIE CLI first on every candidate binary, unpacked member, decrypted or recovered output before routing it to a specialized analyzer.
2. Record the target path or evidence identifier plus DIE's reported format, architecture, managed-code status, compiler or linker indicators, and packer or protector findings.
3. Use header-aware structural parsing as the second method when confirmation is needed. Treat extension names and generic `file` output as non-authoritative.
4. Start `dnspy-dotnet-analyze` only when DIE identifies CLR/.NET/managed code, or when the user explicitly requests dnSpy for an already confirmed managed target.
5. Preserve the original file and do not execute the sample as part of type identification.
6. Treat remote-thread and injection indicators as routing signals only. Imports,
   strings, API hashes, or packer metadata for `CreateRemoteThread`,
   `NtCreateThreadEx`, APC delivery, thread-context changes, hollowing, or remote
   section mapping do not confirm execution. Route managed code to
   `dnspy-dotnet-analyze`, native code to `ida-mcp-analyze` or `ida-skill`, and
   packed code through the applicable unpacker before repeating the check. Use
   `remote-thread-analysis` to define the required evidence; use an authorized
   isolated dynamic-analysis Skill when the start address exists only at runtime.

## Fixed-tool rule

- Do not run `--help`, `-h`, `--version`, or rediscover the executable before routine scans.
- Do not substitute another DIE installation while the fixed executable exists and works.
- Do not start the GUI `die.exe` for routine triage.
- Only investigate syntax or an alternate installation after the fixed executable is missing or a normal scan fails. Report that failure explicitly before changing tools.
- If DIE is unavailable, use header-aware parsing as the fallback and state the reduced confidence. Do not silently promote generic `file` output to the primary verdict.
