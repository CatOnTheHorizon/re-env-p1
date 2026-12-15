---
name: ida-mcp-analyze
description: Connect to a running IDA Pro MCP server and analyze the currently loaded binary. Use when the user asks for idamcp, IDA MCP, ida-pro-mcp, localhost:13337, "use IDA to analyze this sample", malware triage of the IDB currently open in IDA, or reverse engineering via IDA's MCP HTTP endpoint. Requires the IDA GUI already running with the sample loaded; for headless batch analysis use ida-skill; for screenshots use ida-window-screenshot.
---

# IDA MCP Analyze

## Quick Start

Assume the IDA plugin endpoint is `http://localhost:13337/mcp` unless the user gives another URL. The root path commonly returns `501`; use `POST /mcp`.

Use the bundled helper script when possible:

```powershell
powershell -ExecutionPolicy Bypass -File <HOME>\.dsh\skills\ida-mcp-analyze\scripts\Invoke-IdaMcp.ps1 -Tool get_metadata
powershell -ExecutionPolicy Bypass -File <HOME>\.dsh\skills\ida-mcp-analyze\scripts\Invoke-IdaMcp.ps1 -Tool list_imports -ArgumentsJson '{"offset":0,"count":0}'
```

If not using the helper, call JSON-RPC directly:

```powershell
$body = @{jsonrpc='2.0'; id=1; method='tools/call'; params=@{name='get_metadata'; arguments=@{}}} | ConvertTo-Json -Depth 20
(Invoke-WebRequest -UseBasicParsing -Method Post -Uri http://localhost:13337/mcp -ContentType 'application/json' -Body $body -TimeoutSec 60).Content
```

## Workflow

1. Verify connectivity with `initialize` or `get_metadata`. If root returns `501`, continue with `/mcp`.
2. List available tools with `tools/list` if tool availability is unknown.
3. Collect triage data:
   - `get_metadata`
   - `get_entry_points`
   - `list_imports` with `{"offset":0,"count":0}`
   - `list_strings_filter` for suspicious terms such as `http`, `https`, `.dll`, `.exe`, `cmd`, `powershell`, `Software`, `Run`, `AppData`, `Temp`, `ProgramData`, `User-Agent`, `POST`, `GET`
   - `list_functions` with a broad first page, usually `{"offset":0,"count":200}`
4. Inspect behavior:
   - Use `get_xrefs_to` on suspicious imports, especially `VirtualProtect`, `VirtualQuery`, `LoadLibraryA`, `GetProcAddress`, `CreateFileA`, `ReadFile`, `WriteFile`, `WinExec`, `CreateProcess`, registry APIs, service APIs, socket/WinINet/WinHTTP APIs.
   - Decompile `DllEntryPoint`, TLS callbacks, exported functions, suspicious xref callers, and high-entropy/custom-section functions.
5. Analyze remote-thread paths as a mandatory branch:
   - Invoke `remote-thread-analysis` for direct, dynamically resolved, wrapped, or
     syscall-level remote-thread, APC, context-hijack, hollowing, or remote-section
     behavior.
   - Start from OEP/TLS/export and prove the reachable chain through target-process
     selection, handle rights, allocation/map, payload decode/write, protection
     change, thread start/argument, start routine and reachable callees, then
     success/failure cleanup. Recover API arguments, addresses, sizes, byte
     provenance, and branch conditions at each call site; strings or imports alone
     are not confirmation.
   - Reconstruct and hash embedded/generated payload bytes when possible. Analyze
     the recovered start routine in IDA. If its bytes exist only at runtime, state
     the exact dump/base/size/protection evidence needed and route to an authorized
     isolated dynamic-analysis Skill.
6. If the file path is available, supplement IDA findings with local PE parsing for sections, entropy, timestamps, imports, and overlays. Do not execute the sample unless the user explicitly asks for dynamic analysis.
7. Report malware judgment with confidence, evidence, IOCs, and uncertainty. Distinguish "confirmed behavior" from "inferred from obfuscation or API patterns."

## Malware Triage Heuristics

Treat these as strong suspicious signals when seen together:

- TLS callbacks that do real work before the normal entry point.
- Randomized export names, fake-looking exports, or exports that jump into invalid/unmapped-looking addresses.
- Small import table combined with `LoadLibraryA`, `GetProcAddress`, `VirtualProtect`, or `VirtualQuery`.
- High-entropy executable sections, custom section names, zero timestamps, or very large low-entropy padding sections.
- Runtime memory permission changes, unpacking/decryption loops, control-flow flattening, anti-disassembly, or IDA decompiler warnings like positive stack pointer and many `JUMPOUT`s.
- Hidden or encrypted strings, especially when networking, persistence, process injection, credential access, or capture-related names are implied elsewhere.

## Output Expectations

For malware analysis, include:

- Verdict: benign/suspicious/malicious with confidence.
- Sample identity: path, module, hashes, architecture, entry point.
- Key evidence: imports, strings, TLS, exports, sections, decompiled behavior.
- IOCs: hashes, paths, URLs/domains/IPs, mutexes, registry keys, filenames if found.
- Gaps: what static analysis could not prove and what dynamic checks would confirm.
- For every remote-thread claim: source and target identity, handle path, remote
  base/size/protection, payload provenance, start address/argument, start-routine
  analysis, correlated effects, cleanup, and specifically missing runtime evidence.
