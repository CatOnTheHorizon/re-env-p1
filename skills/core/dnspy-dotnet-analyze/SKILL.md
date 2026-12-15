---
name: dnspy-dotnet-analyze
description: Analyze, decompile, cross-reference, and patch .NET/Unity assemblies through a local dnSpy MCP server, defaulting to http://127.0.0.1:3000/. Use when the agent needs to inspect C#/.NET binaries, dnSpy MCP, dnSpy reverse engineering, Unity Assembly-CSharp analysis, BepInEx/Harmony patch generation, string/member/type searches, IL inspection, or safe assembly patch workflows.
---

# dnSpy .NET Analysis

## Overview

Use the local dnSpy MCP server as the source of truth for .NET metadata, decompiled C#, XRefs, IL, and patch generation. The default endpoint is `http://127.0.0.1:3000/`; it supports MCP Streamable HTTP via `POST /` and legacy SSE via `GET /sse`.

## Quick Start

1. Check the server:

```bash
python <skill>/scripts/dnspy_mcp.py health
python <skill>/scripts/dnspy_mcp.py tools
```

2. Load the target assemblies before analysis:

```bash
python <skill>/scripts/dnspy_mcp.py call open_files "{\"paths\":[\"C:\\path\\to\\Assembly-CSharp.dll\"]}"
```

3. Start with scoped discovery, then decompile only the relevant code:

```bash
python <skill>/scripts/dnspy_mcp.py call list_assemblies "{}"
python <skill>/scripts/dnspy_mcp.py call search_types "{\"query\":\"*Player*\",\"assembly_name\":\"Assembly-CSharp\",\"names_only\":true,\"page_size\":50}"
python <skill>/scripts/dnspy_mcp.py call get_type_info "{\"assembly_name\":\"Assembly-CSharp\",\"type_full_name\":\"Game.PlayerController\",\"compact\":true,\"page_size\":100}"
python <skill>/scripts/dnspy_mcp.py call decompile_method "{\"assembly_name\":\"Assembly-CSharp\",\"type_full_name\":\"Game.PlayerController\",\"method_name\":\"Update\"}"
```

## Workflow

1. Establish context:
   - Use `open_files` for explicit files or a directory such as a Unity `Managed` folder.
   - Use `list_assemblies` and prefer `assembly_name` filters to avoid framework noise.
   - For Unity games, `Assembly-CSharp` is usually the first target; also check `Assembly-CSharp-firstpass`, game-specific DLLs, and mod/plugin assemblies.

2. Search cheaply before decompiling:
   - Type names: `search_types` with `names_only=true`.
   - Member names: `search_members`.
   - Strings: `search_string_literals`, then `decompile_by_token`.
   - Numbers: `search_constants`, scoped to the app assembly.
   - Unity entry points: `find_unity_messages`.
   - Attributes: `find_by_attribute` for markers such as `SerializeField`, `BepInPlugin`, or framework-specific attributes.

3. Inspect code:
   - Use `get_type_info` with `compact=true` before `decompile_type` on large classes.
   - Use `decompile_method` or `decompile_by_token` for focused analysis.
   - Use `find_callees`, `find_callers`, `find_references`, and `find_overrides` for behavior paths.
   - Use `list_string_constants` when a type may hide logic in nested async/iterator/closure classes.

4. Analyze every remote-thread or redirected-thread path completely:
   - Invoke `remote-thread-analysis` when P/Invoke, delegates, reflection, native
     exports, or wrappers reach `OpenProcess`, `VirtualAllocEx`,
     `WriteProcessMemory`, section mapping, protection changes,
     `CreateRemoteThread(Ex)`, `NtCreateThreadEx`, `RtlCreateUserThread`, APC
     delivery, thread-context modification, or process hollowing.
   - Trace from the managed entry point through target selection and handle rights,
     buffer construction/decode/decrypt, allocation/write/map, protection changes,
     thread start address and argument, success/failure cleanup, and subsequent
     behavior. Resolve dynamically loaded method names and native function pointers;
     API or string presence alone is insufficient.
   - Recover the exact written bytes, length, architecture, and hash when possible.
     Decompile the managed start delegate or hand native shellcode/PE bytes to IDA.
     If the start routine exists only in remote runtime memory, require an isolated
     dynamic dump and state the missing evidence rather than stopping at "remote
     thread created."

5. Patch only after understanding the blast radius:
   - Prefer generated Harmony/BepInEx patches (`generate_harmony_patch`, `generate_bepinex_plugin`) when runtime patching is acceptable.
   - For binary edits, read IL with `get_method_il`, make minimal changes with `patch_method_il`, `force_return`, or `nop_method`, verify by decompiling again, then call `save_assembly`.
   - If `output_path` is omitted, `save_assembly` overwrites the original after creating a timestamped `.bak`; prefer an explicit output path for first attempts.
   - Use `revert_method_il` before saving if an in-memory edit was wrong.

## MCP Usage Notes

- The server advertises `dnSpy MCP Server` version `1.0.0` and protocol `2025-06-18`.
- Send `initialize`, then `notifications/initialized`, then tool calls using the returned `Mcp-Session-Id`.
- Use `scripts/dnspy_mcp.py` for manual JSON-RPC calls when no native MCP tool namespace is injected into the session.
- If the server is down, the root page and `/health` will fail; ask the user to reopen the dnSpy MCP service on port 3000.
- If a native MCP namespace is available in the current harness for this server, prefer direct MCP tool calls over the script.

## References

- Read `references/tool-map.md` when choosing exact dnSpy MCP tools and parameters.
- Read `references/workflows.md` for common .NET, Unity, string-driven, XRef, and patching workflows.
- The server exposes BepInEx docs as MCP resources. Read `bepinex://docs/plugin-structure`, `bepinex://docs/harmony-patching`, `bepinex://docs/configuration`, `bepinex://docs/common-scenarios`, `bepinex://docs/il2cpp-guide`, or `bepinex://docs/mono-vs-il2cpp` only when generating or explaining BepInEx/Harmony output.
