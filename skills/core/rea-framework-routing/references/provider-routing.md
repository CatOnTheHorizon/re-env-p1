# Provider routing reference

| Target or question | Preferred first path | REA role |
| --- | --- | --- |
| Unknown PE/ELF/Mach-O | `die-binary-triage` | Record artifact identity and later compare Evidence |
| Native malware function behavior | `ida-skill` or `ida-mcp-analyze` | Cross-target context, provider-independent inventory, Evidence export |
| .NET / Unity behavior or patch | `dnspy-dotnet-analyze` | Managed inventory and comparison when useful |
| JavaScript / Electron package | REA `analyze_javascript_application` | Primary module graph, IPC, source-map, and feature trace |
| Browser behavior or saved capture | REA browser/capture tools | Primary passive/runtime observation; keep origin and capture boundaries |
| Android APK, firmware, EVM, archive | REA matching provider | Primary inventory and focused references |
| Malware execution or injection | VM dynamic skills | REA may correlate static/runtime observations; never replace isolation |

The table is a routing aid, not permission to execute a target. Check the
active tool catalog and host prerequisites before the selected operation.
