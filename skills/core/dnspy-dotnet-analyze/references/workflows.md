# dnSpy .NET Analysis Workflows

## General .NET triage

1. `open_files` the target `.dll` or `.exe` plus nearby dependencies when needed.
2. `list_assemblies` and identify the app-owned assembly.
3. Use `search_types`, `search_members`, `search_string_literals`, and `search_constants` to locate likely code.
4. Use `get_type_info compact=true` before decompiling large types.
5. Use `decompile_method` or `decompile_by_token` for focused reading.
6. Use `find_callers` and `find_callees` to build the execution path.

## Unity Mono game analysis

1. Load the `*_Data/Managed` directory with `open_files` and `pattern=*.dll`; use `recursive=false` unless needed.
2. Start with `Assembly-CSharp`, then check `Assembly-CSharp-firstpass` and game-named assemblies.
3. Use `list_types` with `base_type=MonoBehaviour` or `base_type=ScriptableObject` to find game components.
4. Use `find_unity_messages` to find reflection-invoked entry points that ordinary call XRefs will miss.
5. Search strings for scene names, PlayerPrefs keys, save keys, UI labels, analytics events, and command names.
6. Decompile specific methods, then use `find_callees` and `find_callers` to verify behavior.

## String-driven behavior

1. Run `search_string_literals` with a distinctive substring.
2. For each result, use `decompile_by_token` on the returned method token.
3. If the string is in a compiler-generated nested type, inspect the declaring outer type and `list_string_constants`.
4. Use `find_references` with `target_kind=string` when you need all IL sites for one string query.

## Patching decision path

1. Prefer runtime patching when possible:
   - Use `generate_harmony_patch` for one method.
   - Use `generate_bepinex_plugin` for a plugin scaffold.
   - Read BepInEx MCP docs resources when writing install or plugin structure guidance.
2. Use binary IL patching only for direct assembly modification:
   - `get_method_il` first.
   - Use `force_return` or `nop_method` for simple return/body changes.
   - Use `patch_method_il` for precise instruction edits.
   - Decompile again to verify the body.
   - Save to an explicit `output_path` on the first attempt.
3. If verification fails before saving, use `revert_method_il`.

## Reporting findings

Include:

- Target assembly, type, method, and MDToken when available.
- Why each method is relevant: caller, callee, string hit, attribute, Unity message, or override relationship.
- Decompiled behavior summary in plain language.
- Patch recommendations separated from factual analysis.
- Risks: overloaded methods, compiler-generated state machines, missing dependencies, reflection, or Unity lifecycle methods.
