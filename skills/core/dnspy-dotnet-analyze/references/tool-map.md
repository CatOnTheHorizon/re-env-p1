# dnSpy MCP Tool Map

Use this map to choose the smallest tool that answers the question.

## Loading and inventory

- `open_files`: Load files or directories. Directory entries accept `pattern` and `recursive`.
- `list_assemblies`: List loaded assemblies; use `name_filter` for Unity projects.
- `get_assembly_info`: Assembly metadata and namespaces, paginated.
- `list_types`: Types in an assembly or namespace. Use `names_only`, `base_type`, `include_nested`, and `page_size`.
- `get_type_info`: Fields, properties, and paginated methods for a type. Use `compact=true` and `members_filter` on large types.

## Search

- `search_types`: Type name search across all loaded assemblies or one assembly.
- `search_members`: Method, field, property, or event name search; returns declaring type and MDToken.
- `search_string_literals`: Find methods containing matching `ldstr` literals.
- `list_string_constants`: List strings used by a type or method.
- `search_constants`: Find numeric constants in IL; always scope common values by `assembly_name`.
- `find_by_attribute`: Locate attributed types or members.
- `get_type_fields`: Field search on one type.
- `get_type_property`: Property detail on one type.
- `find_path_to_type`: Field/property chains between two types.

## Decompile and inspect

- `decompile_method`: Focused C# for one method; use `parameter_types` or `method_token` for overloads.
- `decompile_type`: Whole-type C#; avoid for huge classes until `get_type_info` narrows the target.
- `decompile_by_token`: Decompile by MDToken, ideal after search or XRef results.
- `list_methods`: Method list with MDToken and parameter types.
- `get_method_il`: IL body with locals, operands, exception handlers, and flags.

## Cross-references

- `find_callers`: Methods that call a target method.
- `find_callees`: Methods, fields, and types used by one method.
- `find_references`: Generic references to a method, field, type, or string.
- `find_overrides`: Virtual/interface override relationships.

## Unity and modding

- `find_unity_messages`: Unity lifecycle/message methods such as `Awake`, `Start`, `Update`, and collision handlers.
- `generate_harmony_patch`: Compile-ready HarmonyX patch for one real method signature.
- `generate_bepinex_plugin`: BepInEx plugin scaffold with Harmony patch classes.

## In-memory IL patching and saving

- `patch_method_il`: Ordered IL edits to a method body. Call `get_method_il` first.
- `force_return`: Replace a method body with a constant/default return.
- `nop_method`: Neutralize a method.
- `revert_method_il`: Restore the first snapshotted method body before save.
- `save_assembly`: Persist modified assembly, optionally to `output_path`.
