# Modified UPX / UPX-like Unpacking Reference

## Indicators

Common indicators:

- Section names: `UPX0`, `UPX1`, `.rsrc`, or suspicious variants.
- `UPX0` has virtual size but raw size is zero.
- Loader section has entropy near 7.5-8.0.
- Standard `upx -d` fails with missing or invalid UPX metadata.
- Entry point is inside the packed/high-entropy section.

## Emulation Strategy

The bundled script maps the PE image into Unicorn, patches the import table to fake API stubs, creates a stack, and starts at the PE entry point.

Default auto-stop:

- Record the entry section.
- Wait until a minimum instruction count has passed.
- Track CPU writes into the mapped PE image.
- Prefer stopping when RIP/EIP transfers into a page that was written by the unpacker. This catches common UPX-like behavior where `UPX0` has raw size 0 and is reconstructed at runtime.
- Fall back to stopping when RIP/EIP moves from the entry section into another executable section inside the image.
- Check `auto_oep_kind`, `written_image_page_count`, and `written_image_ranges_sample` in the JSON log to explain why the candidate was selected.

Manual stop:

- Use `--stop-rva` or `--stop-va` only when auto-stop misses the OEP, stops too early, or IDA/manual analysis already found the OEP.
- This is more reliable for custom stubs that bounce through helper thunks before the real OEP.

## Common API Stubs

The script handles common unpacking APIs:

- `LoadLibraryA/W`
- `GetProcAddress`
- `VirtualProtect`
- `VirtualAlloc`
- `VirtualFree`
- `GetModuleHandleA/W`
- `ExitProcess`

Most other APIs return a simple success value. Add sample-specific behavior only when emulation reaches a blocker.

## Validation Checklist

After dumping:

1. Compare strings before/after.
2. Check whether the rebuilt entry point is plausible.
3. Load rebuilt PE into IDA and run auto-analysis.
4. Confirm whether imports are still fake/stubbed.
5. Do not claim the rebuilt PE is runnable unless it was rebuilt with correct imports and tested in an isolated lab.

## Chinese Report Phrasing

Recommended wording:

> 样本使用 UPX-like/魔改 UPX 壳，标准 `upx -d` 无法直接处理。本次采用 Unicorn 离线 CPU 模拟方式执行壳解压逻辑，并对 `LoadLibrary/GetProcAddress/VirtualProtect` 等 API 做桩函数返回，未在宿主系统原生执行样本。到达疑似 OEP 后 dump 内存镜像并重建分析用 PE。重建文件仅用于静态分析，不建议执行。
