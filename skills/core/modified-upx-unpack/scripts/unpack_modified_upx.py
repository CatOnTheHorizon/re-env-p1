#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
离线模拟脱 modified UPX / UPX-like Windows PE 壳。

安全边界：
- 不在宿主系统原生执行样本；
- 只在 Unicorn 中模拟 CPU 指令；
- 对常见解壳 API 做桩函数返回；
- 输出文件仅用于静态分析，不保证可运行。
"""

from __future__ import annotations

import argparse
import json
import math
import struct
from pathlib import Path
from typing import Any

import pefile
from unicorn import Uc, UcError, UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_MODE_32, UC_MODE_64
from unicorn.x86_const import (
    UC_X86_REG_EAX,
    UC_X86_REG_EIP,
    UC_X86_REG_ESP,
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_RAX,
    UC_X86_REG_RBP,
    UC_X86_REG_RBX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDI,
    UC_X86_REG_RDX,
    UC_X86_REG_RIP,
    UC_X86_REG_RSI,
    UC_X86_REG_RSP,
)


PAGE = 0x1000
FAKE_API_BASE_64 = 0x180000000
FAKE_MODULE_BASE_64 = 0x190000000
STACK_BASE_64 = 0x200000000
FAKE_API_BASE_32 = 0x70000000
FAKE_MODULE_BASE_32 = 0x71000000
STACK_BASE_32 = 0x72000000
FAKE_API_SIZE = 0x200000
STACK_SIZE = 0x200000


def align_up(value: int, align: int) -> int:
    return (value + align - 1) & ~(align - 1)


def choose_aux_bases(image_base: int, image_size: int, bits: int) -> tuple[int, int, int]:
    """Choose unmapped auxiliary regions; VMP samples often use non-default ImageBase values."""
    if bits == 64:
        candidates = [(0x300000000, 0x310000000, 0x320000000),
                      (0x500000000, 0x510000000, 0x520000000)]
    else:
        candidates = [(0x70000000, 0x71000000, 0x72000000),
                      (0x50000000, 0x51000000, 0x52000000)]
    image_end = image_base + align_up(image_size, PAGE)
    for api, module, stack in candidates:
        if all(end <= image_base or start >= image_end for start, end in ((api, api + FAKE_API_SIZE),
                                                                           (module, module + 0x400000),
                                                                           (stack, stack + STACK_SIZE))):
            return api, module, stack
    raise RuntimeError("unable to choose non-overlapping Unicorn auxiliary mappings")


def parse_int(value: str | None) -> int | None:
    if value is None:
        return None
    return int(value, 0)


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts if c)


def is_64bit(pe: pefile.PE) -> bool:
    return pe.FILE_HEADER.Machine == 0x8664


def ptr_size(bits: int) -> int:
    return 8 if bits == 64 else 4


def pack_ptr(value: int, bits: int) -> bytes:
    return struct.pack("<Q" if bits == 64 else "<I", value & ((1 << bits) - 1))


def read_ptr(uc: Uc, addr: int, bits: int) -> int:
    return struct.unpack("<Q" if bits == 64 else "<I", uc.mem_read(addr, ptr_size(bits)))[0]


def write_ptr(uc: Uc, addr: int, value: int, bits: int) -> None:
    uc.mem_write(addr, pack_ptr(value, bits))


def read_c_string(uc: Uc, addr: int, wide: bool = False, max_len: int = 4096) -> str:
    if addr < 0x10000:
        return f"#{addr}"
    raw = bytearray()
    step = 2 if wide else 1
    for i in range(0, max_len, step):
        chunk = bytes(uc.mem_read(addr + i, step))
        if wide:
            if chunk == b"\x00\x00":
                break
            raw.extend(chunk)
        else:
            if chunk == b"\x00":
                break
            raw.extend(chunk)
    return raw.decode("utf-16le" if wide else "ascii", "replace")


def section_name(section: pefile.SectionStructure) -> str:
    return section.Name.decode("ascii", "replace").rstrip("\x00")


def section_bounds(pe: pefile.PE, section: pefile.SectionStructure) -> tuple[int, int]:
    base = pe.OPTIONAL_HEADER.ImageBase
    start = base + section.VirtualAddress
    size = max(section.Misc_VirtualSize, section.SizeOfRawData, 1)
    return start, start + align_up(size, PAGE)


def section_for_va(pe: pefile.PE, va: int):
    for section in pe.sections:
        start, end = section_bounds(pe, section)
        if start <= va < end:
            return section
    return None


def page_base(value: int) -> int:
    return value & ~(PAGE - 1)


def va_in_image(image_base: int, image_size: int, va: int) -> bool:
    return image_base <= va < image_base + image_size


def is_executable_section(section: pefile.SectionStructure | None) -> bool:
    return bool(section and (section.Characteristics & 0x20000000))


def map_pe_image(uc: Uc, pe: pefile.PE, data: bytes) -> tuple[int, int]:
    image_base = pe.OPTIONAL_HEADER.ImageBase
    image_size = align_up(pe.OPTIONAL_HEADER.SizeOfImage, PAGE)
    uc.mem_map(image_base, image_size, 7)
    uc.mem_write(image_base, data[: pe.OPTIONAL_HEADER.SizeOfHeaders])

    for section in pe.sections:
        raw = section.get_data()
        if raw:
            uc.mem_write(image_base + section.VirtualAddress, raw)
    return image_base, image_size


def install_import_stubs(uc: Uc, pe: pefile.PE, bits: int, fake_api_base: int) -> tuple[dict[int, str], dict[str, int]]:
    uc.mem_map(fake_api_base, FAKE_API_SIZE, 7)
    api_by_addr: dict[int, str] = {}
    addr_by_api: dict[str, int] = {}

    def alloc_api(name: str) -> int:
        if name in addr_by_api:
            return addr_by_api[name]
        addr = fake_api_base + 0x1000 + len(addr_by_api) * 0x100
        addr_by_api[name] = addr
        api_by_addr[addr] = name
        uc.mem_write(addr, b"\xC3")
        return addr

    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll.decode("ascii", "replace")
        for imp in entry.imports:
            api = imp.name.decode("ascii", "replace") if imp.name else f"ord_{imp.ordinal}"
            write_ptr(uc, imp.address, alloc_api(f"{dll}!{api}"), bits)

    return api_by_addr, addr_by_api


def setup_registers(uc: Uc, bits: int, stack_base: int) -> None:
    uc.mem_map(stack_base, STACK_SIZE, 7)
    stack_top = stack_base + STACK_SIZE - 0x1000
    if bits == 64:
        uc.reg_write(UC_X86_REG_RSP, stack_top)
        for reg in (UC_X86_REG_RBP, UC_X86_REG_RBX, UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9):
            uc.reg_write(reg, 0)
    else:
        uc.reg_write(UC_X86_REG_ESP, stack_top)


def get_pc(uc: Uc, bits: int) -> int:
    return uc.reg_read(UC_X86_REG_RIP if bits == 64 else UC_X86_REG_EIP)


def set_pc(uc: Uc, bits: int, value: int) -> None:
    uc.reg_write(UC_X86_REG_RIP if bits == 64 else UC_X86_REG_EIP, value)


def set_retval(uc: Uc, bits: int, value: int) -> None:
    uc.reg_write(UC_X86_REG_RAX if bits == 64 else UC_X86_REG_EAX, value & ((1 << bits) - 1))


def pop_return(uc: Uc, bits: int) -> int:
    sp_reg = UC_X86_REG_RSP if bits == 64 else UC_X86_REG_ESP
    sp = uc.reg_read(sp_reg)
    ret = read_ptr(uc, sp, bits)
    uc.reg_write(sp_reg, sp + ptr_size(bits))
    return ret


def get_api_args(uc: Uc, bits: int) -> tuple[int, int, int, int]:
    if bits == 64:
        return (
            uc.reg_read(UC_X86_REG_RCX),
            uc.reg_read(UC_X86_REG_RDX),
            uc.reg_read(UC_X86_REG_R8),
            uc.reg_read(UC_X86_REG_R9),
        )
    sp = uc.reg_read(UC_X86_REG_ESP)
    return (
        read_ptr(uc, sp + 4, bits),
        read_ptr(uc, sp + 8, bits),
        read_ptr(uc, sp + 12, bits),
        read_ptr(uc, sp + 16, bits),
    )


def rebuild_pe_from_memory(pe: pefile.PE, image: bytes, out_path: Path, ep_rva: int) -> None:
    file_alignment = pe.OPTIONAL_HEADER.FileAlignment
    size_headers = align_up(pe.OPTIONAL_HEADER.SizeOfHeaders, file_alignment)
    rebuilt = bytearray(image[:size_headers])

    ep_off = pe.OPTIONAL_HEADER.get_field_absolute_offset("AddressOfEntryPoint")
    rebuilt[ep_off : ep_off + 4] = struct.pack("<I", ep_rva & 0xFFFFFFFF)

    section_table = pe.sections[0].get_file_offset()
    raw_ptr = size_headers
    section_blobs: list[bytes] = []
    for idx, section in enumerate(pe.sections):
        virtual_size = max(section.Misc_VirtualSize, section.SizeOfRawData, 1)
        raw_size = align_up(virtual_size, file_alignment)
        blob = image[section.VirtualAddress : section.VirtualAddress + raw_size]
        blob = blob.ljust(raw_size, b"\x00")
        section_blobs.append(blob)

        entry_off = section_table + idx * 40
        rebuilt[entry_off + 16 : entry_off + 20] = struct.pack("<I", raw_size)
        rebuilt[entry_off + 20 : entry_off + 24] = struct.pack("<I", raw_ptr)
        raw_ptr += raw_size

    for blob in section_blobs:
        rebuilt.extend(blob)

    out_path.write_bytes(rebuilt)


def collect_static_summary(pe: pefile.PE) -> dict[str, Any]:
    sections = []
    for section in pe.sections:
        sections.append(
            {
                "name": section_name(section),
                "virtual_address": hex(section.VirtualAddress),
                "virtual_size": hex(section.Misc_VirtualSize),
                "raw_size": hex(section.SizeOfRawData),
                "entropy": round(entropy(section.get_data()), 3),
                "characteristics": hex(section.Characteristics),
            }
        )
    return {
        "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
        "entry_point_rva": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        "entry_point_va": hex(pe.OPTIONAL_HEADER.ImageBase + pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        "machine": hex(pe.FILE_HEADER.Machine),
        "sections": sections,
    }


def print_summary(log: dict[str, Any]) -> None:
    outputs = log["outputs"]
    lines = [
        "[modified-upx-unpack] 脱壳模拟完成",
        f"样本: {log['sample']}",
        f"停止原因: {log['stopped_reason']}",
        f"自动命中类型: {log.get('auto_oep_kind')}",
        f"OEP VA/RVA: {log['chosen_oep_va']} / {log['chosen_oep_rva']}",
        f"最终 PC: {log['final_pc']}",
        f"模拟指令数: {log['instruction_count']}",
        f"API 桩调用数: {log['api_call_count']}",
        f"写入镜像页数: {log.get('written_image_page_count')}",
        f"内存镜像: {outputs['unpacked_image']}",
        f"重建 PE: {outputs['rebuilt_pe']}",
        f"完整日志: {outputs['log']}",
    ]
    print("\n".join(lines))


def main() -> int:
    parser = argparse.ArgumentParser(description="离线模拟脱 modified UPX / UPX-like PE 壳")
    parser.add_argument("sample", help="待脱壳 PE 样本")
    parser.add_argument("-o", "--out-dir", default="unpack_out", help="输出目录")
    parser.add_argument("--stop-rva", help="手动指定停止 RVA，例如 0x10B0BC")
    parser.add_argument("--stop-va", help="手动指定停止 VA，例如 0x14010B0BC")
    parser.add_argument("--min-instructions", type=int, default=10_000, help="自动 OEP 判断前最少执行指令数")
    parser.add_argument("--max-instructions", type=int, default=100_000_000, help="最大模拟指令数")
    parser.add_argument("--no-auto-stop", action="store_true", help="关闭自动 OEP 停止，只使用 stop-rva/stop-va/max-instructions")
    parser.add_argument("--verbose-json", action="store_true", help="在终端打印完整 JSON 日志；默认只打印摘要")
    args = parser.parse_args()

    sample = Path(args.sample).resolve()
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    data = sample.read_bytes()
    pe = pefile.PE(data=data, fast_load=False)
    bits = 64 if is_64bit(pe) else 32
    mode = UC_MODE_64 if bits == 64 else UC_MODE_32
    image_base = pe.OPTIONAL_HEADER.ImageBase
    image_size = pe.OPTIONAL_HEADER.SizeOfImage
    fake_api_base, fake_module_base, stack_base = choose_aux_bases(image_base, image_size, bits)
    entry_va = image_base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
    stop_va = parse_int(args.stop_va)
    stop_rva = parse_int(args.stop_rva)
    if stop_va is None and stop_rva is not None:
        stop_va = image_base + stop_rva

    uc = Uc(UC_ARCH_X86, mode)
    image_base, image_size = map_pe_image(uc, pe, data)
    api_by_addr, _addr_by_api = install_import_stubs(uc, pe, bits, fake_api_base)
    setup_registers(uc, bits, stack_base)

    entry_section = section_for_va(pe, entry_va)
    entry_section_name = section_name(entry_section) if entry_section else "unknown"
    state: dict[str, Any] = {
        "instruction_count": 0,
        "stopped_reason": "",
        "stop_va": stop_va,
        "api_calls": [],
        "resolved_apis": {},
        "next_dynamic_api": fake_api_base + 0x40000,
        "auto_oep_va": None,
        "auto_oep_kind": None,
        "last_pc": None,
        "written_image_pages": set(),
        "written_image_ranges": [],
    }

    def fake_dynamic_api(name: str) -> int:
        if name in state["resolved_apis"]:
            return state["resolved_apis"][name]
        addr = state["next_dynamic_api"]
        state["next_dynamic_api"] += 0x100
        state["resolved_apis"][name] = addr
        api_by_addr[addr] = f"dynamic!{name}"
        uc.mem_write(addr, b"\xC3")
        return addr

    def hook_code(uc: Uc, address: int, size: int, _user_data) -> None:
        state["instruction_count"] += 1

        if address in api_by_addr:
            name = api_by_addr[address]
            a1, a2, a3, a4 = get_api_args(uc, bits)
            ret = pop_return(uc, bits)
            low = name.lower()
            result = 1
            detail: dict[str, Any] = {}

            if low.endswith("!loadlibrarya") or low.endswith("!loadlibraryw"):
                wide = low.endswith("!loadlibraryw")
                dll = read_c_string(uc, a1, wide=wide)
                result = fake_module_base + (abs(hash(dll.lower())) & 0xFFFFF)
                detail["dll"] = dll
            elif low.endswith("!getmodulehandlea") or low.endswith("!getmodulehandlew"):
                result = image_base
            elif low.endswith("!getprocaddress"):
                proc = read_c_string(uc, a2) if a2 >= 0x10000 else f"ord_{a2}"
                result = fake_dynamic_api(proc)
                detail["proc"] = proc
            elif low.endswith("!virtualprotect"):
                if a4:
                    uc.mem_write(a4, struct.pack("<I", 0x40))
                result = 1
                detail.update({"addr": hex(a1), "size": hex(a2), "new_protect": hex(a3)})
            elif low.endswith("!virtualalloc"):
                alloc_base = fake_module_base + 0x200000 + len(state["api_calls"]) * 0x20000
                uc.mem_map(alloc_base, align_up(max(a2, PAGE), PAGE), 7)
                result = alloc_base
                detail.update({"size": hex(a2), "protect": hex(a4)})
            elif low.endswith("!virtualfree"):
                result = 1
            elif low.endswith("!exitprocess"):
                state["stopped_reason"] = "ExitProcess_called"
                uc.emu_stop()
                return

            state["api_calls"].append(
                {"api": name, "address": hex(address), "arg1": hex(a1), "arg2": hex(a2), "arg3": hex(a3), "arg4": hex(a4), **detail}
            )
            set_retval(uc, bits, result)
            set_pc(uc, bits, ret)
            state["last_pc"] = ret
            return

        if stop_va is not None and address == stop_va:
            state["stopped_reason"] = f"manual_stop_{hex(address)}"
            uc.emu_stop()
            return

        previous_pc = state["last_pc"]
        state["last_pc"] = address

        if args.no_auto_stop or state["instruction_count"] < args.min_instructions:
            return

        current_section = section_for_va(pe, address)
        current_page = page_base(address)
        previous_section = section_for_va(pe, previous_pc) if isinstance(previous_pc, int) else None
        entered_written_page = (
            va_in_image(image_base, image_size, address)
            and current_page in state["written_image_pages"]
            and current_section is not None
            and previous_section is not current_section
        )
        if entered_written_page:
            state["auto_oep_va"] = address
            state["auto_oep_kind"] = "written_image_page"
            state["stopped_reason"] = f"auto_written_page_oep_{hex(address)}"
            uc.emu_stop()
            return

        if (
            current_section
            and entry_section
            and current_section is not entry_section
            and is_executable_section(current_section)
        ):
            state["auto_oep_va"] = address
            state["auto_oep_kind"] = "cross_section"
            state["stopped_reason"] = f"auto_cross_section_oep_{hex(address)}"
            uc.emu_stop()

    def hook_mem_write(uc: Uc, _access: int, address: int, size: int, _value: int, _user_data) -> None:
        start = max(address, image_base)
        end = min(address + size, image_base + image_size)
        if start >= end:
            return

        page = page_base(start)
        while page < end:
            state["written_image_pages"].add(page)
            page += PAGE

        if len(state["written_image_ranges"]) < 2000:
            state["written_image_ranges"].append(
                {
                    "address": hex(address),
                    "size": hex(size),
                    "section": section_name(section_for_va(pe, address)) if section_for_va(pe, address) else None,
                }
            )

    uc.hook_add(UC_HOOK_CODE, hook_code)
    uc.hook_add(UC_HOOK_MEM_WRITE, hook_mem_write)

    error = None
    try:
        uc.emu_start(entry_va, 0, count=args.max_instructions)
    except UcError as exc:
        error = repr(exc)
        if not state["stopped_reason"]:
            state["stopped_reason"] = f"unicorn_error_{exc}"

    final_pc = get_pc(uc, bits)
    if not state["stopped_reason"]:
        state["stopped_reason"] = f"max_or_zero_stop_{hex(final_pc)}"

    chosen_oep_va = stop_va or state["auto_oep_va"] or final_pc
    chosen_oep_rva = chosen_oep_va - image_base if image_base <= chosen_oep_va < image_base + image_size else pe.OPTIONAL_HEADER.AddressOfEntryPoint

    image = bytes(uc.mem_read(image_base, image_size))
    base_name = sample.stem
    image_path = out_dir / f"{base_name}.unpacked_image.bin"
    rebuild_path = out_dir / f"{base_name}.unpacked_rebuild.exe"
    log_path = out_dir / f"{base_name}.unpack_log.json"

    image_path.write_bytes(image)
    rebuild_pe_from_memory(pe, image, rebuild_path, chosen_oep_rva)

    log = {
        "sample": str(sample),
        "bits": bits,
        "static_summary": collect_static_summary(pe),
        "entry_section": entry_section_name,
        "manual_stop_va": hex(stop_va) if stop_va is not None else None,
        "stopped_reason": state["stopped_reason"],
        "final_pc": hex(final_pc),
        "chosen_oep_va": hex(chosen_oep_va),
        "chosen_oep_rva": hex(chosen_oep_rva),
        "auto_oep_kind": state["auto_oep_kind"],
        "instruction_count": state["instruction_count"],
        "error": error,
        "api_call_count": len(state["api_calls"]),
        "api_calls": state["api_calls"][:2000],
        "resolved_dynamic_apis": {k: hex(v) for k, v in state["resolved_apis"].items()},
        "written_image_page_count": len(state["written_image_pages"]),
        "written_image_pages_sample": [hex(v) for v in sorted(state["written_image_pages"])[:200]],
        "written_image_ranges_sample": state["written_image_ranges"][:200],
        "outputs": {
            "unpacked_image": str(image_path),
            "rebuilt_pe": str(rebuild_path),
            "log": str(log_path),
        },
    }
    log_path.write_text(json.dumps(log, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.verbose_json:
        print(json.dumps(log, ensure_ascii=False, indent=2))
    else:
        print_summary(log)

    ok = (
        state["stopped_reason"].startswith("manual_stop_")
        or state["stopped_reason"].startswith("auto_cross_section_oep_")
        or state["stopped_reason"].startswith("auto_written_page_oep_")
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
