#!/usr/bin/env python3
"""string_xrefs.py — 暴力 rip-relative / 绝对地址交叉引用扫描（不受指令边界影响）。

用法: python string_xrefs.py <file> <probe1> [probe2 ...]
方法：
  1) 定位探针字符串 → 节区 + VA 区间
  2) 对 .text 每个字节偏移，将其后 4 字节视为有符号 rel32，计算 t=insn_tail_va+disp，
     落入任一探针区间则记为候选引用（超集，含少量误报，需结合上下文研判）
  3) 同时扫 imm64 == VA 的绝对引用
"""
import sys, struct, pefile

def main():
    path, probes = sys.argv[1], sys.argv[2:]
    data = open(path, "rb").read()
    pe = pefile.PE(data=data)
    base = pe.OPTIONAL_HEADER.ImageBase
    text = next(s for s in pe.sections if s.Name.startswith(b".text"))

    print(f"# 定向字符串交叉引用：{path.split('/')[-1]}")
    print("> 方法：rel32/imm64 暴力扫描（候选超集，含少量误报；深度：块级）\n")

    ranges = []
    for probe in probes:
        hit = None
        for enc, label in (("ascii", "ascii"), ("utf-16-le", "wide")):
            off = data.find(probe.encode(enc))
            if off >= 0:
                for s in pe.sections:
                    if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
                        va = base + s.VirtualAddress + (off - s.PointerToRawData)
                        hit = (probe, label, s.Name.decode(errors="replace").rstrip("\x00"), off, va, va + len(probe.encode(enc)))
                        break
            if hit: break
        if hit:
            ranges.append(hit)
            print(f"## {probe!r}（{hit[1]}）：节区 {hit[2]}，文件偏移 0x{hit[3]:X}，VA 0x{hit[4]:X}–0x{hit[5]:X}")
        else:
            print(f"## {probe!r}：未找到")
    print()

    code = text.get_data()
    text_va = base + text.VirtualAddress
    found = {p: [] for p, *_ in ranges}
    n = len(code)
    for i in range(n - 4):
        disp = struct.unpack_from("<i", code, i)[0]
        t = text_va + i + 4 + disp
        for probe, label, sec, off, lo, hi in ranges:
            if lo <= t < hi:
                found[probe].append((text_va + i - 4, t))
    # imm64 绝对引用
    for probe, label, sec, off, lo, hi in ranges:
        for va in range(lo, min(hi, lo + 64)):
            b = struct.pack("<Q", va)
            j = code.find(b)
            while j >= 0:
                found[probe].append((text_va + j - 2, va))
                j = code.find(b, j + 1)

    for probe, label, sec, off, lo, hi in ranges:
        rs = sorted(set(found[probe]))
        if rs:
            print(f"### 候选引用 {probe!r}：{len(rs)} 处")
            for a, t in rs[:12]:
                print(f"- 代码 0x{a:X} → 字符串 0x{t:X}（偏移 +{t - lo}）")
            if len(rs) > 12: print(f"- …共 {len(rs)} 处")
        else:
            print(f"### 候选引用 {probe!r}：无（引用可能经寄存器计算/解密生成）")
        print()

if __name__ == "__main__":
    main()
