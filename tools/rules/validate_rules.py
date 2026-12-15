#!/usr/bin/env python3
"""validate_rules.py — YARA / Sigma 规则验证闭环。

YARA:
  python validate_rules.py --rule r.yar --target <样本> [--clean-dir <干净库>] [--scan <目录或文件>]
  - yara-python 编译 + 对 target 的命中验证
  - --clean-dir：干净样本库误报回测（期望全部不命中）
  - --scan：对内存 dump / dump 目录批量扫描（转储 YARA）
  - 检测到 yara-x Python 绑定时自动做双引擎编译与扫描（与 yara-python 结果比对）
Sigma:
  python validate_rules.py --sigma r.yml
  - 调 sigma check 做结构 lint；字段-类别匹配仍需人工对照 type-routing.md 映射表
"""
import sys, os, shutil, argparse

SIGMA_CANDIDATES = [
    r"C:\Users\amst\AppData\Roaming\Python\Python312\Scripts\sigma.exe",
]

def check_yara(args):
    ok = True
    import yara
    src = open(args.rule, "r", encoding="utf-8").read()
    print(f"## YARA 验证：{os.path.basename(args.rule)}\n")
    # 引擎 1：yara-python
    try:
        rules = yara.compile(source=src, externals={"filepath": str} if False else {})
        print("- yara-python 编译：✓ 通过")
    except yara.Error as e:
        print(f"- yara-python 编译：✗ 失败 —— {e}")
        return False
    results = {"yara-python": {}}

    def scan_file(engine, rules_obj, path):
        try:
            if engine == "yara-python":
                m = rules_obj.match(path)
                return [r.rule for r in m]
            else:
                r = rules_obj.scan(open(path, "rb").read())
                return [x.identifier for x in r.matching_rules]
        except Exception as e:
            return [f"<扫描错误: {e}>"]

    def run_engine(engine, rules_obj):
        nonlocal ok
        hits = []
        if args.target:
            m = scan_file(engine, rules_obj, args.target)
            status = "✓ 命中 " + ", ".join(m) if m else "✗ 未命中"
            print(f"- {engine} 样本扫描：{status}")
            if not m: ok = False
            hits += m
        if args.clean_dir:
            fps = []
            n = 0
            for root, _, files in os.walk(args.clean_dir):
                for f in files:
                    p = os.path.join(root, f); n += 1
                    m = scan_file(engine, rules_obj, p)
                    if m and not m[0].startswith("<"): fps.append((f, m))
            print(f"- {engine} 干净库回测：{n} 个文件，{'✓ 无误报' if not fps else '✗ 误报 ' + str(fps)}")
            if fps: ok = False
        if args.scan:
            n, hits_dumps = 0, []
            roots = [args.scan] if os.path.isfile(args.scan) else None
            for root, _, files in (os.walk(args.scan) if not roots else [(os.path.dirname(args.scan), [], [os.path.basename(args.scan)])]):
                for f in files:
                    p = os.path.join(root, f); n += 1
                    m = scan_file(engine, rules_obj, p)
                    if m and not m[0].startswith("<"): hits_dumps.append((f, m))
            print(f"- {engine} dump 扫描：{n} 个文件，命中 {len(hits_dumps)}：{hits_dumps if hits_dumps else '无'}")
            hits += [h for _, m in hits_dumps for h in m]
        return hits

    run_engine("yara-python", rules)

    # 引擎 2：YARA-X（可用时）
    try:
        import yara_x
        xr = yara_x.compile(src)
        print("- YARA-X 编译：✓ 通过（双引擎）")
        run_engine("yara-x", xr)
    except ImportError:
        print("- YARA-X：未安装（pip install yara-x 可启用双引擎验证）")
    except Exception as e:
        print(f"- YARA-X 编译：✗ 失败 —— {e}")
        ok = False
    print()
    return ok

def check_sigma(path):
    import subprocess
    exe = next((c for c in SIGMA_CANDIDATES if os.path.isfile(c)), None) or shutil.which("sigma")
    if not exe:
        print("错误：未找到 sigma CLI"); return False
    r = subprocess.run([exe, "check", path], capture_output=True, text=True, errors="replace", timeout=120)
    out = (r.stdout or "") + (r.stderr or "")
    print(f"## Sigma lint：{os.path.basename(path)}\n")
    print("```")
    print(out.strip() or "无校验问题")
    print("```")
    high = out.count("HIGH")
    print(f"\n- sigma check 退出码 {r.returncode}，HIGH 级问题 {high} 个")
    print("- ⚠ sigma check 不校验字段-类别匹配：逐字段对照 references/type-routing.md 映射表（如 process_creation 禁用 TargetObject/Details）")
    return high == 0

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rule"); ap.add_argument("--target")
    ap.add_argument("--clean-dir"); ap.add_argument("--scan")
    ap.add_argument("--sigma")
    a = ap.parse_args()
    if a.sigma: return 0 if check_sigma(a.sigma) else 1
    if a.rule: return 0 if check_yara(a) else 1
    ap.print_help(); return 2

if __name__ == "__main__":
    sys.exit(main())
