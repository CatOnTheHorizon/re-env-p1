#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""annotate_ida_screenshot.py — 给裁剪后的 IDA 截图画红框并叠加中文标签。

用法（box/label 成对出现，可多组，坐标为输出图内像素）:
  python annotate_ida_screenshot.py in.png out.png \
      --box "360,120,530,150" --label "ROR13 哈希解析 API" \
      --box "60,300,220,330"  --label "生成 16 字节反 Hook 跳板"

规则:
  - 框必须精确对准 caption 指向的目标行（宁大勿小盖住整行，不许悬空偏右上）。
  - 标签默认放在框正下方（下方放不下自动移到上方），半透明白底+红字+红边，不遮挡代码。
  - 每图 2-3 处以内；没有值得框的目标就一张都不加，不要为加而加。
"""
import argparse
from PIL import Image, ImageDraw, ImageFont

RED = (230, 30, 30, 255)
BG = (255, 255, 255, 215)

def load_font(size):
    for name in ("msyh.ttc", "msyhbd.ttc", "simhei.ttf", "simsun.ttc"):
        try:
            return ImageFont.truetype(name, size)
        except Exception:
            continue
    return ImageFont.load_default()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input")
    ap.add_argument("output")
    ap.add_argument("--box", action="append", required=True,
                    help="x1,y1,x2,y2（成对出现：--box 后跟 --label）")
    ap.add_argument("--label", action="append", default=None,
                    help="与 --box 顺序对应的中文标签")
    ap.add_argument("--font-size", type=int, default=17)
    ap.add_argument("--line-width", type=int, default=3)
    ap.add_argument("--label-side", choices=("auto", "below", "above"), default="auto")
    ap.add_argument("--label-pos", action="append", default=None,
                    help="x,y：对应序号标签的绝对位置（优先于 label-side，放空白区避免遮码）")
    a = ap.parse_args()
    labels = a.label or []
    if len(labels) != len(a.box):
        raise SystemExit("错误：--box 与 --label 必须成对出现（当前 %d box / %d label）"
                         % (len(a.box), len(labels)))

    im = Image.open(a.input).convert("RGBA")
    ov = Image.new("RGBA", im.size, (0, 0, 0, 0))
    d = ImageDraw.Draw(ov)
    font = load_font(a.font_size)

    pos_list = a.label_pos or []
    if pos_list and len(pos_list) != len(a.box):
        raise SystemExit("错误：--label-pos 数量须与 --box 一致（不需要定位的位置传 x,y 为 -1,-1 跳过）")

    for i, (box, label) in enumerate(zip(a.box, labels)):
        x1, y1, x2, y2 = (int(v) for v in box.split(","))
        x1, x2 = sorted((x1, x2)); y1, y2 = sorted((y1, y2))
        d.rectangle([x1, y1, x2, y2], outline=RED, width=a.line_width)
        if not label:
            continue
        tb = d.textbbox((0, 0), label, font=font)
        tw, th = tb[2] - tb[0], tb[3] - tb[1]
        pad = 6
        lx = max(2, min(x1, im.width - tw - pad * 2 - 2))
        below_y = y2 + 6
        above_y = y1 - th - pad * 2 - 6
        side = a.label_side
        if side == "auto":
            side = "below" if below_y + th + pad * 2 <= im.height else "above"
        ly = below_y if side == "below" else max(2, above_y)
        if pos_list and i < len(pos_list):
            px, py = (int(v) for v in pos_list[i].split(","))
            if px >= 0 and py >= 0:
                lx, ly = px, py
        d.rectangle([lx, ly, lx + tw + pad * 2, ly + th + pad * 2], fill=BG, outline=RED, width=1)
        d.text((lx + pad, ly + pad - tb[1]), label, font=font, fill=RED)

    out = Image.alpha_composite(im, ov).convert("RGB")
    out.save(a.output)
    print("annotated ->", a.output, "(%d boxes)" % len(a.box), "size", out.size)

if __name__ == "__main__":
    main()
