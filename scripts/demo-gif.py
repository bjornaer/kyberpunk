#!/usr/bin/env python3
"""Render docs/assets/scan-demo.gif from the real CLI output.

    python3 scripts/demo-gif.py [path/to/kyberpunk]

Runs `kyberpunk scan examples/demo` and `kyberpunk explain KP001`, then draws
the session as terminal frames: the commands are typed, the output appears line
by line. Needs Pillow (`pip install pillow`) and a monospace font.
"""
import subprocess
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
BIN = sys.argv[1] if len(sys.argv) > 1 else str(ROOT / "target" / "release" / "kyberpunk")
FONTS = ["/System/Library/Fonts/Menlo.ttc", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"]
SIZE, PAD, COLS, ROWS = 15, 18, 140, 26
BG, FG, DIM, PROMPT = (22, 24, 29), (220, 223, 228), (130, 136, 148), (120, 200, 120)
COLORS = {"P1": (240, 100, 100), "P2": (240, 200, 90), "P3": (100, 190, 230), "ok": (120, 200, 120)}


def run(*args):
    return subprocess.run([BIN, *args], cwd=ROOT, capture_output=True, text=True).stdout.splitlines()


def main():
    font = ImageFont.truetype(next(f for f in FONTS if Path(f).exists()), SIZE)
    cw = font.getbbox("M")[2]
    lh = SIZE + 6
    w, h = PAD * 2 + cw * COLS, PAD * 2 + lh * ROWS

    session = [("$ kyberpunk scan examples/demo", run("scan", "examples/demo")),
               ("$ kyberpunk explain KP001", run("explain", "KP001")[:7])]
    frames, durations, screen = [], [], []

    def color_of(line):
        if line.startswith("$"):
            return PROMPT
        if line.startswith(("Why and how", "P1 key exchange")):
            return DIM
        return COLORS.get(line[:2].strip(), FG)

    def rows():
        # Wrap like a terminal; wrapped pieces keep the line's color.
        out = []
        for line in screen:
            c = color_of(line)
            out += [(line[i:i + COLS], c) for i in range(0, max(len(line), 1), COLS)]
        return out[-ROWS:]

    def draw(cursor=False):
        img = Image.new("RGB", (w, h), BG)
        d = ImageDraw.Draw(img)
        visible = rows()
        for i, (text, color) in enumerate(visible):
            d.text((PAD, PAD + i * lh), text, font=font, fill=color)
        if cursor:
            y = PAD + (len(visible) - 1) * lh
            x = PAD + cw * len(visible[-1][0])
            d.rectangle([x, y + 2, x + cw - 2, y + SIZE + 2], fill=FG)
        return img

    def frame(ms, cursor=False):
        frames.append(draw(cursor))
        durations.append(ms)

    for cmd, output in session:
        screen.append("$ ")
        frame(500, cursor=True)
        for i in range(3, len(cmd) + 1, 2):
            screen[-1] = cmd[:i]
            frame(45, cursor=True)
        screen[-1] = cmd
        frame(400)
        for line in output:
            screen.append(line)
            frame(120)
        screen.append("")
        frame(2500)

    out = ROOT / "docs" / "assets" / "scan-demo.gif"
    palette = [f.convert("P", palette=Image.ADAPTIVE, colors=32) for f in frames]
    palette[0].save(out, save_all=True, append_images=palette[1:], duration=durations, loop=0, optimize=True)
    print(f"{out.relative_to(ROOT)}: {len(frames)} frames, {out.stat().st_size // 1024} KB")


if __name__ == "__main__":
    main()
