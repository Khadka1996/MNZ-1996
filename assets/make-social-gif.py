"""Render an animated social preview: the Merkle tree builds itself.

usage: python3 assets/make-social-gif.py assets/social-preview.svg assets/social-preview.gif /tmp/frames
Frame 1 is the finished tree (what link previews show); then the tree
empties and is appended leaf by leaf, parents as they complete, root last.
"""
import re
import subprocess
import sys
from pathlib import Path

from PIL import Image

src, out, work = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
work.mkdir(parents=True, exist_ok=True)
svg = src.read_text()

# nodes: (name, cx, cy, r); edges: (parent, child)
NODES = [
    ("R", 1080, 110, 11),
    ("A", 1020, 170, 9), ("B", 1140, 170, 9),
    ("a", 990, 225, 7), ("b", 1050, 225, 7), ("c", 1110, 225, 7), ("d", 1170, 225, 7),
]
POS = {n: (x, y, r) for n, x, y, r in NODES}
EDGES = [("R", "A"), ("R", "B"), ("A", "a"), ("A", "b"), ("B", "c"), ("B", "d")]


def tree(lit, glow=False):
    g = []
    for p, c in EDGES:
        (x1, y1, _), (x2, y2, _) = POS[p], POS[c]
        on = p in lit and c in lit
        g.append(
            f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" '
            f'stroke="{"#8fb7e0" if on else "#2a3f6e"}" stroke-width="{3 if on else 2}"/>'
        )
    if glow and "R" in lit:
        g.append('<circle cx="1080" cy="110" r="22" fill="none" stroke="#f0b429" stroke-width="2" opacity="0.45"/>')
    for n, x, y, r in NODES:
        if n not in lit:
            g.append(f'<circle cx="{x}" cy="{y}" r="{r}" fill="#0f1a36" stroke="#2a3f6e" stroke-width="2"/>')
        elif n == "R":
            g.append(f'<circle cx="{x}" cy="{y}" r="{r}" fill="#f0b429" stroke="#f0b429" stroke-width="2"/>')
        else:
            g.append(f'<circle cx="{x}" cy="{y}" r="{r}" fill="#5b8bd4" stroke="#cfe0ff" stroke-width="2"/>')
    return "<g>" + "".join(g) + "</g>"


old = re.search(r"  <!-- small Merkle tree, top right -->.*?</g>\s*<g fill.*?</g>\n", svg, re.S)
assert old, "tree block not found"

ALL = {"R", "A", "B", "a", "b", "c", "d"}
steps = [
    (ALL, True, 1800),          # frame 1: the finished design (static previews)
    (set(), False, 500),
    ({"a"}, False, 350),
    ({"a", "b"}, False, 350),
    ({"a", "b", "A"}, False, 450),
    ({"a", "b", "A", "c"}, False, 350),
    ({"a", "b", "A", "c", "d"}, False, 350),
    ({"a", "b", "A", "c", "d", "B"}, False, 450),
    (ALL, False, 300),
    (ALL, True, 300),
    (ALL, False, 300),
    (ALL, True, 1500),
]

frames, durations = [], []
for i, (lit, glow, ms) in enumerate(steps):
    f_svg = work / f"f{i:02}.svg"
    f_png = work / f"f{i:02}.png"
    f_svg.write_text(svg[: old.start()] + "  " + tree(lit, glow) + "\n" + svg[old.end():])
    subprocess.run(
        ["google-chrome", "--headless=new", "--disable-gpu", "--no-sandbox", "--hide-scrollbars",
         "--force-device-scale-factor=1", "--window-size=1280,640",
         f"--screenshot={f_png}", f"file://{f_svg}"],
        check=True, capture_output=True,
    )
    frames.append(Image.open(f_png).convert("RGB"))
    durations.append(ms)

# one palette for every frame (no shimmer between frames), ordered dither
# off: the background gradients quantize cleanly enough at 256 colours
# the small accents (gold root and status dot, lit nodes) lose out to the
# large gradients in a plain median cut: add swatches of them to the sample
# so they get exact palette entries
KEY = ["#f0b429", "#5b8bd4", "#8fb7e0", "#cfe0ff", "#f4f8ff", "#9db7e8", "#2a3f6e", "#0f1a36"]
sample = Image.new("RGB", (1280, 640 + 160))
sample.paste(frames[0], (0, 0))
w = 1280 // len(KEY)
for k, c in enumerate(KEY):
    sample.paste(Image.new("RGB", (w, 160), c), (k * w, 640))
palette = sample.quantize(colors=256, method=Image.Quantize.MEDIANCUT)
q = [f.quantize(palette=palette, dither=Image.Dither.NONE) for f in frames]
q[0].save(out, save_all=True, append_images=q[1:], duration=durations, loop=0, optimize=True, disposal=1)
print(out, out.stat().st_size, "bytes,", len(q), "frames")
