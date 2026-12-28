#!/usr/bin/env python3
"""Records shield/ledger-rs/demo-short.sh: runs it in a terminal, keeps what
it printed and when, and draws that as assets/demo.gif (and an MP4 if asked).
Nothing is edited in between.

  MNZ_BIN=DIR python3 assets/record-demo.py [OUT.mp4]

Needs Pillow, the DejaVu Sans Mono fonts, and ffmpeg for the MP4. Understands
only what the demo prints: text, colours, "clear the screen".
"""
import os, pty, re, struct, subprocess, sys, tempfile, time, fcntl, termios
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

TOP = Path(__file__).resolve().parent.parent
COLS, ROWS, SIZE, PAD, HOLD = 119, 18, 17, 18, 3.0
BG, FG = (13, 17, 23), (214, 220, 228)
COLOUR = {"32": (86, 211, 100), "36": (121, 192, 255)}
RED, GREEN = (255, 123, 114), (86, 211, 100)
FONTS = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono%s.ttf"
font = {b: ImageFont.truetype(FONTS % ("-Bold" if b else ""), SIZE) for b in (False, True)}
CW, CH = font[False].getlength("M"), SIZE + 6
W, H = (int(COLS * CW + 2 * PAD) + 1) // 2 * 2, (ROWS * CH + 2 * PAD + 1) // 2 * 2


def record():
    pid, fd = pty.fork()
    if pid == 0:
        os.execv("/bin/bash", ["bash", str(TOP / "shield/ledger-rs/demo-short.sh")])
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
    out, start = [], time.monotonic()
    while True:
        try:
            data = os.read(fd, 65536)
        except OSError:
            break
        if not data:
            break
        out.append((time.monotonic() - start, data))
    if os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) != 0:
        sys.exit("the demo failed:\n" + b"".join(d for _, d in out).decode()[-800:])
    return out


class Screen:
    def __init__(self):
        self.lines, self.style = [[]], (FG, False)

    def feed(self, text):
        for t in re.findall(r"\x1b\[[0-9;]*[A-Za-z]|[^\x1b]", text):
            if t == "\x1b[2J":
                self.lines = [[]]
            elif t.endswith("m") and t[0] == "\x1b":
                codes = t[2:-1].split(";")
                self.style = (next((COLOUR[c] for c in codes if c in COLOUR), FG), "1" in codes)
            elif t == "\n":
                self.lines.append([])
            elif t[0] not in "\x1b\r":
                if len(self.lines[-1]) == COLS:
                    self.lines.append([])
                self.lines[-1].append((t, self.style))
        if len(self.lines) > ROWS:
            sys.exit(f"a page of the demo has more than {ROWS} lines")

    def draw(self):
        im = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(im)
        for y, line in enumerate(self.lines):
            text = "".join(c for c, _ in line)
            # the programs print no colours: their verdicts get one here
            mark = [(m.span(), RED) for m in re.finditer(r"FAIL|LOG MISBEHAVIOUR|STORE TAMPERED OR INVALID|ATTACK \d", text)]
            mark += [(m.span(), GREEN) for m in re.finditer(r"STORE OK|PROVEN|CAUGHT", text)]
            for x, (c, (col, bold)) in enumerate(line):
                col = next((k for (a, b), k in mark if a <= x < b), col)
                d.text((PAD + x * CW, PAD + y * CH), c, fill=col, font=font[bold])
        return im


def main():
    events, screen, frames = record(), Screen(), []
    pending = b""
    for i, (t, data) in enumerate(events):
        pending += data
        end = events[i + 1][0] if i + 1 < len(events) else t + HOLD
        begin = frames[-1][1] if frames else t
        if end - begin < 0.08 and i + 1 < len(events):
            continue  # typing: a few letters to a frame
        screen.feed(pending.decode())
        pending = b""
        frames.append((screen.draw(), end))
    times = [round((e - (frames[k - 1][1] if k else events[0][0])) * 100) * 10 for k, (_, e) in enumerate(frames)]
    # one palette for all frames, from a page that has every colour
    strip = Image.new("RGB", (W, H * 2), BG)
    strip.paste(frames[len(frames) // 2][0], (0, 0))
    for k, c in enumerate([FG, RED, GREEN, *COLOUR.values()]):
        for a in range(1, 9):
            mix = tuple(BG[j] + (c[j] - BG[j]) * a // 8 for j in range(3))
            strip.paste(mix, (a * 60, H + k * 60, a * 60 + 60, H + k * 60 + 60))
    pal = strip.quantize(48)
    gif = [f.quantize(palette=pal, dither=Image.Dither.NONE) for f, _ in frames]
    out = TOP / "assets/demo.gif"
    gif[0].save(out, save_all=True, append_images=gif[1:], duration=times, loop=0, optimize=False, disposal=1)
    print(f"{out}: {W}x{H}, {len(gif)} frames, {sum(times) / 1000:.0f} s, {out.stat().st_size // 1024} KB")
    if len(sys.argv) > 1:
        with tempfile.TemporaryDirectory() as d:
            lst = []
            for k, (f, _) in enumerate(frames):
                f.save(f"{d}/{k}.png")
                lst.append(f"file '{d}/{k}.png'\nduration {times[k] / 1000}\n")
            lst.append(f"file '{d}/{len(frames) - 1}.png'\n")
            Path(d, "list").write_text("".join(lst))
            subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", f"{d}/list",
                            "-vf", "fps=30,format=yuv420p", "-c:v", "libx264", "-crf", "18", "-movflags", "+faststart",
                            sys.argv[1]], check=True)
        print(sys.argv[1], Path(sys.argv[1]).stat().st_size // 1024, "KB")


main()
