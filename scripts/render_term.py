#!/usr/bin/env python3
"""Render terminal output with ANSI colors to a PNG "screenshot".

    python3 scripts/render_term.py results/doctor.txt docs/img/wl-doctor.png "$ wl-doctor check ..."
"""
import re
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

BG, FG = "#1e1f22", "#dcdcdc"
COLORS = {"31": "#f07178", "32": "#8bd49c", "33": "#e5c07b", "36": "#6fc1e6", "2": "#7f848e"}
ANSI = re.compile(r"\x1b\[([0-9;]*)m")


def spans(line):
    """Split a line into (text, color, bold) pieces."""
    out, color, bold, pos = [], FG, False, 0
    for m in ANSI.finditer(line):
        if m.start() > pos:
            out.append((line[pos:m.start()], color, bold))
        codes = m.group(1).split(";") if m.group(1) else ["0"]
        for c in codes:
            if c in ("0", ""):
                color, bold = FG, False
            elif c == "1":
                bold = True
            elif c in COLORS:
                color = COLORS[c]
        pos = m.end()
    if pos < len(line):
        out.append((line[pos:], color, bold))
    return out


def main():
    src, dst = sys.argv[1], sys.argv[2]
    prompt = sys.argv[3] if len(sys.argv) > 3 else None
    lines = open(src, encoding="utf-8").read().rstrip("\n").split("\n")
    if prompt:
        lines = ["\x1b[32m" + prompt + "\x1b[0m"] + lines
    cols = max(len(ANSI.sub("", l)) for l in lines)
    char_w, line_h, pad = 10.5 * 0.602 / 72, 0.19, 0.3  # DejaVu Sans Mono advance is 0.602 em
    w = cols * char_w + 2 * pad
    h = len(lines) * line_h + 2 * pad + 0.25
    fig = plt.figure(figsize=(w, h), dpi=150)
    fig.patch.set_facecolor(BG)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, w)
    ax.set_ylim(h, 0)
    ax.axis("off")
    # window dots
    for i, c in enumerate(["#ff5f56", "#ffbd2e", "#27c93f"]):
        ax.add_patch(plt.Circle((pad + i * 0.2, 0.2), 0.06, color=c))
    y = pad + 0.3
    for line in lines:
        x = pad
        for text, color, bold in spans(line):
            ax.text(x, y, text, color=color, family="DejaVu Sans Mono", fontsize=10.5,
                    weight="bold" if bold else "normal", va="baseline")
            x += len(text) * char_w
        y += line_h
    fig.savefig(dst, facecolor=BG)
    print(f"wrote {dst}")


if __name__ == "__main__":
    main()
