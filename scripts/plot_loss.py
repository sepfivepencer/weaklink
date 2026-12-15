#!/usr/bin/env python3
"""Plot goodput vs loss rate from a CSV with columns loss_pct,algo,goodput_mbit."""
import csv
import sys
from collections import defaultdict

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

src, dst = sys.argv[1], sys.argv[2]
subtitle = sys.argv[3] if len(sys.argv) > 3 else ""

data = defaultdict(dict)
for row in csv.DictReader(open(src)):
    data[row["algo"]][float(row["loss_pct"])] = float(row["goodput_mbit"])

# Fixed order and colors (categorical slots 1..5 of the reference palette).
SERIES = [
    ("tcp-cubic", "TCP CUBIC (Linux)", "#257de0", "--"),
    ("tcp-bbr", "TCP BBR (Linux)", "#f47230", "--"),
    ("wl-cubic", "WeakLink CUBIC", "#00b894", "-"),
    ("wl-cubic+lt", "WeakLink CUBIC + random-loss filter", "#f2a600", "-"),
    ("wl-bbr", "WeakLink BBR", "#ee7fac", "-"),
]
losses = sorted({l for s in data.values() for l in s})
xpos = {l: i for i, l in enumerate(losses)}

fig, ax = plt.subplots(figsize=(9, 5.8), dpi=150)
fig.patch.set_facecolor("#ffffff")
for key, label, color, style in SERIES:
    if key not in data:
        continue
    pts = sorted(data[key].items())
    xs = [xpos[l] for l, _ in pts]
    ys = [v for _, v in pts]
    ax.plot(xs, ys, style, color=color, linewidth=2, marker="o", markersize=5,
            markeredgecolor="#ffffff", markeredgewidth=1.5, label=label, zorder=3)
    if ys[-1] >= 1:
        ax.annotate(f"{ys[-1]:.1f}", (xs[-1], ys[-1]), xytext=(6, 0),
                    textcoords="offset points", va="center", fontsize=8, color="#666666")

ax.set_xticks(range(len(losses)))
ax.set_xticklabels([f"{l:g}%" for l in losses])
ax.set_xlabel("Random packet loss (each packet, both directions)", color="#191919")
ax.set_ylabel("Goodput (Mbit/s)", color="#191919")
ax.set_ylim(bottom=0)
ax.set_xlim(-0.3, len(losses) - 0.4)
ax.grid(axis="y", color="#e6e6e6", linewidth=0.8, zorder=0)
for side in ("top", "right"):
    ax.spines[side].set_visible(False)
for side in ("left", "bottom"):
    ax.spines[side].set_color("#bdbdbd")
ax.tick_params(colors="#666666", labelsize=9)
ax.set_title("Throughput vs loss rate: TCP vs WeakLink", loc="left", fontsize=13,
             color="#191919", pad=22)
ax.text(0, 1.02, subtitle, transform=ax.transAxes, fontsize=9, color="#666666")
ax.legend(frameon=False, fontsize=9, loc="upper center", bbox_to_anchor=(0.5, -0.14), ncol=3)
fig.tight_layout()
fig.savefig(dst)
print(f"wrote {dst}")
