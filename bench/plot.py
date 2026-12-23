"""Render crakit benchmark chart matching the engineering-sheet palette.

    python bench/plot.py        # writes docs/bench.png
"""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

SURFACE, INK, INK_2, GRID, AXIS = "#ffffff", "#191919", "#666666", "#e7e7e7", "#c2c2c2"
BLUE, GREEN, RED, AMBER, SLATE = "#257de0", "#0aac23", "#c8102e", "#d97706", "#556070"
OUT = Path(__file__).resolve().parent.parent / "docs" / "bench.png"


def style(ax, ylabel: str) -> None:
    ax.set_facecolor(SURFACE)
    ax.set_ylabel(ylabel, color=INK_2)
    ax.grid(axis="y", color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(AXIS)
    ax.tick_params(colors=INK_2, length=0)


def main() -> None:
    labels = [
        "spikeguard\n(27 pkgs)",
        "telemetry-node\n(34 pkgs)",
        "tgw-control-ota\n(45 pkgs)",
        "crakit\n(154 pkgs)",
        "tgw-studio\n(476 pkgs)",
    ]
    series = [
        ("CycloneDX 1.5", [20.3, 20.3, 21.2, 35.1, 35.9], BLUE),
        ("SPDX 2.3", [20.1, 20.4, 21.0, 25.3, 40.0], SLATE),
        ("check", [17.9, 17.5, 18.1, 19.3, 32.1], GREEN),
        ("bundle (Ed25519)", [36.9, 36.6, 39.0, 48.6, 110.2], RED),
        ("verify", [17.0, 17.2, 17.2, 17.3, 24.6], AMBER),
    ]

    plt.rcParams.update({"font.family": ["Segoe UI", "DejaVu Sans"], "font.size": 9})
    fig, ax = plt.subplots(figsize=(10, 4.6), dpi=160, facecolor=SURFACE)
    x = np.arange(len(labels))
    width = 0.16

    for idx, (name, values, color) in enumerate(series):
        offset = (idx - 2) * width
        bars = ax.bar(x + offset, values, width=width * 0.92, color=color, label=name)
        for bar, val in zip(bars, values):
            if name == "bundle (Ed25519)" or val >= 35.0:
                ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    val + 1.8,
                    f"{val:.1f}",
                    ha="center",
                    va="bottom",
                    fontsize=6.5,
                    color=INK_2,
                )

    ax.set_xticks(x, labels)
    ax.set_ylim(0, 128)
    style(ax, "wall-clock time (ms, incl. process startup)")
    ax.set_title(
        "crakit scales cleanly from 27 to 476 locked crates offline (no cargo metadata)",
        loc="left",
        color=INK,
        fontsize=12,
        fontweight="bold",
        pad=14,
    )
    ax.text(
        0.0,
        1.01,
        "Best wall-clock on Windows 11 AMD64, release build, 64 KiB release artifact  |  source: bench/results.md",
        transform=ax.transAxes,
        color=INK_2,
        fontsize=8,
    )
    ax.legend(ncol=5, frameon=False, loc="upper left", bbox_to_anchor=(0, 0.99), fontsize=8, labelcolor=INK_2)
    fig.tight_layout()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT, facecolor=SURFACE)
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
