"""Charts drawn from the benchmark CSV (matplotlib with the Agg backend).

The figures are built with the object-oriented API (``Figure`` plus
``FigureCanvasAgg``), so no global pyplot state or display is needed. Colours
are a colourblind-safe categorical set (one hue per mode, checked for
colour-vision-deficiency separation); markers and line styles repeat the same
information, so no series is identified by colour alone.
"""

from __future__ import annotations

import csv
import json
import os
from collections import defaultdict
from pathlib import Path

from matplotlib.axes import Axes
from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.figure import Figure
from matplotlib.ticker import FixedLocator, FuncFormatter, NullLocator

from .benchmark import size_label

MODE_STYLE = {
    "CBC": {"color": "#257de0", "marker": "o"},
    "CBC-HMAC-SHA256": {"color": "#f47230", "marker": "s"},
    "GCM": {"color": "#00b894", "marker": "^"},
}
KEY_LINESTYLE = {128: "-", 192: ":", 256: "--"}
INK, INK_SECONDARY, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
DPI = 150


def load_rows(csv_path: str | os.PathLike) -> list[dict]:
    """Read benchmark.csv and convert the numeric columns."""
    with open(csv_path, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    for row in rows:
        for key in ("key_bits", "size_bytes", "overhead_bytes"):
            row[key] = int(row[key])
        for key in ("median_ns", "throughput_mib_s"):
            row[key] = float(row[key])
    return rows


def _environment(csv_path: str | os.PathLike) -> dict:
    """environment.json next to the CSV, or an empty dict if it is missing."""
    try:
        return json.loads(Path(csv_path).with_name("environment.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _subtitle(env: dict) -> str:
    date = str(env.get("timestamp_utc", ""))[:10] or "unknown date"
    return (
        f"{env.get('cpu_model', 'unknown CPU')} · {date} · "
        f"Python {env.get('python', '?')} · cryptography {env.get('cryptography', '?')}"
    )


def _new_figure(width: float, height: float) -> Figure:
    fig = Figure(figsize=(width, height), dpi=DPI, facecolor="white")
    FigureCanvasAgg(fig)
    return fig


def _style(ax: Axes) -> None:
    ax.set_facecolor("white")
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(AXIS)
    ax.tick_params(colors=INK_SECONDARY, labelsize=8.5)
    ax.grid(True, which="major", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def _size_axis(ax: Axes, sizes: list[int]) -> None:
    """Log-scale x axis with one labelled tick per measured message size."""
    ax.set_xscale("log", base=2)
    ax.xaxis.set_major_locator(FixedLocator(sizes))
    ax.xaxis.set_minor_locator(NullLocator())
    ax.xaxis.set_major_formatter(FuncFormatter(lambda value, _pos: size_label(round(value))))
    ax.set_xlabel("Message size (log scale)", color=INK_SECONDARY, fontsize=9)


def _number(value: float, _pos: int = 0) -> str:
    return f"{value:,.0f}" if value >= 1 else f"{value:g}"


def _titles(fig: Figure, title: str, env: dict) -> None:
    fig.suptitle(title, x=0.06, y=0.97, ha="left", fontsize=12, fontweight="bold", color=INK)
    fig.text(0.06, 0.905, _subtitle(env), ha="left", fontsize=8.5, color=INK_SECONDARY)


def plot_throughput(rows: list[dict], op: str, env: dict, out_path: str | os.PathLike) -> Path:
    """Throughput (MiB/s) against message size for one operation, one line per variant."""
    fig = _new_figure(8, 5)
    ax = fig.add_subplot()
    _style(ax)
    series: dict[tuple[str, int], list[tuple[int, float]]] = defaultdict(list)
    for row in rows:
        if row["op"] == op:
            series[(row["mode"], row["key_bits"])].append(
                (row["size_bytes"], row["throughput_mib_s"])
            )
    for mode in MODE_STYLE:
        for bits in sorted(b for m, b in series if m == mode):
            points = sorted(series[(mode, bits)])
            ax.plot(
                [p[0] for p in points],
                [p[1] for p in points],
                label=f"AES-{bits}-{mode}",
                color=MODE_STYLE[mode]["color"],
                marker=MODE_STYLE[mode]["marker"],
                linestyle=KEY_LINESTYLE.get(bits, "-"),
                linewidth=1.6,
                markersize=6,
                markeredgecolor="white",
                markeredgewidth=0.8,
            )
    ax.set_yscale("log")
    ax.yaxis.set_major_formatter(FuncFormatter(_number))
    _size_axis(ax, sorted({row["size_bytes"] for row in rows}))
    ax.set_ylabel("Throughput (MiB/s, median, log scale)", color=INK_SECONDARY, fontsize=9)
    legend = ax.legend(
        loc="lower right", fontsize=8.5, frameon=False, title="solid = AES-128, dashed = AES-256"
    )
    legend.get_title().set_color(INK_SECONDARY)
    legend.get_title().set_fontsize(8)
    for text in legend.get_texts():
        text.set_color(INK_SECONDARY)
    _titles(fig, f"AES {op}ion throughput by message size (higher is better)", env)
    fig.subplots_adjust(left=0.1, right=0.97, top=0.86, bottom=0.11)
    fig.savefig(out_path, dpi=DPI, facecolor="white")
    return Path(out_path)


def plot_overhead(rows: list[dict], env: dict, out_path: str | os.PathLike) -> Path:
    """Bytes added per message (left) and the same overhead relative to message size (right)."""
    fig = _new_figure(9, 4.4)
    left, right = fig.subplots(1, 2, gridspec_kw={"width_ratios": [1, 1.7], "wspace": 0.3})
    for ax in (left, right):
        _style(ax)
    sizes = sorted({row["size_bytes"] for row in rows})
    # Overhead does not depend on the key size, so one key size is enough.
    reference_bits = min(row["key_bits"] for row in rows)
    overhead = {
        (row["mode"], row["size_bytes"]): row["overhead_bytes"]
        for row in rows
        if row["key_bits"] == reference_bits
    }
    modes = [mode for mode in MODE_STYLE if (mode, sizes[0]) in overhead]

    values = [overhead[(mode, sizes[0])] for mode in modes]
    bars = left.bar(
        range(len(modes)),
        values,
        width=0.62,
        color=[MODE_STYLE[m]["color"] for m in modes],
        edgecolor="white",
        linewidth=2,
    )
    left.bar_label(bars, labels=[f"{v} B" for v in values], color=INK, fontsize=9, padding=3)
    left.set_xticks(range(len(modes)), labels=[m.replace("-HMAC-", "-HMAC-\n") for m in modes])
    left.set_ylabel("Bytes added per message", color=INK_SECONDARY, fontsize=9)
    left.set_ylim(0, max(values) * 1.2)
    left.grid(False, axis="x")
    left.set_title(
        "Absolute (sizes that are multiples of 16 B)", fontsize=9, color=INK_SECONDARY, loc="left"
    )

    for mode in modes:
        right.plot(
            sizes,
            [100 * overhead[(mode, s)] / s for s in sizes],
            label=mode,
            color=MODE_STYLE[mode]["color"],
            marker=MODE_STYLE[mode]["marker"],
            linewidth=1.6,
            markersize=6,
            markeredgecolor="white",
            markeredgewidth=0.8,
        )
    right.set_yscale("log")
    right.yaxis.set_major_formatter(FuncFormatter(lambda v, _pos: f"{v:g} %"))
    _size_axis(right, sizes)
    right.set_ylabel("Overhead (% of message size, log scale)", color=INK_SECONDARY, fontsize=9)
    right.set_title("Relative to message size", fontsize=9, color=INK_SECONDARY, loc="left")
    legend = right.legend(loc="upper right", fontsize=8.5, frameon=False)
    for text in legend.get_texts():
        text.set_color(INK_SECONDARY)

    _titles(fig, "Per-message overhead: IV/nonce + padding + tag (lower is better)", env)
    fig.text(
        0.06,
        0.015,
        "CBC padding adds 1-16 bytes; at multiples of 16 B it adds a full 16-byte block. GCM needs no padding.",
        fontsize=7.5,
        color=INK_SECONDARY,
    )
    fig.subplots_adjust(left=0.08, right=0.98, top=0.8, bottom=0.2)
    fig.savefig(out_path, dpi=DPI, facecolor="white")
    return Path(out_path)


def plot_results(csv_path: str | os.PathLike, out_dir: str | os.PathLike) -> list[Path]:
    """Draw throughput_encrypt.png, throughput_decrypt.png and overhead.png; return their paths."""
    rows = load_rows(csv_path)
    if not rows:
        raise ValueError(f"no rows in {csv_path}")
    env = _environment(csv_path)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    return [
        plot_throughput(rows, "encrypt", env, out / "throughput_encrypt.png"),
        plot_throughput(rows, "decrypt", env, out / "throughput_decrypt.png"),
        plot_overhead(rows, env, out / "overhead.png"),
    ]
