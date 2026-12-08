"""Benchmark engine: AES-128/256 × {CBC, CBC-HMAC-SHA256, GCM} × {encrypt, decrypt} × message sizes.

Methodology (also documented in the README):

* Plaintexts and ciphertexts are generated before any timing, and every case
  is checked with ``decrypt(encrypt(x)) == x``.
* Only ``encrypt()`` / ``decrypt()`` calls are timed. The fresh random
  IV/nonce that every ``encrypt()`` call draws from :func:`os.urandom` is part
  of the measured cost, because that is how the API is meant to be used.
* Timing uses :func:`time.perf_counter_ns` with the garbage collector disabled.
* The iteration count of every case is calibrated so that one sample lasts at
  least ``min_time`` seconds.
* Rounds are interleaved to spread machine noise evenly: the outer loop runs
  over rounds and the inner loop over all cases in a seeded random order.
  Round 0 is a warm-up and is discarded.
* Per case: median ns/op, interquartile range (IQR), throughput in MiB/s
  (size / median), operations per second and overhead in bytes.
"""

from __future__ import annotations

import csv
import gc
import json
import os
import platform
import random
import ssl
import statistics
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import partial
from pathlib import Path

import cryptography

from .cbc import AesCbc, AesCbcHmac
from .gcm import AesGcm

DEFAULT_SIZES = (64, 1024, 16 * 1024, 256 * 1024, 1024 * 1024, 16 * 1024 * 1024)
KEY_BITS = (128, 256)
MODES: dict[str, type[AesCbc] | type[AesCbcHmac] | type[AesGcm]] = {
    "CBC": AesCbc,
    "CBC-HMAC-SHA256": AesCbcHmac,
    "GCM": AesGcm,
}
OPERATIONS = ("encrypt", "decrypt")
CPU_FLAGS = ("aes", "pclmulqdq", "vaes", "vpclmulqdq", "sha_ni")
CSV_FIELDS = (
    "variant",
    "mode",
    "key_bits",
    "op",
    "size_bytes",
    "size_label",
    "median_ns",
    "q1_ns",
    "q3_ns",
    "iqr_ns",
    "throughput_mib_s",
    "ops_per_s",
    "overhead_bytes",
    "iterations",
    "samples",
)
MIB = 1024 * 1024

Progress = Callable[[str], None]


def size_label(size: int) -> str:
    """Human-readable size: 64 -> '64 B', 16384 -> '16 KiB', 16777216 -> '16 MiB'."""
    for unit, factor in (("MiB", MIB), ("KiB", 1024)):
        if size >= factor and size % factor == 0:
            return f"{size // factor} {unit}"
    return f"{size} B"


@dataclass
class Case:
    """One benchmark case: a variant, an operation and a message size."""

    variant: str
    mode: str
    key_bits: int
    op: str
    size: int
    overhead: int
    func: Callable[[], object]
    iterations: int = 1
    samples_ns: list[float] = field(default_factory=list)


def build_cases(sizes: Sequence[int], seed: int) -> list[Case]:
    """Create every case, with all inputs prepared and round trips verified before timing."""
    rng = random.Random(seed)
    plaintexts = {size: rng.randbytes(size) for size in sizes}
    cases: list[Case] = []
    for key_bits in KEY_BITS:
        for mode, scheme_cls in MODES.items():
            scheme = scheme_cls(os.urandom(key_bits // 8))
            for size in sizes:
                plaintext = plaintexts[size]
                blob = scheme.encrypt(plaintext)
                if scheme.decrypt(blob) != plaintext:
                    raise RuntimeError(f"round trip failed: {scheme.name}, {size} bytes")
                overhead = scheme.overhead(size)
                if len(blob) - size != overhead:
                    raise RuntimeError(f"overhead mismatch: {scheme.name}, {size} bytes")
                common = {
                    "variant": scheme.name,
                    "mode": mode,
                    "key_bits": key_bits,
                    "size": size,
                    "overhead": overhead,
                }
                cases.append(Case(op="encrypt", func=partial(scheme.encrypt, plaintext), **common))
                cases.append(Case(op="decrypt", func=partial(scheme.decrypt, blob), **common))
    return cases


def _time_ns(func: Callable[[], object], iterations: int) -> int:
    """Wall-clock nanoseconds for *iterations* back-to-back calls."""
    start = time.perf_counter_ns()
    for _ in range(iterations):
        func()
    return time.perf_counter_ns() - start


def calibrate(func: Callable[[], object], min_time_ns: int) -> int:
    """Smallest count from 1, 2, 5, 10, 20, 50, ... for which one sample lasts >= min_time_ns."""
    base = 1
    while True:
        for factor in (1, 2, 5):
            iterations = base * factor
            if _time_ns(func, iterations) >= min_time_ns:
                return iterations
        base *= 10


def measure(
    cases: list[Case], repeats: int, min_time: float, seed: int, progress: Progress | None = None
) -> None:
    """Fill ``samples_ns`` (ns per operation) for every case using interleaved rounds."""
    if repeats < 1:
        raise ValueError("repeats must be >= 1")
    if min_time <= 0:
        raise ValueError("min_time must be > 0")
    min_time_ns = int(min_time * 1e9)
    gc_was_enabled = gc.isenabled()
    gc.collect()
    gc.disable()
    try:
        if progress:
            progress(f"calibrating {len(cases)} cases (each sample >= {min_time:g} s)")
        for case in cases:
            case.iterations = calibrate(case.func, min_time_ns)
        order = list(range(len(cases)))
        rng = random.Random(seed)
        for round_index in range(repeats + 1):
            if progress:
                progress(
                    f"round {round_index}/{repeats}"
                    + (" (warm-up, discarded)" if round_index == 0 else "")
                )
            rng.shuffle(order)
            for i in order:
                case = cases[i]
                elapsed = _time_ns(case.func, case.iterations)
                if round_index:
                    case.samples_ns.append(elapsed / case.iterations)
    finally:
        if gc_was_enabled:
            gc.enable()


def _quartiles(values: Sequence[float]) -> tuple[float, float]:
    """First and third quartiles (inclusive method); a single sample is its own quartiles."""
    if len(values) < 2:
        return values[0], values[0]
    q1, _, q3 = statistics.quantiles(values, n=4, method="inclusive")
    return q1, q3


def summarize(case: Case) -> dict:
    """Turn the raw samples of one case into one tidy CSV row."""
    median = statistics.median(case.samples_ns)
    q1, q3 = _quartiles(case.samples_ns)
    return {
        "variant": case.variant,
        "mode": case.mode,
        "key_bits": case.key_bits,
        "op": case.op,
        "size_bytes": case.size,
        "size_label": size_label(case.size),
        "median_ns": round(median, 1),
        "q1_ns": round(q1, 1),
        "q3_ns": round(q3, 1),
        "iqr_ns": round(q3 - q1, 1),
        "throughput_mib_s": round(case.size / MIB / (median / 1e9), 2),
        "ops_per_s": round(1e9 / median, 1),
        "overhead_bytes": case.overhead,
        "iterations": case.iterations,
        "samples": len(case.samples_ns),
    }


def _openssl_version() -> str:
    """OpenSSL version used by pyca/cryptography (bundled in its wheels)."""
    try:
        from cryptography.hazmat.backends.openssl.backend import backend

        return str(backend.openssl_version_text())
    except Exception:  # best effort: the attribute is not a stable public API
        return "unknown"


def _cpu_info() -> tuple[str, dict[str, bool] | str]:
    """CPU model and selected crypto-relevant flags from /proc/cpuinfo ("unknown" elsewhere)."""
    try:
        text = Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "unknown", "unknown"
    model, flags = "unknown", None
    for line in text.splitlines():
        key, _, value = line.partition(":")
        key = key.strip()
        if key == "model name" and model == "unknown":
            model = value.strip()
        elif key in ("flags", "Features") and flags is None:
            flags = set(value.split())
    if flags is None:
        return model, "unknown"
    return model, {flag: flag in flags for flag in CPU_FLAGS}


def collect_environment() -> dict:
    """Describe the machine and software stack the benchmark ran on."""
    cpu_model, cpu_flags = _cpu_info()
    return {
        "timestamp_utc": datetime.now(UTC).isoformat(timespec="seconds"),
        "github_sha": os.environ.get("GITHUB_SHA", "unknown"),
        "github_run_id": os.environ.get("GITHUB_RUN_ID", "unknown"),
        "runner_os": os.environ.get("RUNNER_OS", "unknown"),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "cryptography": cryptography.__version__,
        "openssl_cryptography": _openssl_version(),
        "openssl_python_ssl": ssl.OPENSSL_VERSION,
        "cpu_model": cpu_model,
        "cpu_flags": cpu_flags,
        "cpu_count": os.cpu_count(),
    }


def _fmt(value: float, decimals: int = 1) -> str:
    return f"{value:,.{decimals}f}"


def _table(header: Sequence[str], rows: Sequence[Sequence[str]], align_left: int = 1) -> list[str]:
    lines = ["| " + " | ".join(header) + " |"]
    lines.append(
        "|" + "|".join([":---"] * align_left + ["---:"] * (len(header) - align_left)) + "|"
    )
    lines += ["| " + " | ".join(row) + " |" for row in rows]
    return lines


def render_markdown(rows: list[dict], environment: dict, config: dict) -> str:
    """Markdown report: large-message throughput, small-message latency, overhead, full results."""
    variants = list(dict.fromkeys(row["variant"] for row in rows))
    sizes = sorted({row["size_bytes"] for row in rows})
    index = {(row["variant"], row["op"], row["size_bytes"]): row for row in rows}
    large = [s for s in sizes if s >= MIB] or sizes[-1:]
    small = [s for s in sizes if s <= 1024] or sizes[:1]

    flags = environment["cpu_flags"]
    if isinstance(flags, dict):
        flag_text = ", ".join(
            f"{name} {'yes' if present else 'no'}" for name, present in flags.items()
        )
    else:
        flag_text = str(flags)
    intro = (
        f"Generated by `python -m aes_compare bench` on {environment['timestamp_utc']} "
        f"(commit `{environment['github_sha'][:7]}`). Every value is the median of "
        f"{config['repeats']} interleaved samples; each sample lasted at least {config['min_time']:g} s."
    )
    out = [
        "# Benchmark results",
        "",
        intro,
        "",
        "| Environment | |",
        "|:---|:---|",
        f"| CPU | {environment['cpu_model']} ({environment['cpu_count']} logical CPUs) |",
        f"| CPU flags | {flag_text} |",
        f"| Python | {environment['python']} ({environment['python_implementation']}) |",
        f"| cryptography | {environment['cryptography']} ({environment['openssl_cryptography']}) |",
        f"| Platform | {environment['platform']} |",
        "",
        "## Large-message throughput (MiB/s, higher is better)",
        "",
    ]
    header = ["Variant"] + [
        f"{op.capitalize()} {size_label(s)}" for s in large for op in OPERATIONS
    ]
    body = [
        [v] + [_fmt(index[(v, op, s)]["throughput_mib_s"]) for s in large for op in OPERATIONS]
        for v in variants
    ]
    out += _table(header, body)

    out += ["", "## Small-message latency (µs per operation, median with IQR, lower is better)", ""]
    header = ["Variant"] + [
        f"{op.capitalize()} {size_label(s)}" for s in small for op in OPERATIONS
    ]
    body = [
        [v]
        + [
            f"{index[(v, op, s)]['median_ns'] / 1000:,.2f} (IQR {index[(v, op, s)]['iqr_ns'] / 1000:,.2f})"
            for s in small
            for op in OPERATIONS
        ]
        for v in variants
    ]
    out += _table(header, body)

    out += ["", "## Per-message overhead (bytes added to the plaintext)", ""]
    modes = list(dict.fromkeys(row["mode"] for row in rows))
    first_bits = rows[0]["key_bits"]
    header = ["Mode"] + [size_label(s) for s in sizes]
    body = [
        [mode]
        + [
            str(
                next(
                    r["overhead_bytes"]
                    for r in rows
                    if r["mode"] == mode and r["key_bits"] == first_bits and r["size_bytes"] == s
                )
            )
            for s in sizes
        ]
        for mode in modes
    ]
    out += _table(header, body)

    out += ["", "## All results: median throughput (MiB/s)", ""]
    header = ["Variant", "Operation"] + [size_label(s) for s in sizes]
    body = [
        [v, op] + [_fmt(index[(v, op, s)]["throughput_mib_s"]) for s in sizes]
        for v in variants
        for op in OPERATIONS
    ]
    out += _table(header, body, align_left=2)
    out.append("")
    return "\n".join(out)


def write_results(
    rows: list[dict], environment: dict, config: dict, out_dir: str | os.PathLike
) -> dict[str, Path]:
    """Write benchmark.csv, benchmark.json, benchmark.md and environment.json into *out_dir*."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = {
        "csv": out / "benchmark.csv",
        "json": out / "benchmark.json",
        "markdown": out / "benchmark.md",
        "environment": out / "environment.json",
    }
    with paths["csv"].open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    payload = {"environment": environment, "config": config, "results": rows}
    paths["json"].write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    paths["environment"].write_text(json.dumps(environment, indent=2) + "\n", encoding="utf-8")
    paths["markdown"].write_text(render_markdown(rows, environment, config), encoding="utf-8")
    return paths


def run_benchmark(
    sizes: Sequence[int] = DEFAULT_SIZES,
    repeats: int = 7,
    min_time: float = 0.1,
    seed: int = 42,
    out_dir: str | os.PathLike = "results",
    progress: Progress | None = None,
) -> list[dict]:
    """Run the full benchmark, write all result files and return the CSV rows."""
    sizes = sorted(set(sizes))
    if not sizes or sizes[0] <= 0:
        raise ValueError("sizes must be positive integers")
    n_variants = len(KEY_BITS) * len(MODES)
    if progress:
        progress(
            f"{n_variants} variants x {len(OPERATIONS)} operations x {len(sizes)} sizes = {n_variants * len(OPERATIONS) * len(sizes)} cases"
        )
    cases = build_cases(sizes, seed)
    measure(cases, repeats, min_time, seed, progress)
    mode_order = list(MODES)
    cases.sort(key=lambda c: (c.key_bits, mode_order.index(c.mode), OPERATIONS.index(c.op), c.size))
    rows = [summarize(case) for case in cases]
    config = {"sizes": sizes, "repeats": repeats, "min_time": min_time, "seed": seed}
    paths = write_results(rows, collect_environment(), config, out_dir)
    if progress:
        for path in paths.values():
            progress(f"wrote {path}")
    return rows
