"""Command-line interface: ``python -m aes_compare {bench,plot,demo}``.

Examples::

    python -m aes_compare demo all
    python -m aes_compare bench --sizes 64,1024,1048576 --repeats 7 --min-time 0.1 --seed 42 --out results
    python -m aes_compare plot --csv results/benchmark.csv --out results
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from . import __version__
from .demos import bit_flipping, nonce_reuse, padding_oracle, tamper_matrix

DEMOS = {
    "bit-flipping": bit_flipping.main,
    "padding-oracle": padding_oracle.main,
    "nonce-reuse": nonce_reuse.main,
    "tamper-matrix": tamper_matrix.main,
}
DEFAULT_SIZES = "64,1024,16384,262144,1048576,16777216"


def _sizes(text: str) -> list[int]:
    """Parse a comma-separated list of positive message sizes in bytes."""
    try:
        sizes = [int(part) for part in text.split(",") if part.strip()]
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid size list: {text!r}") from exc
    if not sizes or any(size <= 0 for size in sizes):
        raise argparse.ArgumentTypeError("sizes must be positive integers, e.g. 64,1024")
    return sizes


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser with the bench, plot and demo subcommands."""
    parser = argparse.ArgumentParser(
        prog="python -m aes_compare",
        description="Compare AES-CBC, AES-CBC-HMAC-SHA256 and AES-GCM: benchmarks and security demos.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    bench = sub.add_parser(
        "bench", help="measure encrypt/decrypt speed and write CSV, JSON and Markdown"
    )
    bench.add_argument(
        "--sizes", type=_sizes, default=_sizes(DEFAULT_SIZES), help="comma-separated sizes in bytes"
    )
    bench.add_argument("--repeats", type=int, default=7, help="timed samples per case (default: 7)")
    bench.add_argument(
        "--min-time", type=float, default=0.1, help="minimum seconds per sample (default: 0.1)"
    )
    bench.add_argument(
        "--seed", type=int, default=42, help="seed for test data and case order (default: 42)"
    )
    bench.add_argument("--out", default="results", help="output directory (default: results)")

    plot = sub.add_parser("plot", help="draw charts from a benchmark CSV")
    plot.add_argument(
        "--csv", default="results/benchmark.csv", help="input CSV (default: results/benchmark.csv)"
    )
    plot.add_argument("--out", default="results", help="output directory (default: results)")

    demo = sub.add_parser(
        "demo", help="run an educational attack demo against code in this repository"
    )
    demo.add_argument("name", choices=[*DEMOS, "all"], help="which demo to run")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point; returns the process exit code."""
    args = build_parser().parse_args(argv)
    if args.command == "bench":
        from .benchmark import run_benchmark

        if args.repeats < 1 or args.min_time <= 0:
            print("error: --repeats must be >= 1 and --min-time must be > 0", file=sys.stderr)
            return 2
        run_benchmark(
            sizes=args.sizes,
            repeats=args.repeats,
            min_time=args.min_time,
            seed=args.seed,
            out_dir=args.out,
            progress=lambda message: print(f"[bench] {message}", flush=True),
        )
    elif args.command == "plot":
        from .plots import plot_results

        for path in plot_results(args.csv, args.out):
            print(f"[plot] wrote {path}")
    else:
        names = list(DEMOS) if args.name == "all" else [args.name]
        for i, name in enumerate(names):
            if i:
                print()
            DEMOS[name]()
    return 0


if __name__ == "__main__":
    sys.exit(main())
