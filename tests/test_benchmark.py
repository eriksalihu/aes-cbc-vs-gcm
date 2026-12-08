"""The benchmark engine and the plots, run on a tiny configuration."""

import csv
import json

from aes_compare.__main__ import main
from aes_compare.benchmark import CSV_FIELDS, run_benchmark, size_label
from aes_compare.plots import plot_results

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def test_benchmark_writes_tidy_results_and_plots(tmp_path):
    rows = run_benchmark(sizes=[64, 1024], repeats=1, min_time=0.001, seed=1, out_dir=tmp_path)
    assert len(rows) == 24

    with (tmp_path / "benchmark.csv").open(newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        csv_rows = list(reader)
    assert tuple(reader.fieldnames) == CSV_FIELDS
    assert len(csv_rows) == 24  # 6 variants x 2 operations x 2 sizes
    assert len({row["variant"] for row in csv_rows}) == 6
    assert all(float(row["throughput_mib_s"]) > 0 for row in csv_rows)

    env = json.loads((tmp_path / "environment.json").read_text(encoding="utf-8"))
    expected_keys = {
        "timestamp_utc",
        "python",
        "cryptography",
        "openssl_cryptography",
        "cpu_model",
        "cpu_flags",
    }
    assert expected_keys <= env.keys()
    payload = json.loads((tmp_path / "benchmark.json").read_text(encoding="utf-8"))
    assert len(payload["results"]) == 24
    markdown = (tmp_path / "benchmark.md").read_text(encoding="utf-8")
    assert "## Large-message throughput" in markdown and "## Per-message overhead" in markdown

    for path in plot_results(tmp_path / "benchmark.csv", tmp_path):
        assert path.exists() and path.read_bytes()[:8] == PNG_SIGNATURE


def test_cli_bench_and_plot(tmp_path, capsys):
    bench_args = ["bench", "--sizes", "64", "--repeats", "1", "--min-time", "0.001"]
    assert main([*bench_args, "--out", str(tmp_path)]) == 0
    assert main(["plot", "--csv", str(tmp_path / "benchmark.csv"), "--out", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "[bench]" in out and "[plot] wrote" in out
    assert (tmp_path / "overhead.png").exists()


def test_size_label():
    assert [size_label(n) for n in (64, 1024, 16384, 262144, 1048576, 16777216, 1000)] == [
        "64 B",
        "1 KiB",
        "16 KiB",
        "256 KiB",
        "1 MiB",
        "16 MiB",
        "1000 B",
    ]
