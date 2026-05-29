# pyright: reportMissingImports=false

from __future__ import annotations

import csv
import os
import subprocess
import sys
from pathlib import Path

from track2_analysis.windowing import WINDOW_CSV_COLUMNS
from tests.fixtures.synthetic_pcaps import write_mixed_attack_pcap


def test_synthetic_window_metric_exports_have_stable_schema(tmp_path):
    project_root = Path(__file__).resolve().parents[2]
    script_path = project_root / "scripts" / "run_track2_analysis.py"
    pcap_path = write_mixed_attack_pcap(tmp_path)
    output_dir = tmp_path / "window_exports"

    result = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--pcap",
            str(pcap_path),
            "--output-dir",
            str(output_dir),
            "--window-sizes",
            "1",
            "10",
            "30",
            "--export-window-metrics",
        ],
        cwd=project_root,
        capture_output=True,
        text=True,
        env={**os.environ, "TZ": "Asia/Shanghai"},
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert "window_metrics_1s.csv" in result.stdout
    assert "window_metrics_10s.csv" in result.stdout
    assert "window_metrics_30s.csv" in result.stdout

    _assert_csv_schema_and_row_count(
        output_dir / "window_metrics_1s.csv",
        expected_rows=10,
        expected_first_utc=("2023-11-14T22:13:20.000000Z", "2023-11-14T22:13:21.000000Z"),
    )
    _assert_csv_schema_and_row_count(
        output_dir / "window_metrics_10s.csv",
        expected_rows=1,
        expected_first_utc=("2023-11-14T22:13:20.000000Z", "2023-11-14T22:13:30.000000Z"),
    )
    _assert_csv_schema_and_row_count(
        output_dir / "window_metrics_30s.csv",
        expected_rows=1,
        expected_first_utc=("2023-11-14T22:13:20.000000Z", "2023-11-14T22:13:50.000000Z"),
    )


def _assert_csv_schema_and_row_count(
    csv_path: Path,
    *,
    expected_rows: int,
    expected_first_utc: tuple[str, str],
) -> None:
    assert csv_path.exists()
    with csv_path.open(newline="", encoding="utf-8") as csv_file:
        reader = csv.reader(csv_file)
        header = next(reader)
        rows = list(reader)

    assert header == WINDOW_CSV_COLUMNS
    assert len(rows) == expected_rows
    first_row = dict(zip(header, rows[0], strict=True))
    assert (first_row["start_utc"], first_row["end_utc"]) == expected_first_utc
    assert first_row["start_utc"].endswith("Z")
    assert first_row["end_utc"].endswith("Z")
    assert first_row["start_rel_sec"] == "0.0"
