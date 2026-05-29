# pyright: reportMissingImports=false

from __future__ import annotations

import csv
import subprocess
import sys
from pathlib import Path

from track2_analysis.snippet_reference import LABEL_ORDER


REAL_LABEL_ROOT = Path("/Users/chn/Downloads/实验三基础任务数据集/基础任务数据集")


def test_real_label_tree_bounded_snippet_reference_export(tmp_path):
    assert REAL_LABEL_ROOT.exists(), f"missing real label root: {REAL_LABEL_ROOT}"
    project_root = Path(__file__).resolve().parents[2]
    script_path = project_root / "scripts" / "run_track2_analysis.py"
    output_dir = tmp_path / "smoke"

    result = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--export-snippet-reference",
            "--labels-root",
            str(REAL_LABEL_ROOT),
            "--output-dir",
            str(output_dir),
            "--sample-per-class",
            "2",
            "--seed",
            "42",
        ],
        cwd=project_root,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert "snippet_reference_summary.csv" in result.stdout

    summary_path = output_dir / "snippet_reference_summary.csv"
    assert summary_path.exists()
    with summary_path.open(newline="", encoding="utf-8") as csv_file:
        rows = list(csv.DictReader(csv_file))

    assert len(rows) == 4
    assert [row["label"] for row in rows] == list(LABEL_ORDER)
    assert {row["split"] for row in rows} == {"combined"}
    assert {int(row["sample_count"]) for row in rows} == {2}
