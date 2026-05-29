# pyright: reportMissingImports=false

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

from track2_analysis.figures import REQUIRED_FIGURE_NAMES
from track2_analysis.snippet_reference import LABEL_DIRECTORY_MAP
from tests.fixtures.synthetic_pcaps import write_mixed_attack_pcap


def test_default_cli_runs_full_pipeline_from_synthetic_inputs(tmp_path):
    project_root = Path(__file__).resolve().parents[2]
    script_path = project_root / "scripts" / "run_track2_analysis.py"
    pcap_path = write_mixed_attack_pcap(tmp_path)
    labels_root = _write_synthetic_label_tree(tmp_path, pcap_path)
    output_dir = tmp_path / "results" / "final_run"
    figures_dir = tmp_path / "reports" / "figures"

    result = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--pcap",
            str(pcap_path),
            "--labels-root",
            str(labels_root),
            "--output-dir",
            str(output_dir),
            "--figures-dir",
            str(figures_dir),
            "--sample-per-class",
            "1",
        ],
        cwd=project_root,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert "Starting full Track 2 analysis" in result.stdout
    assert "Wrote 1s window metrics" in result.stdout
    assert "Wrote 10s window metrics" in result.stdout
    assert "Wrote 30s window metrics" in result.stdout
    assert "Wrote 5s window metrics" not in result.stdout
    assert "Full Track 2 analysis complete" in result.stdout
    for csv_name in (
        "window_metrics_1s.csv",
        "window_metrics_10s.csv",
        "window_metrics_30s.csv",
        "snippet_reference_summary.csv",
        "abnormal_periods.csv",
        "stable_windows.csv",
        "granularity_comparison.csv",
        "abnormal_vs_stable_comparison.csv",
        "top_sessions_abnormal_periods.csv",
    ):
        assert (output_dir / csv_name).exists(), csv_name
    assert (output_dir / "environment.json").exists()
    for figure_name in REQUIRED_FIGURE_NAMES:
        assert (figures_dir / figure_name).stat().st_size > 10_000


def _write_synthetic_label_tree(tmp_path: Path, source_pcap: Path) -> Path:
    labels_root = tmp_path / "labels"
    for (category, directory_name), label in LABEL_DIRECTORY_MAP.items():
        label_dir = labels_root / "train" / category / directory_name
        label_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source_pcap, label_dir / f"{label}.pcap")
    return labels_root
