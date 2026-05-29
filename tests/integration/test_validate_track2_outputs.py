# pyright: reportMissingImports=false

from __future__ import annotations

import csv
import subprocess
import sys
from pathlib import Path

import pytest

from tests.fixtures.report_artifacts import write_synthetic_report_artifacts


def test_validator_accepts_rendered_final_artifacts(tmp_path):
    project_root = Path(__file__).resolve().parents[2]
    validator_script = project_root / "scripts" / "validate_track2_outputs.py"
    input_dir, report_path = _write_contract_artifacts(tmp_path)

    validate_result = _run_validator(project_root, validator_script, input_dir, report_path)

    assert validate_result.returncode == 0, validate_result.stdout + validate_result.stderr
    assert "VALIDATION PASSED" in validate_result.stdout


def test_validator_rejects_missing_figure(tmp_path):
    project_root = Path(__file__).resolve().parents[2]
    validator_script = project_root / "scripts" / "validate_track2_outputs.py"
    input_dir, report_path = _write_contract_artifacts(tmp_path)

    (report_path.parent / "figures" / "window_rates_1s.png").unlink()
    validate_result = _run_validator(project_root, validator_script, input_dir, report_path)

    assert validate_result.returncode == 1
    assert "VALIDATION_ERROR" in validate_result.stdout


@pytest.mark.parametrize(
    "stale_reference",
    [
        "window_metrics_5s.csv",
        "window_rates_5s.png",
        "1 秒与 5 秒窗口对比",
    ],
)
def test_validator_rejects_stale_five_second_report_references(tmp_path, stale_reference):
    project_root = Path(__file__).resolve().parents[2]
    validator_script = project_root / "scripts" / "validate_track2_outputs.py"
    input_dir, report_path = _write_contract_artifacts(tmp_path)
    report_path.write_text(report_path.read_text(encoding="utf-8") + f"\n{stale_reference}\n", encoding="utf-8")

    validate_result = _run_validator(project_root, validator_script, input_dir, report_path)

    assert validate_result.returncode == 1
    assert "stale 5s references" in validate_result.stdout


@pytest.mark.parametrize(
    "csv_name",
    [
        "window_metrics_1s.csv",
        "window_metrics_10s.csv",
        "window_metrics_30s.csv",
    ],
)
def test_validator_rejects_naive_or_non_utc_window_boundaries(tmp_path, csv_name):
    project_root = Path(__file__).resolve().parents[2]
    validator_script = project_root / "scripts" / "validate_track2_outputs.py"
    input_dir, report_path = _write_contract_artifacts(tmp_path)
    csv_path = input_dir / csv_name
    _rewrite_first_row(csv_path, {"start_utc": "2023-11-14T22:13:20.000000"})

    validate_result = _run_validator(project_root, validator_script, input_dir, report_path)

    assert validate_result.returncode == 1
    assert "timezone-aware UTC" in validate_result.stdout


def test_validator_rejects_inverted_utc_window_boundaries(tmp_path):
    project_root = Path(__file__).resolve().parents[2]
    validator_script = project_root / "scripts" / "validate_track2_outputs.py"
    input_dir, report_path = _write_contract_artifacts(tmp_path)
    _rewrite_first_row(
        input_dir / "window_metrics_10s.csv",
        {
            "start_utc": "2023-11-14T22:13:30.000000Z",
            "end_utc": "2023-11-14T22:13:20.000000Z",
        },
    )

    validate_result = _run_validator(project_root, validator_script, input_dir, report_path)

    assert validate_result.returncode == 1
    assert "start_utc < end_utc" in validate_result.stdout


def test_validator_rejects_missing_stable_granularity(tmp_path):
    project_root = Path(__file__).resolve().parents[2]
    validator_script = project_root / "scripts" / "validate_track2_outputs.py"
    input_dir, report_path = _write_contract_artifacts(tmp_path)
    _filter_rows(input_dir / "stable_windows.csv", lambda row: row["window_size_sec"] != "30")

    validate_result = _run_validator(project_root, validator_script, input_dir, report_path)

    assert validate_result.returncode == 1
    assert "stable_windows.csv must contain stable windows for exactly 1s, 10s, and 30s" in validate_result.stdout


def test_validator_rejects_wrong_granularity_comparison_set(tmp_path):
    project_root = Path(__file__).resolve().parents[2]
    validator_script = project_root / "scripts" / "validate_track2_outputs.py"
    input_dir, report_path = _write_contract_artifacts(tmp_path)
    _filter_rows(input_dir / "granularity_comparison.csv", lambda row: row["window_size_sec"] != "10")

    validate_result = _run_validator(project_root, validator_script, input_dir, report_path)

    assert validate_result.returncode == 1
    assert "granularity_comparison.csv must contain exactly 1s, 10s, and 30s rows" in validate_result.stdout


def _write_contract_artifacts(tmp_path: Path) -> tuple[Path, Path]:
    input_dir = tmp_path / "results" / "final_run"
    report_dir = tmp_path / "reports"
    figures_dir = report_dir / "figures"
    report_path = report_dir / "track2_attack_window_analysis.md"
    write_synthetic_report_artifacts(input_dir, figures_dir)
    _write_contract_report(input_dir, report_path)
    return input_dir, report_path


def _write_contract_report(input_dir: Path, report_path: Path) -> None:
    report_path.parent.mkdir(parents=True, exist_ok=True)
    csv_links = [
        "window_metrics_1s.csv",
        "window_metrics_10s.csv",
        "window_metrics_30s.csv",
        "abnormal_periods.csv",
        "stable_windows.csv",
        "granularity_comparison.csv",
        "abnormal_vs_stable_comparison.csv",
        "top_sessions_abnormal_periods.csv",
        "snippet_reference_summary.csv",
    ]
    figure_links = [
        "window_rates_1s.png",
        "window_rates_10s.png",
        "window_rates_30s.png",
        "protocol_mix_abnormal_vs_stable.png",
        "packet_length_distribution_abnormal_vs_stable.png",
    ]
    lines = [
        "# 赛道二：攻击窗口定位与异常分析",
        "",
        "本报告使用 UTC 时间窗口和 1s / 10s / 30s 粒度工件。",
        "",
        "## 指标说明",
        "",
        *[f"- [{name}](../results/final_run/{name})" for name in csv_links],
        "",
        "## 异常时间窗口定位",
        "",
        "- 异常窗口使用 start_utc/end_utc 定位。",
        "",
        "## 异常窗口与平稳窗口对比",
        "",
        "- 平稳窗口覆盖 1s、10s、30s。",
        "",
        "## 窗口粒度敏感性分析",
        "",
        "| 窗口粒度 | 异常周期数 |",
        "| --- | ---: |",
        "| 1 秒 | 2 |",
        "| 10 秒 | 2 |",
        "| 30 秒 | 2 |",
        "",
        "## TCP、ICMP、UDP 与大流会话影响",
        "",
        "- labeled snippets 只作为参考签名。",
        "",
        "## 结论",
        "",
        "- Validator fixture has no obsolete five-second links.",
        "",
        *[f"![{name}](figures/{name})" for name in figure_links],
        "",
    ]
    report_path.write_text("\n".join(lines), encoding="utf-8")


def _run_validator(project_root: Path, validator_script: Path, input_dir: Path, report_path: Path):
    return subprocess.run(
        [
            sys.executable,
            str(validator_script),
            "--output-dir",
            str(input_dir),
            "--report",
            str(report_path),
        ],
        cwd=project_root,
        capture_output=True,
        text=True,
        check=False,
    )


def _rewrite_first_row(csv_path: Path, updates: dict[str, str]) -> None:
    with csv_path.open(newline="", encoding="utf-8") as csv_file:
        reader = csv.DictReader(csv_file)
        fieldnames = list(reader.fieldnames or [])
        rows = list(reader)
    rows[0].update(updates)
    with csv_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def _filter_rows(csv_path: Path, keep_row) -> None:
    with csv_path.open(newline="", encoding="utf-8") as csv_file:
        reader = csv.DictReader(csv_file)
        fieldnames = list(reader.fieldnames or [])
        rows = [row for row in reader if keep_row(row)]
    with csv_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
