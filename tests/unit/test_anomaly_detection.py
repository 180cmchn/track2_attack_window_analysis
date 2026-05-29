# pyright: reportMissingImports=false

from __future__ import annotations

import csv
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from track2_analysis.anomaly_detection import (
    ABNORMAL_PERIOD_CSV_COLUMNS,
    GRANULARITY_COMPARISON_CSV_COLUMNS,
    STABLE_WINDOW_CSV_COLUMNS,
    WindowMetricRow,
    analyze_window_granularity,
    compute_metric_thresholds,
    export_anomaly_detection,
    iqr_threshold,
    read_window_metrics_csv,
    robust_mad_z_scores,
)


BASE_TIME = 1_700_000_000.0


def test_robust_mad_and_iqr_helpers_flag_high_side_outliers():
    values = [10, 10, 10, 10, 100]

    scores = robust_mad_z_scores(values)
    threshold = iqr_threshold(values, multiplier=3.0)

    assert scores[:4] == [0.0, 0.0, 0.0, 0.0]
    assert scores[-1] >= 6.0
    assert threshold == 10.0


def test_short_spike_detection_produces_short_spike_reason_code():
    windows = [_metric_window(index, packet_count=10, byte_count=1_000) for index in range(10)]
    windows.append(
        _metric_window(
            10,
            packet_count=100,
            byte_count=10_000,
            unique_sessions=20,
            syn_count=80,
        )
    )
    windows.append(_metric_window(11, packet_count=11, byte_count=1_100))

    result = analyze_window_granularity(windows)

    assert any("short_spike" in period.reason_code for period in result.abnormal_periods)
    spike_period = next(period for period in result.abnormal_periods if "short_spike" in period.reason_code)
    assert spike_period.start_window_index == 10
    assert spike_period.end_window_index == 10
    assert spike_period.max_packet_count == 100
    assert spike_period.max_score >= 6.0


def test_sustained_flow_detection_produces_sustained_large_flow_reason_code():
    one_second = [_metric_window(index, packet_count=10, byte_count=1_000) for index in range(16)]
    for index in (6, 7, 8):
        one_second[index] = _metric_window(index, packet_count=20, byte_count=20_000)

    ten_second = [
        _metric_window(index, window_size_sec=10, packet_count=100, byte_count=10_000)
        for index in range(10)
    ]
    for index in (3, 4):
        ten_second[index] = _metric_window(
            index,
            window_size_sec=10,
            packet_count=220,
            byte_count=160_000,
        )

    one_second_result = analyze_window_granularity(one_second)
    ten_second_result = analyze_window_granularity(ten_second)

    one_second_period = next(
        period for period in one_second_result.abnormal_periods if "sustained_large_flow" in period.reason_code
    )
    ten_second_period = next(
        period for period in ten_second_result.abnormal_periods if "sustained_large_flow" in period.reason_code
    )
    assert (one_second_period.start_window_index, one_second_period.end_window_index) == (6, 8)
    assert (ten_second_period.start_window_index, ten_second_period.end_window_index) == (3, 4)
    assert one_second_period.start_utc == _utc_at_relative_second(6.0)
    assert one_second_period.end_utc == _utc_at_relative_second(9.0)
    assert ten_second_period.start_utc == _utc_at_relative_second(30.0)
    assert ten_second_period.end_utc == _utc_at_relative_second(50.0)
    assert one_second_result.scored_windows[6].start_utc == _utc_at_relative_second(6.0)
    assert one_second_result.scored_windows[8].end_utc == _utc_at_relative_second(9.0)


def test_abnormal_windows_separated_by_one_window_are_merged_into_one_episode():
    windows = [_metric_window(index, packet_count=10, byte_count=1_000) for index in range(8)]
    windows[3] = _metric_window(3, packet_count=100, byte_count=10_000)
    windows[5] = _metric_window(5, packet_count=95, byte_count=9_500)

    result = analyze_window_granularity(windows)

    assert len(result.abnormal_periods) == 1
    period = result.abnormal_periods[0]
    assert period.start_window_index == 3
    assert period.end_window_index == 5
    assert period.window_count == 3
    assert "short_spike" in period.reason_code


def test_thresholds_are_computed_separately_for_one_and_ten_second_granularities():
    one_second = [_metric_window(index, packet_count=10, byte_count=1_000) for index in range(8)]
    ten_second = [
        _metric_window(index, window_size_sec=10, packet_count=100, byte_count=10_000)
        for index in range(8)
    ]

    one_second_thresholds = compute_metric_thresholds(one_second)
    ten_second_thresholds = compute_metric_thresholds(ten_second)

    assert one_second_thresholds["packet_count"].median == 10.0
    assert ten_second_thresholds["packet_count"].median == 100.0
    assert one_second_thresholds["packet_count"].short_spike_threshold != ten_second_thresholds[
        "packet_count"
    ].short_spike_threshold


def test_anomaly_export_writes_required_csv_schemas(tmp_path):
    one_second = [_metric_window(index, packet_count=10, byte_count=1_000) for index in range(8)]
    one_second[4] = _metric_window(4, packet_count=100, byte_count=10_000)
    ten_second = [
        _metric_window(index, window_size_sec=10, packet_count=100, byte_count=10_000)
        for index in range(8)
    ]
    ten_second[2] = _metric_window(2, window_size_sec=10, packet_count=300, byte_count=100_000)
    thirty_second = [
        _metric_window(index, window_size_sec=30, packet_count=300, byte_count=30_000)
        for index in range(8)
    ]
    thirty_second[2] = _metric_window(2, window_size_sec=30, packet_count=900, byte_count=300_000)

    exported = export_anomaly_detection({1: one_second, 10: ten_second, 30: thirty_second}, tmp_path)

    assert set(exported) == {"abnormal_periods", "stable_windows", "granularity_comparison"}
    assert _csv_header(exported["abnormal_periods"]) == ABNORMAL_PERIOD_CSV_COLUMNS
    assert _csv_header(exported["stable_windows"]) == STABLE_WINDOW_CSV_COLUMNS
    assert _csv_header(exported["granularity_comparison"]) == GRANULARITY_COMPARISON_CSV_COLUMNS
    with exported["granularity_comparison"].open(newline="", encoding="utf-8") as csv_file:
        rows = list(csv.DictReader(csv_file))
    assert {row["window_size_sec"] for row in rows} == {"1", "10", "30"}
    assert {row["conclusion_consistent"] for row in rows} == {"True"}
    with exported["abnormal_periods"].open(newline="", encoding="utf-8") as csv_file:
        abnormal_rows = list(csv.DictReader(csv_file))
    with exported["stable_windows"].open(newline="", encoding="utf-8") as csv_file:
        stable_rows = list(csv.DictReader(csv_file))
    one_second_period = next(row for row in abnormal_rows if row["window_size_sec"] == "1")
    assert one_second_period["start_utc"] == _utc_at_relative_second(4.0)
    assert one_second_period["end_utc"] == _utc_at_relative_second(5.0)
    assert all(
        row["start_utc"] == _utc_at_relative_second(float(row["start_rel_sec"]))
        and row["end_utc"] == _utc_at_relative_second(float(row["end_rel_sec"]))
        for row in stable_rows
    )


def test_window_metric_rows_load_utc_boundaries_from_csv(tmp_path):
    metrics_path = tmp_path / "window_metrics_10s.csv"
    _write_window_metrics(
        metrics_path,
        [_metric_window(2, window_size_sec=10, packet_count=100, byte_count=10_000)],
    )

    rows = read_window_metrics_csv(metrics_path)

    assert len(rows) == 1
    assert rows[0].start_utc == _utc_at_relative_second(20.0)
    assert rows[0].end_utc == _utc_at_relative_second(30.0)
    assert rows[0].start == 20.0
    assert rows[0].end == 30.0
    assert rows[0].index == 2
    assert rows[0].total_bytes == 10_000


def test_cli_detect_anomalies_consumes_existing_window_metrics(tmp_path):
    project_root = Path(__file__).resolve().parents[2]
    script_path = project_root / "scripts" / "run_track2_analysis.py"
    metrics_dir = tmp_path / "metrics"
    output_dir = tmp_path / "anomaly_exports"
    one_second = [_metric_window(index, packet_count=10, byte_count=1_000) for index in range(8)]
    one_second[4] = _metric_window(4, packet_count=100, byte_count=10_000)
    ten_second = [
        _metric_window(index, window_size_sec=10, packet_count=100, byte_count=10_000)
        for index in range(8)
    ]
    ten_second[3] = _metric_window(3, window_size_sec=10, packet_count=300, byte_count=100_000)
    thirty_second = [
        _metric_window(index, window_size_sec=30, packet_count=300, byte_count=30_000)
        for index in range(8)
    ]
    thirty_second[2] = _metric_window(2, window_size_sec=30, packet_count=900, byte_count=300_000)
    _write_window_metrics(metrics_dir / "window_metrics_1s.csv", one_second)
    _write_window_metrics(metrics_dir / "window_metrics_10s.csv", ten_second)
    _write_window_metrics(metrics_dir / "window_metrics_30s.csv", thirty_second)

    result = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--detect-anomalies",
            "--input-dir",
            str(metrics_dir),
            "--output-dir",
            str(output_dir),
            "--window-sizes",
            "1",
            "10",
            "30",
        ],
        cwd=project_root,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert "abnormal_periods" in result.stdout
    assert "stable_windows" in result.stdout
    assert "granularity_comparison" in result.stdout
    assert _csv_header(output_dir / "abnormal_periods.csv") == ABNORMAL_PERIOD_CSV_COLUMNS
    assert _csv_header(output_dir / "stable_windows.csv") == STABLE_WINDOW_CSV_COLUMNS
    assert _csv_header(output_dir / "granularity_comparison.csv") == GRANULARITY_COMPARISON_CSV_COLUMNS
    with (output_dir / "abnormal_periods.csv").open(newline="", encoding="utf-8") as csv_file:
        abnormal_rows = list(csv.DictReader(csv_file))
    one_second_period = next(row for row in abnormal_rows if row["window_size_sec"] == "1")
    assert one_second_period["start_utc"] == _utc_at_relative_second(4.0)
    assert one_second_period["end_utc"] == _utc_at_relative_second(5.0)


def _csv_header(csv_path) -> list[str]:
    with csv_path.open(newline="", encoding="utf-8") as csv_file:
        return next(csv.reader(csv_file))


def _write_window_metrics(csv_path: Path, windows: list[WindowMetricRow]) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "window_size_sec",
        "window_index",
        "start_utc",
        "end_utc",
        "start_rel_sec",
        "end_rel_sec",
        "packet_count",
        "byte_count",
        "pps",
        "bps",
        "unique_sessions",
        "syn_count",
        "icmp_packets",
        "top_session_bytes",
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        writer.writeheader()
        for window in windows:
            writer.writerow(_window_metric_csv_row(window, fieldnames))


def _window_metric_csv_row(window: WindowMetricRow, fieldnames: list[str]) -> dict[str, object]:
    row = {field: getattr(window, field) for field in fieldnames if hasattr(window, field)}
    row["start_utc"] = _utc_at_relative_second(window.start_rel_sec)
    row["end_utc"] = _utc_at_relative_second(window.end_rel_sec)
    return row


def _metric_window(
    window_index: int,
    *,
    window_size_sec: int = 1,
    packet_count: int,
    byte_count: int,
    unique_sessions: int = 1,
    syn_count: int = 0,
    icmp_packets: int = 0,
    top_session_bytes: int | None = None,
) -> WindowMetricRow:
    start_rel_sec = float(window_index * window_size_sec)
    end_rel_sec = float((window_index + 1) * window_size_sec)
    return WindowMetricRow(
        window_size_sec=window_size_sec,
        window_index=window_index,
        start_rel_sec=start_rel_sec,
        end_rel_sec=end_rel_sec,
        packet_count=packet_count,
        byte_count=byte_count,
        pps=packet_count / window_size_sec,
        bps=byte_count * 8 / window_size_sec,
        unique_sessions=unique_sessions,
        syn_count=syn_count,
        icmp_packets=icmp_packets,
        top_session_bytes=byte_count if top_session_bytes is None else top_session_bytes,
        start_utc=_utc_at_relative_second(start_rel_sec),
        end_utc=_utc_at_relative_second(end_rel_sec),
    )


def _utc_at_relative_second(relative_second: float) -> str:
    return datetime.fromtimestamp(
        BASE_TIME + relative_second,
        tz=timezone.utc,
    ).isoformat(timespec="microseconds").replace("+00:00", "Z")
