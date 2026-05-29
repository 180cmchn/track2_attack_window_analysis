# pyright: reportMissingImports=false

from __future__ import annotations

import csv
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import matplotlib.dates as mdates
import pytest

from track2_analysis import figures
from track2_analysis.anomaly_detection import ABNORMAL_PERIOD_CSV_COLUMNS
from track2_analysis.comparison import COMPARISON_CSV_COLUMNS
from track2_analysis.figures import generate_required_figures
from track2_analysis.windowing import WINDOW_CSV_COLUMNS


BASE_TIME = 1_700_000_000.0
EXPECTED_FIGURE_NAMES = (
    "window_rates_1s.png",
    "window_rates_10s.png",
    "window_rates_30s.png",
    "protocol_mix_abnormal_vs_stable.png",
    "packet_length_distribution_abnormal_vs_stable.png",
)


def test_cli_generates_required_static_figures_from_synthetic_csvs(tmp_path):
    project_root = Path(__file__).resolve().parents[2]
    script_path = project_root / "scripts" / "run_track2_analysis.py"
    input_dir = tmp_path / "figure_inputs"
    figures_dir = tmp_path / "figures"

    _write_window_metrics(input_dir / "window_metrics_1s.csv", window_size_sec=1, row_count=90)
    _write_window_metrics(input_dir / "window_metrics_10s.csv", window_size_sec=10, row_count=12)
    _write_window_metrics(input_dir / "window_metrics_30s.csv", window_size_sec=30, row_count=4)
    _write_abnormal_periods(input_dir / "abnormal_periods.csv")
    _write_comparison(input_dir / "abnormal_vs_stable_comparison.csv")

    env = {**os.environ, "MPLBACKEND": "Agg"}
    result = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--generate-figures",
            "--input-dir",
            str(input_dir),
            "--figures-dir",
            str(figures_dir),
            "--window-sizes",
            "1",
            "10",
            "30",
        ],
        cwd=project_root,
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    for figure_name in EXPECTED_FIGURE_NAMES:
        figure_path = figures_dir / figure_name
        assert figure_name in result.stdout
        assert figure_path.exists(), figure_name
        assert figure_path.stat().st_size > 10_000, figure_name


def test_window_rate_figure_uses_utc_midpoints_and_abnormal_spans(tmp_path, monkeypatch):
    input_dir = tmp_path / "figure_inputs"
    figures_dir = tmp_path / "figures"
    figure_path = figures_dir / "window_rates_10s.png"
    captured = {}

    _write_window_metrics(input_dir / "window_metrics_10s.csv", window_size_sec=10, row_count=12)
    _write_abnormal_periods(input_dir / "abnormal_periods.csv")

    def capture_figure(fig, output_path):
        captured["fig"] = fig
        captured["output_path"] = output_path

    monkeypatch.setattr(figures, "_save_and_close", capture_figure)

    periods = figures._read_abnormal_periods(input_dir / "abnormal_periods.csv")
    figures._plot_window_rates(input_dir / "window_metrics_10s.csv", periods, figure_path, 10)

    assert captured["output_path"] == figure_path
    axis = captured["fig"].axes[0]
    x_values = axis.lines[0].get_xdata()
    assert x_values[0] == datetime.fromtimestamp(BASE_TIME + 5, tz=timezone.utc)
    assert x_values[1] == datetime.fromtimestamp(BASE_TIME + 15, tz=timezone.utc)
    assert axis.get_title() == "Traffic rate metrics over UTC time (10s windows)"
    assert captured["fig"].axes[-1].get_xlabel() == "UTC time"

    first_span = axis.patches[0]
    expected_start = mdates.date2num(datetime.fromtimestamp(BASE_TIME + 20, tz=timezone.utc))
    expected_end = mdates.date2num(datetime.fromtimestamp(BASE_TIME + 40, tz=timezone.utc))
    actual_start = first_span.get_x()
    actual_end = first_span.get_x() + first_span.get_width()
    assert actual_start == pytest.approx(expected_start)
    assert actual_end == pytest.approx(expected_end)


def test_generate_required_figures_rejects_window_metrics_without_utc_columns(tmp_path):
    input_dir = tmp_path / "figure_inputs"
    figures_dir = tmp_path / "figures"
    _write_window_metrics_without_utc(input_dir / "window_metrics_1s.csv", window_size_sec=1, row_count=4)
    _write_abnormal_periods(input_dir / "abnormal_periods.csv")
    _write_comparison(input_dir / "abnormal_vs_stable_comparison.csv")

    with pytest.raises(ValueError, match="missing required columns: .*start_utc.*end_utc"):
        generate_required_figures(input_dir, figures_dir)


def test_generate_required_figures_rejects_abnormal_periods_without_utc_columns(tmp_path):
    input_dir = tmp_path / "figure_inputs"
    figures_dir = tmp_path / "figures"
    _write_abnormal_periods_without_utc(input_dir / "abnormal_periods.csv")

    with pytest.raises(ValueError, match="missing required columns: .*start_utc.*end_utc"):
        generate_required_figures(input_dir, figures_dir)


def _write_window_metrics(csv_path: Path, *, window_size_sec: int, row_count: int) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=WINDOW_CSV_COLUMNS)
        writer.writeheader()
        for window_index in range(row_count):
            writer.writerow(_window_row(window_size_sec, window_index))


def _write_window_metrics_without_utc(csv_path: Path, *, window_size_sec: int, row_count: int) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [name for name in WINDOW_CSV_COLUMNS if name not in {"start_utc", "end_utc"}]
    with csv_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        writer.writeheader()
        for window_index in range(row_count):
            row = _window_row(window_size_sec, window_index)
            writer.writerow({field: row[field] for field in fieldnames})


def _write_abnormal_periods(csv_path: Path) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    rows = [
        _abnormal_period("1s-001", 1, 24, 35, "short_spike"),
        _abnormal_period("1s-002", 1, 62, 70, "sustained_large_flow"),
        _abnormal_period("10s-001", 10, 2, 3, "short_spike"),
        _abnormal_period("10s-002", 10, 6, 7, "sustained_large_flow"),
        _abnormal_period("30s-001", 30, 0, 1, "short_spike"),
        _abnormal_period("30s-002", 30, 2, 2, "sustained_large_flow"),
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=ABNORMAL_PERIOD_CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)


def _write_abnormal_periods_without_utc(csv_path: Path) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [name for name in ABNORMAL_PERIOD_CSV_COLUMNS if name not in {"start_utc", "end_utc"}]
    rows = [
        _abnormal_period("10s-001", 10, 2, 3, "short_spike"),
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({field: row[field] for field in fieldnames})


def _write_comparison(csv_path: Path) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    protocol_rows = [
        _comparison_row("protocol_distribution", "packet_share", "TCP", 0.72, 0.44, 720, 440),
        _comparison_row("protocol_distribution", "packet_share", "UDP", 0.16, 0.34, 160, 340),
        _comparison_row("protocol_distribution", "packet_share", "ICMP", 0.09, 0.12, 90, 120),
        _comparison_row("protocol_distribution", "packet_share", "OTHER", 0.03, 0.10, 30, 100),
    ]
    length_rows = [
        _comparison_row("packet_length", "avg_pkt_len_mean", "avg_pkt_len", 860.0, 460.0),
        _comparison_row("packet_length", "min_pkt_len_min", "min_pkt_len", 60.0, 54.0),
        _comparison_row("packet_length", "max_pkt_len_max", "max_pkt_len", 1514.0, 900.0),
        _comparison_row("packet_length", "p50_pkt_len_mean", "p50_pkt_len", 780.0, 410.0),
        _comparison_row("packet_length", "p90_pkt_len_mean", "p90_pkt_len", 1320.0, 720.0),
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=COMPARISON_CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(protocol_rows + length_rows)


def _window_row(window_size_sec: int, window_index: int) -> dict[str, object]:
    start_rel_sec = float(window_index * window_size_sec)
    end_rel_sec = float((window_index + 1) * window_size_sec)
    seasonal = (window_index % 9) * 3
    abnormal_bonus = _abnormal_bonus(window_size_sec, window_index)
    packet_count = 40 + seasonal + abnormal_bonus
    byte_count = packet_count * (140 + (window_index % 5) * 20 + abnormal_bonus // 3)
    tcp_packets = int(packet_count * (0.55 if abnormal_bonus else 0.42))
    udp_packets = int(packet_count * (0.24 if abnormal_bonus else 0.34))
    icmp_packets = int(packet_count * (0.14 if abnormal_bonus else 0.16))
    other_packets = packet_count - tcp_packets - udp_packets - icmp_packets

    return {
        "window_size_sec": window_size_sec,
        "window_index": window_index,
        "start_utc": _utc_at_relative_second(start_rel_sec),
        "end_utc": _utc_at_relative_second(end_rel_sec),
        "start_rel_sec": start_rel_sec,
        "end_rel_sec": end_rel_sec,
        "packet_count": packet_count,
        "byte_count": byte_count,
        "pps": packet_count / window_size_sec,
        "bps": byte_count * 8 / window_size_sec,
        "tcp_packets": tcp_packets,
        "udp_packets": udp_packets,
        "icmp_packets": icmp_packets,
        "other_packets": other_packets,
        "tcp_ratio": tcp_packets / packet_count,
        "udp_ratio": udp_packets / packet_count,
        "icmp_ratio": icmp_packets / packet_count,
        "other_ratio": other_packets / packet_count,
        "syn_count": max(1, tcp_packets // 8),
        "ack_count": max(1, tcp_packets // 3),
        "rst_count": 1 if abnormal_bonus else 0,
        "fin_count": 1,
        "icmp_echo_request_count": icmp_packets // 2,
        "icmp_echo_reply_count": icmp_packets // 2,
        "avg_pkt_len": byte_count / packet_count,
        "min_pkt_len": 54,
        "max_pkt_len": 1514 if abnormal_bonus else 900,
        "p50_pkt_len": 760 if abnormal_bonus else 420,
        "p90_pkt_len": 1320 if abnormal_bonus else 720,
        "unique_sessions": 8 + (window_index % 4),
        "top_session": f"TCP|10.0.0.{window_index % 20 + 1}|10.0.1.10|4000|443",
        "top_session_packets": max(1, packet_count // 3),
        "top_session_bytes": max(1, byte_count // 3),
    }


def _abnormal_bonus(window_size_sec: int, window_index: int) -> int:
    if window_size_sec == 1 and 24 <= window_index <= 35:
        return 90
    if window_size_sec == 1 and 62 <= window_index <= 70:
        return 70
    if window_size_sec == 10 and 2 <= window_index <= 3:
        return 120
    if window_size_sec == 10 and 6 <= window_index <= 7:
        return 95
    if window_size_sec == 30 and 0 <= window_index <= 1:
        return 135
    if window_size_sec == 30 and window_index == 2:
        return 110
    return 0


def _abnormal_period(
    period_id: str,
    window_size_sec: int,
    start_window_index: int,
    end_window_index: int,
    reason_code: str,
) -> dict[str, object]:
    start_rel_sec = float(start_window_index * window_size_sec)
    end_rel_sec = float((end_window_index + 1) * window_size_sec)
    row = {
        "period_id": period_id,
        "window_size_sec": window_size_sec,
        "start_rel_sec": start_rel_sec,
        "end_rel_sec": end_rel_sec,
        "start_window_index": start_window_index,
        "end_window_index": end_window_index,
        "window_count": end_window_index - start_window_index + 1,
        "reason_code": reason_code,
        "max_score": 12.5,
        "max_pps": 180.0,
        "max_bps": 1_400_000.0,
        "max_packet_count": 180,
        "max_top_session_bytes": 90_000,
    }
    if "start_utc" in ABNORMAL_PERIOD_CSV_COLUMNS:
        row["start_utc"] = _utc_at_relative_second(start_rel_sec)
        row["end_utc"] = _utc_at_relative_second(end_rel_sec)
    return row


def _comparison_row(
    metric_group: str,
    metric_name: str,
    comparison_item: str,
    abnormal_value: float,
    stable_value: float,
    abnormal_count: int | str = "",
    stable_count: int | str = "",
) -> dict[str, object]:
    return {
        "metric_group": metric_group,
        "metric_name": metric_name,
        "comparison_item": comparison_item,
        "abnormal_value": abnormal_value,
        "stable_value": stable_value,
        "delta": abnormal_value - stable_value,
        "ratio": abnormal_value / stable_value if stable_value else "",
        "abnormal_count": abnormal_count,
        "stable_count": stable_count,
        "abnormal_window_count": 24,
        "stable_window_count": 24,
        "notes": "Synthetic deterministic figure fixture.",
    }


def _utc_at_relative_second(relative_second: float) -> str:
    return datetime.fromtimestamp(
        BASE_TIME + relative_second,
        tz=timezone.utc,
    ).isoformat(timespec="microseconds").replace("+00:00", "Z")
