# pyright: reportMissingImports=false

from __future__ import annotations

import csv
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from track2_analysis.anomaly_detection import ABNORMAL_PERIOD_CSV_COLUMNS, STABLE_WINDOW_CSV_COLUMNS
from track2_analysis.comparison import TOP_SESSIONS_CSV_COLUMNS, summarize_top_sessions_by_abnormal_period
from track2_analysis.windowing import WINDOW_CSV_COLUMNS


BASE_TIME = 1_700_000_000.0


def test_top_session_summary_uses_deterministic_rank_ties():
    rows = summarize_top_sessions_by_abnormal_period(
        [
            _window_row(
                0,
                top_session="TCP|10.0.0.2|10.0.0.3|2222|443",
                top_session_packets=5,
                top_session_bytes=500,
            ),
            _window_row(
                1,
                top_session="TCP|10.0.0.1|10.0.0.3|1111|443",
                top_session_packets=5,
                top_session_bytes=500,
            ),
            _window_row(
                2,
                top_session="UDP|10.0.0.4|10.0.0.5|5300|53",
                top_session_packets=4,
                top_session_bytes=800,
            ),
        ],
        [
            {
                "period_id": "1s-001",
                "window_size_sec": "1",
                "start_window_index": "0",
                "end_window_index": "2",
            }
        ],
    )

    assert [row["session_key"] for row in rows] == [
        "TCP|10.0.0.1|10.0.0.3|1111|443",
        "TCP|10.0.0.2|10.0.0.3|2222|443",
        "UDP|10.0.0.4|10.0.0.5|5300|53",
    ]
    assert [row["rank"] for row in rows] == [1, 2, 3]
    assert rows[0]["protocol"] == "TCP"
    assert rows[0]["src"] == "10.0.0.1"
    assert rows[0]["sport"] == "1111"


def test_cli_exports_top_session_rows_for_every_synthetic_abnormal_period(tmp_path):
    project_root = Path(__file__).resolve().parents[2]
    script_path = project_root / "scripts" / "run_track2_analysis.py"
    input_dir = tmp_path / "comparison_inputs"
    output_dir = tmp_path / "comparison_exports"
    _write_window_metrics(
        input_dir / "window_metrics_1s.csv",
        [
            _window_row(
                0,
                packet_count=10,
                byte_count=1_000,
                tcp_packets=10,
                top_session="TCP|10.0.0.10|10.0.0.20|4000|80",
                top_session_packets=10,
                top_session_bytes=1_000,
            ),
            _window_row(
                1,
                packet_count=8,
                byte_count=800,
                udp_packets=8,
                top_session="UDP|10.0.0.30|10.0.0.40|5300|53",
                top_session_packets=8,
                top_session_bytes=800,
            ),
            _window_row(
                2,
                packet_count=3,
                byte_count=300,
                icmp_packets=3,
                top_session="ICMP|10.0.0.50|10.0.0.60||",
                top_session_packets=3,
                top_session_bytes=300,
            ),
            _window_row(
                3,
                packet_count=4,
                byte_count=400,
                other_packets=4,
                top_session="IP-47|10.0.0.70|10.0.0.80||",
                top_session_packets=4,
                top_session_bytes=400,
            ),
        ],
    )
    _write_abnormal_periods(
        input_dir / "abnormal_periods.csv",
        [
            {
                "period_id": "1s-001",
                "window_size_sec": 1,
                "start_rel_sec": 0.0,
                "end_rel_sec": 2.0,
                "start_window_index": 0,
                "end_window_index": 1,
                "window_count": 2,
                "reason_code": "short_spike",
                "max_score": 10.0,
                "max_pps": 10.0,
                "max_bps": 8000.0,
                "max_packet_count": 10,
                "max_top_session_bytes": 1000,
            },
            {
                "period_id": "1s-002",
                "window_size_sec": 1,
                "start_rel_sec": 3.0,
                "end_rel_sec": 4.0,
                "start_window_index": 3,
                "end_window_index": 3,
                "window_count": 1,
                "reason_code": "sustained_large_flow",
                "max_score": 9.0,
                "max_pps": 4.0,
                "max_bps": 3200.0,
                "max_packet_count": 4,
                "max_top_session_bytes": 400,
            },
        ],
    )
    _write_stable_windows(input_dir / "stable_windows.csv", [(1, 2)])

    result = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--export-comparisons",
            "--input-dir",
            str(input_dir),
            "--output-dir",
            str(output_dir),
            "--window-sizes",
            "1",
        ],
        cwd=project_root,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert "abnormal_vs_stable_comparison" in result.stdout
    assert "top_sessions_abnormal_periods" in result.stdout
    assert _csv_header(output_dir / "top_sessions_abnormal_periods.csv") == TOP_SESSIONS_CSV_COLUMNS
    with (output_dir / "top_sessions_abnormal_periods.csv").open(newline="", encoding="utf-8") as csv_file:
        top_rows = list(csv.DictReader(csv_file))
    assert {row["period_id"] for row in top_rows} == {"1s-001", "1s-002"}
    assert all(row["session_key"] for row in top_rows)
    assert [row["rank"] for row in top_rows if row["period_id"] == "1s-001"] == ["1", "2"]


def _csv_header(csv_path: Path) -> list[str]:
    with csv_path.open(newline="", encoding="utf-8") as csv_file:
        return next(csv.reader(csv_file))


def _write_window_metrics(csv_path: Path, rows: list[dict[str, object]]) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=WINDOW_CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)


def _write_abnormal_periods(csv_path: Path, rows: list[dict[str, object]]) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=ABNORMAL_PERIOD_CSV_COLUMNS)
        writer.writeheader()
        for row in rows:
            writer.writerow(_time_schema_row(row, ABNORMAL_PERIOD_CSV_COLUMNS))


def _write_stable_windows(csv_path: Path, windows: list[tuple[int, int]]) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=STABLE_WINDOW_CSV_COLUMNS)
        writer.writeheader()
        for stable_id, (window_size_sec, window_index) in enumerate(windows, start=1):
            packet_count = 3
            byte_count = 300
            writer.writerow(
                _time_schema_row(
                    {
                        "stable_id": stable_id,
                        "window_size_sec": window_size_sec,
                        "window_index": window_index,
                        "start_rel_sec": float(window_index * window_size_sec),
                        "end_rel_sec": float((window_index + 1) * window_size_sec),
                        "anomaly_score": 0.0,
                        "packet_count": packet_count,
                        "byte_count": byte_count,
                        "pps": packet_count / window_size_sec,
                        "bps": byte_count * 8 / window_size_sec,
                        "unique_sessions": 1,
                        "syn_count": 0,
                        "icmp_packets": packet_count,
                        "top_session_bytes": byte_count,
                    },
                    STABLE_WINDOW_CSV_COLUMNS,
                )
            )


def _window_row(
    window_index: int,
    *,
    packet_count: int = 5,
    byte_count: int = 500,
    tcp_packets: int = 5,
    udp_packets: int = 0,
    icmp_packets: int = 0,
    other_packets: int = 0,
    top_session: str,
    top_session_packets: int,
    top_session_bytes: int,
) -> dict[str, object]:
    start_rel_sec = float(window_index)
    end_rel_sec = float(window_index + 1)
    return {
        "window_size_sec": 1,
        "window_index": window_index,
        "start_utc": _utc_at_relative_second(start_rel_sec),
        "end_utc": _utc_at_relative_second(end_rel_sec),
        "start_rel_sec": start_rel_sec,
        "end_rel_sec": end_rel_sec,
        "packet_count": packet_count,
        "byte_count": byte_count,
        "pps": float(packet_count),
        "bps": float(byte_count * 8),
        "tcp_packets": tcp_packets,
        "udp_packets": udp_packets,
        "icmp_packets": icmp_packets,
        "other_packets": other_packets,
        "tcp_ratio": tcp_packets / packet_count if packet_count else 0.0,
        "udp_ratio": udp_packets / packet_count if packet_count else 0.0,
        "icmp_ratio": icmp_packets / packet_count if packet_count else 0.0,
        "other_ratio": other_packets / packet_count if packet_count else 0.0,
        "syn_count": 0,
        "ack_count": 0,
        "rst_count": 0,
        "fin_count": 0,
        "icmp_echo_request_count": 0,
        "icmp_echo_reply_count": 0,
        "avg_pkt_len": byte_count / packet_count if packet_count else 0.0,
        "min_pkt_len": 60.0 if packet_count else 0.0,
        "max_pkt_len": 200.0 if packet_count else 0.0,
        "p50_pkt_len": 100.0 if packet_count else 0.0,
        "p90_pkt_len": 180.0 if packet_count else 0.0,
        "unique_sessions": 1 if packet_count else 0,
        "top_session": top_session,
        "top_session_packets": top_session_packets,
        "top_session_bytes": top_session_bytes,
    }


def _time_schema_row(row: dict[str, object], fieldnames: list[str]) -> dict[str, object]:
    enriched = dict(row)
    if "start_utc" in fieldnames:
        enriched["start_utc"] = _utc_at_relative_second(_float_value(enriched["start_rel_sec"]))
        enriched["end_utc"] = _utc_at_relative_second(_float_value(enriched["end_rel_sec"]))
    return {field: enriched.get(field, "") for field in fieldnames}


def _float_value(value: object) -> float:
    if isinstance(value, (int, float, str)):
        return float(value)
    raise TypeError(f"expected numeric value, got {value!r}")


def _utc_at_relative_second(relative_second: float) -> str:
    return datetime.fromtimestamp(
        BASE_TIME + relative_second,
        tz=timezone.utc,
    ).isoformat(timespec="microseconds").replace("+00:00", "Z")
