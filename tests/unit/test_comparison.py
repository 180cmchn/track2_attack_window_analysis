# pyright: reportMissingImports=false

from __future__ import annotations

import csv

from track2_analysis.comparison import (
    COMPARISON_CSV_COLUMNS,
    TOP_SESSIONS_CSV_COLUMNS,
    AbnormalPeriodRef,
    ComparisonWindowRow,
    StableWindowRef,
    build_abnormal_vs_stable_comparison,
    export_comparison_tables,
)


def test_comparison_rows_include_required_groups_and_protocol_categories():
    rows = build_abnormal_vs_stable_comparison(
        [
            _window(
                0,
                packet_count=10,
                byte_count=1_000,
                tcp_packets=8,
                icmp_packets=2,
                top_session="TCP|10.0.0.1|10.0.0.2|1111|80",
                top_session_packets=8,
                top_session_bytes=800,
            ),
            _window(
                1,
                packet_count=5,
                byte_count=700,
                udp_packets=5,
                top_session="UDP|10.0.0.3|10.0.0.4|5300|53",
                top_session_packets=5,
                top_session_bytes=700,
            ),
            _window(
                2,
                packet_count=6,
                byte_count=600,
                udp_packets=5,
                other_packets=1,
                top_session="UDP|10.0.0.5|10.0.0.6|5301|53",
                top_session_packets=4,
                top_session_bytes=400,
            ),
        ],
        [AbnormalPeriodRef("1s-001", 1, 0, 1)],
        [StableWindowRef(1, 2)],
    )

    assert {row["metric_group"] for row in rows} == {
        "protocol_distribution",
        "packet_length",
        "rate",
        "top_session_summary",
    }
    protocol_rows = [row for row in rows if row["metric_group"] == "protocol_distribution"]
    assert [row["comparison_item"] for row in protocol_rows] == ["TCP", "UDP", "ICMP", "OTHER"]
    other_row = next(row for row in protocol_rows if row["comparison_item"] == "OTHER")
    assert other_row["abnormal_count"] == 0
    assert other_row["stable_count"] == 1
    assert any(row["metric_group"] == "packet_length" and row["metric_name"] == "p90_pkt_len_mean" for row in rows)
    assert any(row["metric_group"] == "rate" and row["metric_name"] == "packet_count_total" for row in rows)
    assert any(
        row["metric_group"] == "top_session_summary"
        and row["metric_name"] == "packet_concentration"
        for row in rows
    )


def test_export_comparison_tables_writes_required_csv_schemas(tmp_path):
    exported = export_comparison_tables(
        [
            _window(
                0,
                packet_count=4,
                byte_count=400,
                tcp_packets=4,
                top_session="TCP|10.0.0.1|10.0.0.2|1234|443",
                top_session_packets=4,
                top_session_bytes=400,
            ),
            _window(
                1,
                packet_count=2,
                byte_count=200,
                udp_packets=2,
                top_session="UDP|10.0.0.3|10.0.0.4|5300|53",
                top_session_packets=2,
                top_session_bytes=200,
            ),
        ],
        [AbnormalPeriodRef("1s-001", 1, 0, 0)],
        [StableWindowRef(1, 1)],
        tmp_path,
    )

    assert set(exported) == {"abnormal_vs_stable_comparison", "top_sessions_abnormal_periods"}
    assert _csv_header(exported["abnormal_vs_stable_comparison"]) == COMPARISON_CSV_COLUMNS
    assert _csv_header(exported["top_sessions_abnormal_periods"]) == TOP_SESSIONS_CSV_COLUMNS


def _csv_header(csv_path) -> list[str]:
    with csv_path.open(newline="", encoding="utf-8") as csv_file:
        return next(csv.reader(csv_file))


def _window(
    window_index: int,
    *,
    packet_count: int,
    byte_count: int,
    tcp_packets: int = 0,
    udp_packets: int = 0,
    icmp_packets: int = 0,
    other_packets: int = 0,
    top_session: str,
    top_session_packets: int,
    top_session_bytes: int,
) -> ComparisonWindowRow:
    return ComparisonWindowRow(
        window_size_sec=1,
        window_index=window_index,
        start_rel_sec=float(window_index),
        end_rel_sec=float(window_index + 1),
        packet_count=packet_count,
        byte_count=byte_count,
        pps=float(packet_count),
        bps=float(byte_count * 8),
        tcp_packets=tcp_packets,
        udp_packets=udp_packets,
        icmp_packets=icmp_packets,
        other_packets=other_packets,
        avg_pkt_len=byte_count / packet_count if packet_count else 0.0,
        min_pkt_len=60.0 if packet_count else 0.0,
        max_pkt_len=200.0 if packet_count else 0.0,
        p50_pkt_len=100.0 if packet_count else 0.0,
        p90_pkt_len=180.0 if packet_count else 0.0,
        top_session=top_session,
        top_session_packets=top_session_packets,
        top_session_bytes=top_session_bytes,
    )
