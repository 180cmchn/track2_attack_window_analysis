# pyright: reportMissingImports=false

from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone

from track2_analysis.packet_reader import PacketRecord
from track2_analysis.windowing import (
    WINDOW_CSV_COLUMNS,
    aggregate_windows,
    summarize_pcap,
    write_window_metrics_csv,
)
from tests.fixtures.synthetic_pcaps import write_mixed_attack_pcap


BASE_TIME = 1_700_000_000.0


def test_aggregate_windows_computes_required_metrics_and_empty_gaps():
    records = [
        _record(
            relative_sec=0.0,
            frame_len=100,
            ip_proto_name="TCP",
            src="10.0.0.1",
            dst="10.0.0.2",
            sport=1111,
            dport=80,
            tcp_flags="S",
        ),
        _record(
            relative_sec=0.2,
            frame_len=200,
            ip_proto_name="TCP",
            src="10.0.0.1",
            dst="10.0.0.2",
            sport=1111,
            dport=80,
            tcp_flags="SA",
        ),
        _record(
            relative_sec=1.0,
            frame_len=60,
            ip_proto_name="UDP",
            src="10.0.0.3",
            dst="10.0.0.4",
            sport=5300,
            dport=53,
        ),
        _record(
            relative_sec=3.2,
            frame_len=70,
            ip_proto_name="ICMP",
            src="10.0.0.5",
            dst="10.0.0.6",
            is_icmp_echo_request=True,
        ),
        _record(
            relative_sec=3.4,
            frame_len=90,
            ip_proto_name="IP-47",
            src="10.0.0.7",
            dst="10.0.0.8",
        ),
    ]

    windows = aggregate_windows(records, window_size_sec=1)

    assert len(windows) == 4
    assert windows[2].packet_count == 0
    assert windows[2].to_csv_row()["top_session"] == ""

    first = windows[0]
    assert first.start == first.start_rel_sec == 0.0
    assert first.end == first.end_rel_sec == 1.0
    assert first.to_csv_row() == {
        "window_size_sec": 1,
        "window_index": 0,
        "start_utc": "2023-11-14T22:13:20.000000Z",
        "end_utc": "2023-11-14T22:13:21.000000Z",
        "start_rel_sec": 0.0,
        "end_rel_sec": 1.0,
        "packet_count": 2,
        "byte_count": 300,
        "pps": 2.0,
        "bps": 2400.0,
        "tcp_packets": 2,
        "udp_packets": 0,
        "icmp_packets": 0,
        "other_packets": 0,
        "tcp_ratio": 1.0,
        "udp_ratio": 0.0,
        "icmp_ratio": 0.0,
        "other_ratio": 0.0,
        "syn_count": 2,
        "ack_count": 1,
        "rst_count": 0,
        "fin_count": 0,
        "icmp_echo_request_count": 0,
        "icmp_echo_reply_count": 0,
        "avg_pkt_len": 150,
        "min_pkt_len": 100,
        "max_pkt_len": 200,
        "p50_pkt_len": 150.0,
        "p90_pkt_len": 190.0,
        "unique_sessions": 1,
        "top_session": "TCP|10.0.0.1|10.0.0.2|1111|80",
        "top_session_packets": 2,
        "top_session_bytes": 300,
    }

    last = windows[3]
    assert last.icmp_packets == 1
    assert last.other_packets == 1
    assert last.icmp_echo_request_count == 1
    assert last.icmp_ratio == 0.5
    assert last.other_ratio == 0.5


def test_window_csv_schema_starts_with_utc_boundaries_before_relative_fields(tmp_path):
    records = [_record(relative_sec=0.0, frame_len=100, ip_proto_name="UDP", src="10.0.0.1", dst="10.0.0.2")]
    windows = aggregate_windows(records, window_size_sec=1)
    csv_path = write_window_metrics_csv(windows, tmp_path / "window_metrics_1s.csv")

    assert WINDOW_CSV_COLUMNS[:6] == [
        "window_size_sec",
        "window_index",
        "start_utc",
        "end_utc",
        "start_rel_sec",
        "end_rel_sec",
    ]
    assert list(windows[0].to_csv_row())[:6] == WINDOW_CSV_COLUMNS[:6]
    with csv_path.open(newline="", encoding="utf-8") as csv_file:
        reader = csv.reader(csv_file)
        assert next(reader)[:6] == WINDOW_CSV_COLUMNS[:6]
        assert next(reader)[:6] == [
            "1",
            "0",
            "2023-11-14T22:13:20.000000Z",
            "2023-11-14T22:13:21.000000Z",
            "0.0",
            "1.0",
        ]


def test_utc_window_boundaries_are_parseable_z_microsecond_strings_and_relative_consistent():
    capture_start = BASE_TIME + 0.123456
    records = [
        _record(
            timestamp=capture_start + 5.5,
            relative_sec=5.5,
            frame_len=100,
            ip_proto_name="TCP",
            src="10.0.0.1",
            dst="10.0.0.2",
        )
    ]

    windows = aggregate_windows(records, window_size_sec=5)

    assert len(windows) == 2
    empty_first, populated_second = windows
    assert empty_first.start_utc == "2023-11-14T22:13:20.123456Z"
    assert empty_first.end_utc == "2023-11-14T22:13:25.123456Z"
    assert populated_second.start_rel_sec == 5.0
    assert populated_second.end_rel_sec == 10.0
    _assert_utc_boundary_matches_relative(populated_second.start_utc, capture_start, populated_second.start_rel_sec)
    _assert_utc_boundary_matches_relative(populated_second.end_utc, capture_start, populated_second.end_rel_sec)


def test_synthetic_fixture_has_expected_one_ten_and_thirty_second_window_counts(tmp_path):
    pcap_path = write_mixed_attack_pcap(tmp_path)

    one_second_windows = summarize_pcap(pcap_path, window_seconds=1)
    ten_second_windows = summarize_pcap(pcap_path, window_seconds=10)
    thirty_second_windows = summarize_pcap(pcap_path, window_seconds=30)

    assert len(one_second_windows) == 10
    assert [window.packet_count for window in one_second_windows] == [
        6,
        4,
        4,
        0,
        0,
        0,
        3,
        3,
        0,
        1,
    ]
    assert len(ten_second_windows) == 1
    assert len(thirty_second_windows) == 1
    assert [window.packet_count for window in ten_second_windows] == [21]
    assert [window.packet_count for window in thirty_second_windows] == [21]


def test_top_session_ties_use_canonical_session_serialization(tmp_path):
    pcap_path = write_mixed_attack_pcap(tmp_path)

    windows = summarize_pcap(pcap_path, window_seconds=1)

    assert windows[2].top_sessions == [
        (("UDP", "10.0.0.50", "10.0.0.60", 5300, 53), 2),
        (("UDP", "10.0.0.51", "10.0.0.61", 5301, 53), 2),
    ]
    assert windows[2].top_session == "UDP|10.0.0.50|10.0.0.60|5300|53"
    assert windows[2].top_session_packets == 2


def _record(
    *,
    relative_sec: float,
    frame_len: int,
    ip_proto_name: str,
    src: str | None,
    dst: str | None,
    timestamp: float | None = None,
    sport: int | None = None,
    dport: int | None = None,
    tcp_flags: str = "",
    is_icmp_echo_request: bool = False,
    is_icmp_echo_reply: bool = False,
) -> PacketRecord:
    if timestamp is None:
        timestamp = BASE_TIME + relative_sec
    return PacketRecord(
        timestamp=timestamp,
        relative_sec=relative_sec,
        frame_len=frame_len,
        ip_proto_name=ip_proto_name,
        src=src,
        dst=dst,
        sport=sport,
        dport=dport,
        tcp_flags=tcp_flags,
        is_icmp_echo_request=is_icmp_echo_request,
        is_icmp_echo_reply=is_icmp_echo_reply,
        session_key=(ip_proto_name, src, dst, sport, dport),
    )


def _parse_utc_z(value: str) -> datetime:
    assert value.endswith("Z")
    assert len(value.rsplit(".", 1)[1].removesuffix("Z")) == 6
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    assert parsed.tzinfo is timezone.utc
    return parsed


def _assert_utc_boundary_matches_relative(value: str, capture_start: float, rel_sec: float) -> None:
    parsed = _parse_utc_z(value)
    expected = datetime.fromtimestamp(capture_start, tz=timezone.utc) + timedelta(seconds=rel_sec)
    assert parsed == expected
