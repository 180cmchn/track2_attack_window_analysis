# pyright: reportMissingImports=false

from __future__ import annotations

from track2_analysis.anomaly_detection import (
    stable_traffic_windows,
    sustained_anomaly_windows,
    windows_meeting_packet_threshold,
)  # type: ignore[reportMissingImports]
from track2_analysis.windowing import read_packet_records, summarize_pcap  # type: ignore[reportMissingImports]
from tests.fixtures.synthetic_pcaps import write_mixed_attack_pcap


def test_window_bucketing_protocol_counts_and_packet_length_statistics(tmp_path):
    pcap_path = write_mixed_attack_pcap(tmp_path)

    windows = summarize_pcap(pcap_path, window_seconds=1)

    assert len(windows) == 10
    assert windows[0].start == 0.0
    assert windows[0].end == 1.0
    assert windows[0].packet_count == 6
    assert windows[0].protocol_counts == {"TCP": 6}
    assert windows[0].min_packet_length == 54
    assert windows[0].max_packet_length == 54
    assert windows[0].mean_packet_length == 54
    assert windows[0].total_bytes == 324
    assert windows[2].protocol_counts == {"UDP": 4}
    assert windows[9].protocol_counts == {"OTHER": 1}


def test_empty_window_gaps_are_bucketed_then_excluded_from_stable_windows(tmp_path):
    pcap_path = write_mixed_attack_pcap(tmp_path)

    windows = summarize_pcap(pcap_path, window_seconds=1, include_empty=True)
    stable_windows = stable_traffic_windows(windows)

    assert [window.index for window in windows if window.packet_count == 0] == [3, 4, 5, 8]
    assert [window.index for window in stable_windows] == [0, 1, 2, 6, 7, 9]
    assert all(window.packet_count > 0 for window in stable_windows)


def test_icmp_no_ports_and_non_transport_packets_use_none_ports(tmp_path):
    pcap_path = write_mixed_attack_pcap(tmp_path)

    records = read_packet_records(pcap_path)
    icmp_records = [record for record in records if record.ip_proto_name == "ICMP"]
    no_port_records = [record for record in records if record.ip_proto_name.startswith("IP-")]

    assert len(icmp_records) == 4
    assert {(record.sport, record.dport) for record in icmp_records} == {(None, None)}
    assert [(record.ip_proto_name, record.sport, record.dport) for record in no_port_records] == [
        ("IP-47", None, None)
    ]


def test_top_session_tie_is_sorted_deterministically(tmp_path):
    pcap_path = write_mixed_attack_pcap(tmp_path)

    windows = summarize_pcap(pcap_path, window_seconds=1)
    tied_sessions = windows[2].top_sessions

    assert [count for _, count in tied_sessions] == [2, 2]
    assert tied_sessions == sorted(tied_sessions, key=lambda item: (-item[1], item[0]))
    assert tied_sessions[0][0] == ("UDP", "10.0.0.50", "10.0.0.60", 5300, 53)
    assert tied_sessions[1][0] == ("UDP", "10.0.0.51", "10.0.0.61", 5301, 53)


def test_sustained_anomaly_requires_consecutive_large_windows(tmp_path):
    pcap_path = write_mixed_attack_pcap(tmp_path)

    windows = summarize_pcap(pcap_path, window_seconds=1)
    sustained = sustained_anomaly_windows(
        windows,
        min_total_bytes=1_900,
        min_consecutive=2,
    )

    assert [window.index for window in sustained] == [6, 7]
    assert all(window.protocol_counts == {"TCP": 3} for window in sustained)
    assert [window.total_bytes for window in sustained] == [1_962, 1_962]


def test_granularity_threshold_differs_for_one_second_and_ten_second_windows(tmp_path):
    pcap_path = write_mixed_attack_pcap(tmp_path)

    one_second_windows = summarize_pcap(pcap_path, window_seconds=1)
    ten_second_windows = summarize_pcap(pcap_path, window_seconds=10)

    one_second_hits = windows_meeting_packet_threshold(one_second_windows, packet_threshold=5)
    ten_second_hits = windows_meeting_packet_threshold(ten_second_windows, packet_threshold=20)

    assert [window.index for window in one_second_hits] == [0]
    assert [window.packet_count for window in ten_second_hits] == [21]
    assert ten_second_hits[0].protocol_counts == {"TCP": 12, "ICMP": 4, "UDP": 4, "OTHER": 1}
