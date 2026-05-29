"""Deterministic fixed-width packet window aggregation for Track 2."""

from __future__ import annotations

import csv
import math
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean
from typing import Any

from track2_analysis.packet_reader import PacketRecord, iter_packet_records, read_packet_records


SessionKey = tuple[str, str | None, str | None, int | None, int | None]

WINDOW_CSV_COLUMNS = [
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
    "tcp_packets",
    "udp_packets",
    "icmp_packets",
    "other_packets",
    "tcp_ratio",
    "udp_ratio",
    "icmp_ratio",
    "other_ratio",
    "syn_count",
    "ack_count",
    "rst_count",
    "fin_count",
    "icmp_echo_request_count",
    "icmp_echo_reply_count",
    "avg_pkt_len",
    "min_pkt_len",
    "max_pkt_len",
    "p50_pkt_len",
    "p90_pkt_len",
    "unique_sessions",
    "top_session",
    "top_session_packets",
    "top_session_bytes",
]


@dataclass
class WindowSummary:
    """Summary statistics for a fixed-width first-packet-relative window."""

    window_size_sec: int
    window_index: int
    start_rel_sec: float
    end_rel_sec: float
    start_utc: str = ""
    end_utc: str = ""
    packet_count: int = 0
    byte_count: int = 0
    tcp_packets: int = 0
    udp_packets: int = 0
    icmp_packets: int = 0
    other_packets: int = 0
    syn_count: int = 0
    ack_count: int = 0
    rst_count: int = 0
    fin_count: int = 0
    icmp_echo_request_count: int = 0
    icmp_echo_reply_count: int = 0
    packet_lengths: list[int] = field(default_factory=list)
    session_packet_counts: Counter[SessionKey] = field(default_factory=Counter)
    session_byte_counts: Counter[SessionKey] = field(default_factory=Counter)

    @property
    def index(self) -> int:
        """Backward-compatible Task 2 window index alias."""

        return self.window_index

    @property
    def start(self) -> float:
        """Backward-compatible Task 2 start-time alias."""

        return self.start_rel_sec

    @property
    def end(self) -> float:
        """Backward-compatible Task 2 end-time alias."""

        return self.end_rel_sec

    @property
    def total_bytes(self) -> int:
        """Backward-compatible Task 2 byte-count alias."""

        return self.byte_count

    @property
    def protocol_counts(self) -> Counter[str]:
        """Return non-zero protocol-family counts using OTHER for all non-TCP/UDP/ICMP."""

        counts: Counter[str] = Counter()
        if self.tcp_packets:
            counts["TCP"] = self.tcp_packets
        if self.udp_packets:
            counts["UDP"] = self.udp_packets
        if self.icmp_packets:
            counts["ICMP"] = self.icmp_packets
        if self.other_packets:
            counts["OTHER"] = self.other_packets
        return counts

    @property
    def mean_packet_length(self) -> float:
        if not self.packet_lengths:
            return 0.0
        return mean(self.packet_lengths)

    @property
    def min_packet_length(self) -> int:
        if not self.packet_lengths:
            return 0
        return min(self.packet_lengths)

    @property
    def max_packet_length(self) -> int:
        if not self.packet_lengths:
            return 0
        return max(self.packet_lengths)

    @property
    def p50_packet_length(self) -> float:
        return _percentile(self.packet_lengths, 0.50)

    @property
    def p90_packet_length(self) -> float:
        return _percentile(self.packet_lengths, 0.90)

    @property
    def unique_sessions(self) -> int:
        return len(self.session_packet_counts)

    @property
    def top_sessions(self) -> list[tuple[SessionKey, int]]:
        """Return sessions by packet count, tie-broken by serialized session key."""

        return sorted(
            self.session_packet_counts.items(),
            key=lambda item: (-item[1], _serialize_session_key(item[0])),
        )

    @property
    def top_session_key(self) -> SessionKey | None:
        if not self.session_packet_counts:
            return None
        return self.top_sessions[0][0]

    @property
    def top_session(self) -> str:
        key = self.top_session_key
        if key is None:
            return ""
        return _serialize_session_key(key)

    @property
    def top_session_packets(self) -> int:
        key = self.top_session_key
        if key is None:
            return 0
        return self.session_packet_counts[key]

    @property
    def top_session_bytes(self) -> int:
        key = self.top_session_key
        if key is None:
            return 0
        return self.session_byte_counts[key]

    @property
    def pps(self) -> float:
        return self.packet_count / self.window_size_sec

    @property
    def bps(self) -> float:
        return self.byte_count * 8 / self.window_size_sec

    @property
    def tcp_ratio(self) -> float:
        return _safe_ratio(self.tcp_packets, self.packet_count)

    @property
    def udp_ratio(self) -> float:
        return _safe_ratio(self.udp_packets, self.packet_count)

    @property
    def icmp_ratio(self) -> float:
        return _safe_ratio(self.icmp_packets, self.packet_count)

    @property
    def other_ratio(self) -> float:
        return _safe_ratio(self.other_packets, self.packet_count)

    def add_record(self, record: PacketRecord) -> None:
        """Fold one normalized packet record into this window."""

        self.packet_count += 1
        self.byte_count += record.frame_len
        self.packet_lengths.append(record.frame_len)
        self.session_packet_counts[record.session_key] += 1
        self.session_byte_counts[record.session_key] += record.frame_len

        if record.ip_proto_name == "TCP":
            self.tcp_packets += 1
            self._add_tcp_flags(record.tcp_flags)
        elif record.ip_proto_name == "UDP":
            self.udp_packets += 1
        elif record.ip_proto_name == "ICMP":
            self.icmp_packets += 1
        else:
            self.other_packets += 1

        if record.is_icmp_echo_request:
            self.icmp_echo_request_count += 1
        if record.is_icmp_echo_reply:
            self.icmp_echo_reply_count += 1

    def to_csv_row(self) -> dict[str, Any]:
        """Return this summary as a row matching ``WINDOW_CSV_COLUMNS`` order."""

        return {
            "window_size_sec": self.window_size_sec,
            "window_index": self.window_index,
            "start_utc": self.start_utc,
            "end_utc": self.end_utc,
            "start_rel_sec": self.start_rel_sec,
            "end_rel_sec": self.end_rel_sec,
            "packet_count": self.packet_count,
            "byte_count": self.byte_count,
            "pps": self.pps,
            "bps": self.bps,
            "tcp_packets": self.tcp_packets,
            "udp_packets": self.udp_packets,
            "icmp_packets": self.icmp_packets,
            "other_packets": self.other_packets,
            "tcp_ratio": self.tcp_ratio,
            "udp_ratio": self.udp_ratio,
            "icmp_ratio": self.icmp_ratio,
            "other_ratio": self.other_ratio,
            "syn_count": self.syn_count,
            "ack_count": self.ack_count,
            "rst_count": self.rst_count,
            "fin_count": self.fin_count,
            "icmp_echo_request_count": self.icmp_echo_request_count,
            "icmp_echo_reply_count": self.icmp_echo_reply_count,
            "avg_pkt_len": self.mean_packet_length,
            "min_pkt_len": self.min_packet_length,
            "max_pkt_len": self.max_packet_length,
            "p50_pkt_len": self.p50_packet_length,
            "p90_pkt_len": self.p90_packet_length,
            "unique_sessions": self.unique_sessions,
            "top_session": self.top_session,
            "top_session_packets": self.top_session_packets,
            "top_session_bytes": self.top_session_bytes,
        }

    def _add_tcp_flags(self, tcp_flags: str) -> None:
        if "S" in tcp_flags:
            self.syn_count += 1
        if "A" in tcp_flags:
            self.ack_count += 1
        if "R" in tcp_flags:
            self.rst_count += 1
        if "F" in tcp_flags:
            self.fin_count += 1


def aggregate_windows(
    records: Iterable[PacketRecord],
    window_size_sec: int,
    *,
    include_empty: bool = True,
) -> list[WindowSummary]:
    """Aggregate streaming records into fixed-width relative-second windows."""

    if window_size_sec <= 0:
        raise ValueError("window_size_sec must be positive")

    sparse_windows: dict[int, WindowSummary] = {}
    capture_start_timestamp: float | None = None
    max_index: int | None = None

    for record in records:
        if record.relative_sec < 0:
            raise ValueError("record.relative_sec must be non-negative")
        if capture_start_timestamp is None:
            capture_start_timestamp = record.timestamp - record.relative_sec
        window_index = int(math.floor(record.relative_sec / window_size_sec))
        window = sparse_windows.setdefault(
            window_index,
            _new_window(window_index, window_size_sec, capture_start_timestamp),
        )
        window.add_record(record)
        max_index = window_index if max_index is None else max(max_index, window_index)

    if max_index is None:
        return []

    if not include_empty:
        return [sparse_windows[index] for index in sorted(sparse_windows)]

    assert capture_start_timestamp is not None
    return [
        sparse_windows.get(index, _new_window(index, window_size_sec, capture_start_timestamp))
        for index in range(max_index + 1)
    ]


def bucket_records(
    records: Iterable[PacketRecord],
    window_seconds: int,
    *,
    include_empty: bool = True,
) -> list[WindowSummary]:
    """Backward-compatible alias for Task 2 fixed-width bucketing."""

    return aggregate_windows(records, window_seconds, include_empty=include_empty)


def summarize_pcap(
    pcap_path: str | Path,
    window_seconds: int,
    *,
    include_empty: bool = True,
) -> list[WindowSummary]:
    """Stream a pcap and return fixed-width summaries without loading all packets."""

    return aggregate_windows(
        iter_packet_records(pcap_path),
        window_seconds,
        include_empty=include_empty,
    )


def write_window_metrics_csv(windows: Iterable[WindowSummary], csv_path: str | Path) -> Path:
    """Write window metric rows to CSV, including headers when there are no rows."""

    path = Path(csv_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=WINDOW_CSV_COLUMNS)
        writer.writeheader()
        for window in windows:
            writer.writerow(window.to_csv_row())
    return path


def export_window_metrics(
    records: Iterable[PacketRecord],
    output_dir: str | Path,
    *,
    window_sizes: Iterable[int] = (1, 10, 30),
) -> dict[int, Path]:
    """Aggregate an in-memory/synthetic record iterable and export one CSV per size."""

    materialized_records = list(records)
    output_path = Path(output_dir)
    exported: dict[int, Path] = {}
    for window_size in window_sizes:
        windows = aggregate_windows(materialized_records, window_size)
        exported[window_size] = write_window_metrics_csv(
            windows,
            output_path / f"window_metrics_{window_size}s.csv",
        )
    return exported


def export_pcap_window_metrics(
    pcap_path: str | Path,
    output_dir: str | Path,
    *,
    window_sizes: Iterable[int] = (1, 10, 30),
) -> dict[int, Path]:
    """Stream a pcap once per requested size and export window metric CSVs."""

    output_path = Path(output_dir)
    exported: dict[int, Path] = {}
    for window_size in window_sizes:
        windows = summarize_pcap(pcap_path, window_size)
        exported[window_size] = write_window_metrics_csv(
            windows,
            output_path / f"window_metrics_{window_size}s.csv",
        )
    return exported


def _new_window(
    index: int,
    window_size_sec: int,
    capture_start_timestamp: float | None = None,
) -> WindowSummary:
    start = float(index * window_size_sec)
    end = start + window_size_sec
    start_utc = ""
    end_utc = ""
    if capture_start_timestamp is not None:
        start_utc = _format_utc_timestamp(capture_start_timestamp + start)
        end_utc = _format_utc_timestamp(capture_start_timestamp + end)
    return WindowSummary(
        window_size_sec=window_size_sec,
        window_index=index,
        start_utc=start_utc,
        end_utc=end_utc,
        start_rel_sec=start,
        end_rel_sec=end,
    )


def _format_utc_timestamp(epoch_seconds: float) -> str:
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).isoformat(
        timespec="microseconds"
    ).replace("+00:00", "Z")


def _safe_ratio(part: int, whole: int) -> float:
    if whole == 0:
        return 0.0
    return part / whole


def _percentile(values: list[int], percentile: float) -> float:
    """Return a deterministic linear-interpolated percentile over sorted packet lengths."""

    if not values:
        return 0.0
    if not 0 <= percentile <= 1:
        raise ValueError("percentile must be between 0 and 1")

    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])

    position = (len(ordered) - 1) * percentile
    lower_index = math.floor(position)
    upper_index = math.ceil(position)
    if lower_index == upper_index:
        return float(ordered[lower_index])

    fraction = position - lower_index
    lower_value = ordered[lower_index]
    upper_value = ordered[upper_index]
    return float(lower_value + (upper_value - lower_value) * fraction)


def _serialize_session_key(session_key: SessionKey) -> str:
    return "|".join("" if value is None else str(value) for value in session_key)
