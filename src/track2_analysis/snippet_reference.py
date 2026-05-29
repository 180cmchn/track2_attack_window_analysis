"""Bounded labeled-snippet reference signatures for Track 2."""

from __future__ import annotations

import csv
import random
from dataclasses import dataclass
from pathlib import Path
from statistics import mean, median
from typing import Any

from track2_analysis.packet_reader import iter_packet_records


DEFAULT_SAMPLE_PER_CLASS = 300
DEFAULT_SEED = 42
SPLITS = ("train", "test")
SPLIT_COMBINED = "combined"

LABEL_DIRECTORY_MAP = {
    ("normal", "Normal-Business"): "Normal-Business",
    ("attack", "ICMP-Echo-Probe_Flood-Candidate"): "ICMP-Echo-Probe_Flood-Candidate",
    ("attack", "TCP-Probe_Flood-Candidate"): "TCP-Probe_Flood-Candidate",
    ("attack", "TCP-Service-Port-Abnormal"): "TCP-Service-Port-Abnormal",
}
LABEL_ORDER = tuple(LABEL_DIRECTORY_MAP.values())

SNIPPET_FEATURE_FIELDS = (
    "packet_count",
    "total_bytes",
    "duration_sec",
    "pps",
    "tcp_ratio",
    "udp_ratio",
    "icmp_ratio",
    "syn_ratio",
    "ack_ratio",
    "rst_ratio",
    "fin_ratio",
    "icmp_echo_request_ratio",
    "icmp_echo_reply_ratio",
    "unique_dst_ports",
    "privileged_dst_port_ratio",
    "avg_packet_length",
)
SNIPPET_REFERENCE_CSV_COLUMNS = ["label", "split", "sample_count"] + [
    f"{field}_{statistic}"
    for field in SNIPPET_FEATURE_FIELDS
    for statistic in ("mean", "median", "p90")
]


@dataclass(frozen=True)
class SnippetFeature:
    """Lightweight feature signature for one labeled snippet pcap."""

    path: Path
    packet_count: int
    total_bytes: int
    duration_sec: float
    pps: float
    tcp_ratio: float
    udp_ratio: float
    icmp_ratio: float
    syn_ratio: float
    ack_ratio: float
    rst_ratio: float
    fin_ratio: float
    icmp_echo_request_ratio: float
    icmp_echo_reply_ratio: float
    unique_dst_ports: int
    privileged_dst_port_ratio: float
    avg_packet_length: float

    def metric_values(self) -> dict[str, float]:
        """Return numeric fields used by class-level summary aggregation."""

        return {
            "packet_count": float(self.packet_count),
            "total_bytes": float(self.total_bytes),
            "duration_sec": self.duration_sec,
            "pps": self.pps,
            "tcp_ratio": self.tcp_ratio,
            "udp_ratio": self.udp_ratio,
            "icmp_ratio": self.icmp_ratio,
            "syn_ratio": self.syn_ratio,
            "ack_ratio": self.ack_ratio,
            "rst_ratio": self.rst_ratio,
            "fin_ratio": self.fin_ratio,
            "icmp_echo_request_ratio": self.icmp_echo_request_ratio,
            "icmp_echo_reply_ratio": self.icmp_echo_reply_ratio,
            "unique_dst_ports": float(self.unique_dst_ports),
            "privileged_dst_port_ratio": self.privileged_dst_port_ratio,
            "avg_packet_length": self.avg_packet_length,
        }


def collect_labeled_snippet_paths(labels_root: str | Path) -> dict[str, list[Path]]:
    """Collect pcap paths by exact label, combining train and test directories."""

    root = Path(labels_root)
    collected = {label: [] for label in LABEL_ORDER}
    for split in SPLITS:
        for (category, directory_name), label in LABEL_DIRECTORY_MAP.items():
            label_dir = root / split / category / directory_name
            if not label_dir.exists():
                continue
            collected[label].extend(_iter_sorted_pcaps(label_dir))

    return {label: sorted(paths) for label, paths in collected.items()}


def sample_labeled_snippet_paths(
    label_paths: dict[str, list[Path]],
    *,
    sample_per_class: int = DEFAULT_SAMPLE_PER_CLASS,
    seed: int = DEFAULT_SEED,
) -> dict[str, list[Path]]:
    """Apply an equal deterministic cap to each label's collected pcap paths."""

    if sample_per_class <= 0:
        raise ValueError("sample_per_class must be positive")

    rng = random.Random(seed)
    sampled: dict[str, list[Path]] = {}
    for label in LABEL_ORDER:
        paths = sorted(label_paths.get(label, []))
        if len(paths) > sample_per_class:
            sampled[label] = sorted(rng.sample(paths, sample_per_class))
        else:
            sampled[label] = paths
    return sampled


def extract_snippet_feature(pcap_path: str | Path) -> SnippetFeature:
    """Stream one small snippet pcap and compute lightweight reference features."""

    path = Path(pcap_path)
    packet_count = 0
    total_bytes = 0
    tcp_packets = 0
    udp_packets = 0
    icmp_packets = 0
    syn_count = 0
    ack_count = 0
    rst_count = 0
    fin_count = 0
    icmp_echo_request_count = 0
    icmp_echo_reply_count = 0
    first_timestamp: float | None = None
    last_timestamp: float | None = None
    dst_ports: set[int] = set()
    dst_port_packet_count = 0
    privileged_dst_port_count = 0

    for record in iter_packet_records(path):
        if packet_count == 0:
            first_timestamp = record.timestamp
        last_timestamp = record.timestamp
        packet_count += 1
        total_bytes += record.frame_len

        if record.ip_proto_name == "TCP":
            tcp_packets += 1
            if "S" in record.tcp_flags:
                syn_count += 1
            if "A" in record.tcp_flags:
                ack_count += 1
            if "R" in record.tcp_flags:
                rst_count += 1
            if "F" in record.tcp_flags:
                fin_count += 1
        elif record.ip_proto_name == "UDP":
            udp_packets += 1
        elif record.ip_proto_name == "ICMP":
            icmp_packets += 1

        if record.is_icmp_echo_request:
            icmp_echo_request_count += 1
        if record.is_icmp_echo_reply:
            icmp_echo_reply_count += 1

        if record.dport is not None:
            dst_port_packet_count += 1
            dst_ports.add(record.dport)
            if record.dport <= 1023:
                privileged_dst_port_count += 1

    duration_sec = _duration(first_timestamp, last_timestamp)
    return SnippetFeature(
        path=path,
        packet_count=packet_count,
        total_bytes=total_bytes,
        duration_sec=duration_sec,
        pps=_pps(packet_count, duration_sec),
        tcp_ratio=_safe_ratio(tcp_packets, packet_count),
        udp_ratio=_safe_ratio(udp_packets, packet_count),
        icmp_ratio=_safe_ratio(icmp_packets, packet_count),
        syn_ratio=_safe_ratio(syn_count, packet_count),
        ack_ratio=_safe_ratio(ack_count, packet_count),
        rst_ratio=_safe_ratio(rst_count, packet_count),
        fin_ratio=_safe_ratio(fin_count, packet_count),
        icmp_echo_request_ratio=_safe_ratio(icmp_echo_request_count, packet_count),
        icmp_echo_reply_ratio=_safe_ratio(icmp_echo_reply_count, packet_count),
        unique_dst_ports=len(dst_ports),
        privileged_dst_port_ratio=_safe_ratio(
            privileged_dst_port_count,
            dst_port_packet_count,
        ),
        avg_packet_length=_safe_ratio(total_bytes, packet_count),
    )


def summarize_label_features(label: str, features: list[SnippetFeature]) -> dict[str, Any]:
    """Build one combined split summary row for a label's sampled snippets."""

    row: dict[str, Any] = {
        "label": label,
        "split": SPLIT_COMBINED,
        "sample_count": len(features),
    }
    for field in SNIPPET_FEATURE_FIELDS:
        values = [feature.metric_values()[field] for feature in features]
        row[f"{field}_mean"] = mean(values) if values else 0.0
        row[f"{field}_median"] = median(values) if values else 0.0
        row[f"{field}_p90"] = _percentile(values, 0.90)
    return row


def build_snippet_reference_summary(
    labels_root: str | Path,
    *,
    sample_per_class: int = DEFAULT_SAMPLE_PER_CLASS,
    seed: int = DEFAULT_SEED,
) -> list[dict[str, Any]]:
    """Collect, sample, stream, and summarize labeled snippets into four rows."""

    collected_paths = collect_labeled_snippet_paths(labels_root)
    sampled_paths = sample_labeled_snippet_paths(
        collected_paths,
        sample_per_class=sample_per_class,
        seed=seed,
    )

    rows: list[dict[str, Any]] = []
    for label in LABEL_ORDER:
        features = [extract_snippet_feature(path) for path in sampled_paths[label]]
        rows.append(summarize_label_features(label, features))
    return rows


def write_snippet_reference_summary(
    rows: list[dict[str, Any]],
    csv_path: str | Path,
) -> Path:
    """Write snippet reference summary rows to CSV with a stable schema."""

    path = Path(csv_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=SNIPPET_REFERENCE_CSV_COLUMNS)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
    return path


def export_snippet_reference_summary(
    labels_root: str | Path,
    output_dir: str | Path,
    *,
    sample_per_class: int = DEFAULT_SAMPLE_PER_CLASS,
    seed: int = DEFAULT_SEED,
) -> Path:
    """Export the bounded combined-label snippet reference summary CSV."""

    rows = build_snippet_reference_summary(
        labels_root,
        sample_per_class=sample_per_class,
        seed=seed,
    )
    return write_snippet_reference_summary(
        rows,
        Path(output_dir) / "snippet_reference_summary.csv",
    )


def _iter_sorted_pcaps(label_dir: Path) -> list[Path]:
    return sorted(path for path in label_dir.rglob("*.pcap") if path.is_file())


def _duration(first_timestamp: float | None, last_timestamp: float | None) -> float:
    if first_timestamp is None or last_timestamp is None:
        return 0.0
    return max(0.0, last_timestamp - first_timestamp)


def _pps(packet_count: int, duration_sec: float) -> float:
    if packet_count == 0:
        return 0.0
    if duration_sec <= 0:
        return float(packet_count)
    return packet_count / duration_sec


def _safe_ratio(part: int | float, whole: int | float) -> float:
    if whole == 0:
        return 0.0
    return float(part) / float(whole)


def _percentile(values: list[float], percentile: float) -> float:
    if not values:
        return 0.0
    if not 0 <= percentile <= 1:
        raise ValueError("percentile must be between 0 and 1")

    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])

    position = (len(ordered) - 1) * percentile
    lower_index = int(position)
    upper_index = min(lower_index + 1, len(ordered) - 1)
    fraction = position - lower_index
    lower_value = ordered[lower_index]
    upper_value = ordered[upper_index]
    return float(lower_value + (upper_value - lower_value) * fraction)
