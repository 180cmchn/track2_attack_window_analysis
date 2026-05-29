# pyright: reportMissingImports=false

from __future__ import annotations

import csv
from pathlib import Path

from scapy.all import Ether, ICMP, IP, Raw, TCP, UDP, wrpcap  # type: ignore[reportMissingImports]

from track2_analysis.snippet_reference import (
    LABEL_ORDER,
    SNIPPET_REFERENCE_CSV_COLUMNS,
    build_snippet_reference_summary,
    collect_labeled_snippet_paths,
    extract_snippet_feature,
    sample_labeled_snippet_paths,
    write_snippet_reference_summary,
)


BASE_TIME = 1_700_001_000.0


def test_collect_labeled_paths_combines_train_and_test_with_exact_label_mapping(tmp_path):
    labels_root = _write_synthetic_label_tree(tmp_path)

    collected = collect_labeled_snippet_paths(labels_root)

    assert list(collected) == list(LABEL_ORDER)
    assert {label: len(paths) for label, paths in collected.items()} == {
        "Normal-Business": 6,
        "ICMP-Echo-Probe_Flood-Candidate": 6,
        "TCP-Probe_Flood-Candidate": 6,
        "TCP-Service-Port-Abnormal": 6,
    }
    assert all(path.suffix == ".pcap" for paths in collected.values() for path in paths)
    assert all("ignored.txt" not in str(path) for paths in collected.values() for path in paths)
    normal_paths = [path.relative_to(labels_root).as_posix() for path in collected["Normal-Business"]]
    assert normal_paths[:2] == [
        "test/normal/Normal-Business/batch_00000/Normal-Business_test_0.pcap",
        "test/normal/Normal-Business/batch_00000/Normal-Business_test_1.pcap",
    ]


def test_sampling_uses_equal_cap_and_seeded_determinism(tmp_path):
    labels_root = _write_synthetic_label_tree(tmp_path)
    collected = collect_labeled_snippet_paths(labels_root)

    first = sample_labeled_snippet_paths(collected, sample_per_class=2, seed=42)
    second = sample_labeled_snippet_paths(collected, sample_per_class=2, seed=42)
    different_seed = sample_labeled_snippet_paths(collected, sample_per_class=2, seed=7)

    assert first == second
    assert all(len(paths) == 2 for paths in first.values())
    assert any(first[label] != different_seed[label] for label in LABEL_ORDER)


def test_extract_snippet_feature_streams_protocol_ratios_and_port_features(tmp_path):
    pcap_path = tmp_path / "feature_case.pcap"
    _write_feature_case_pcap(pcap_path)

    feature = extract_snippet_feature(pcap_path)

    assert feature.packet_count == 5
    assert feature.total_bytes == 267
    assert feature.duration_sec == 2.0
    assert feature.pps == 2.5
    assert feature.tcp_ratio == 0.4
    assert feature.udp_ratio == 0.2
    assert feature.icmp_ratio == 0.4
    assert feature.syn_ratio == 0.2
    assert feature.ack_ratio == 0.2
    assert feature.rst_ratio == 0.0
    assert feature.fin_ratio == 0.0
    assert feature.icmp_echo_request_ratio == 0.2
    assert feature.icmp_echo_reply_ratio == 0.2
    assert feature.unique_dst_ports == 3
    assert feature.privileged_dst_port_ratio == 2 / 3
    assert feature.avg_packet_length == 53.4


def test_summary_export_has_four_combined_rows_and_required_columns(tmp_path):
    labels_root = _write_synthetic_label_tree(tmp_path)
    rows = build_snippet_reference_summary(labels_root, sample_per_class=2, seed=42)
    output_path = write_snippet_reference_summary(rows, tmp_path / "snippet_reference_summary.csv")

    assert [row["label"] for row in rows] == list(LABEL_ORDER)
    assert all(row["split"] == "combined" for row in rows)
    assert all(row["sample_count"] == 2 for row in rows)
    normal = rows[0]
    assert normal["packet_count_mean"] == 5
    assert normal["packet_count_median"] == 5.0
    assert normal["pps_median"] == 2.5
    assert normal["tcp_ratio_mean"] == 0.4
    assert normal["udp_ratio_mean"] == 0.2
    assert normal["icmp_ratio_mean"] == 0.4
    assert normal["syn_ratio_mean"] == 0.2
    assert normal["icmp_echo_request_ratio_mean"] == 0.2
    assert normal["unique_dst_ports_median"] == 3.0

    with output_path.open(newline="", encoding="utf-8") as csv_file:
        reader = csv.DictReader(csv_file)
        csv_rows = list(reader)

    assert reader.fieldnames == SNIPPET_REFERENCE_CSV_COLUMNS
    assert len(csv_rows) == 4
    assert set(_required_columns()).issubset(reader.fieldnames or [])


def test_sample_per_class_must_be_positive(tmp_path):
    labels_root = _write_synthetic_label_tree(tmp_path)
    collected = collect_labeled_snippet_paths(labels_root)

    try:
        sample_labeled_snippet_paths(collected, sample_per_class=0)
    except ValueError as exc:
        assert "sample_per_class" in str(exc)
    else:
        raise AssertionError("sample_per_class=0 should fail")


def _write_synthetic_label_tree(tmp_path: Path) -> Path:
    labels_root = tmp_path / "labels"
    label_dirs = {
        "Normal-Business": ("normal", "Normal-Business"),
        "ICMP-Echo-Probe_Flood-Candidate": ("attack", "ICMP-Echo-Probe_Flood-Candidate"),
        "TCP-Probe_Flood-Candidate": ("attack", "TCP-Probe_Flood-Candidate"),
        "TCP-Service-Port-Abnormal": ("attack", "TCP-Service-Port-Abnormal"),
    }
    for label, (category, directory_name) in label_dirs.items():
        for split in ("train", "test"):
            batch_dir = labels_root / split / category / directory_name / "batch_00000"
            batch_dir.mkdir(parents=True, exist_ok=True)
            (batch_dir / "ignored.txt").write_text("not a pcap", encoding="utf-8")
            for index in range(3):
                _write_feature_case_pcap(batch_dir / f"{label}_{split}_{index}.pcap")
    return labels_root


def _write_feature_case_pcap(pcap_path: Path) -> None:
    packets = []

    def add(packet, relative_time: float) -> None:
        packet.time = BASE_TIME + relative_time
        packets.append(packet)

    add(
        Ether()
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=40_000, dport=80, flags="S")
        / Raw(load=b"x" * 10),
        0.0,
    )
    add(
        Ether()
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=40_001, dport=8080, flags="A")
        / Raw(load=b"x" * 20),
        0.5,
    )
    add(
        Ether()
        / IP(src="192.0.2.11", dst="198.51.100.21")
        / UDP(sport=5300, dport=53)
        / Raw(load=b"dns"),
        1.0,
    )
    add(
        Ether()
        / IP(src="192.0.2.12", dst="198.51.100.22")
        / ICMP(type="echo-request", id=1, seq=1),
        1.5,
    )
    add(
        Ether()
        / IP(src="192.0.2.13", dst="198.51.100.23")
        / ICMP(type="echo-reply", id=1, seq=1),
        2.0,
    )
    wrpcap(str(pcap_path), packets)


def _required_columns() -> list[str]:
    return [
        "label",
        "split",
        "sample_count",
        "packet_count_mean",
        "pps_median",
        "tcp_ratio_mean",
        "udp_ratio_mean",
        "icmp_ratio_mean",
        "syn_ratio_mean",
        "icmp_echo_request_ratio_mean",
        "unique_dst_ports_median",
    ]
