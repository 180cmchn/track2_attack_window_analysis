# pyright: reportMissingImports=false

from __future__ import annotations

import csv
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from track2_analysis.anomaly_detection import (
    ABNORMAL_PERIOD_CSV_COLUMNS,
    GRANULARITY_COMPARISON_CSV_COLUMNS,
    STABLE_WINDOW_CSV_COLUMNS,
)
from track2_analysis.comparison import export_comparison_tables
from track2_analysis.snippet_reference import SNIPPET_REFERENCE_CSV_COLUMNS
from track2_analysis.windowing import WINDOW_CSV_COLUMNS


FIXTURE_CAPTURE_START_EPOCH = 1_700_000_000.0
FIXTURE_WINDOW_SIZES = (1, 10, 30)


def write_synthetic_report_artifacts(input_dir: Path, figures_dir: Path) -> dict[str, Path]:
    input_dir.mkdir(parents=True, exist_ok=True)
    figures_dir.mkdir(parents=True, exist_ok=True)

    window_metrics_by_size: dict[int, list[dict[str, Any]]] = {
        1: [_window_row_1s(window_index) for window_index in range(100)]
    }
    for window_size in (10, 30):
        window_metrics_by_size[window_size] = _aggregate_window_rows(
            window_metrics_by_size[1],
            window_size,
        )
    abnormal_periods = [
        _abnormal_period("1s-001", 1, 24, 35, "short_spike"),
        _abnormal_period("1s-002", 1, 62, 70, "sustained_large_flow"),
        _abnormal_period("10s-001", 10, 2, 3, "short_spike"),
        _abnormal_period("10s-002", 10, 6, 7, "sustained_large_flow"),
        _abnormal_period("30s-001", 30, 0, 1, "short_spike"),
        _abnormal_period("30s-002", 30, 2, 2, "sustained_large_flow"),
    ]
    stable_windows = _stable_window_rows(window_metrics_by_size)

    paths = {
        "window_metrics_1s": input_dir / "window_metrics_1s.csv",
        "window_metrics_10s": input_dir / "window_metrics_10s.csv",
        "window_metrics_30s": input_dir / "window_metrics_30s.csv",
        "abnormal_periods": input_dir / "abnormal_periods.csv",
        "stable_windows": input_dir / "stable_windows.csv",
        "snippet_reference_summary": input_dir / "snippet_reference_summary.csv",
        "granularity_comparison": input_dir / "granularity_comparison.csv",
    }

    for window_size in FIXTURE_WINDOW_SIZES:
        _write_csv(
            paths[f"window_metrics_{window_size}s"],
            WINDOW_CSV_COLUMNS,
            window_metrics_by_size[window_size],
        )
    _write_csv(paths["abnormal_periods"], ABNORMAL_PERIOD_CSV_COLUMNS, abnormal_periods)
    _write_csv(paths["stable_windows"], STABLE_WINDOW_CSV_COLUMNS, stable_windows)
    _write_csv(
        paths["snippet_reference_summary"],
        SNIPPET_REFERENCE_CSV_COLUMNS,
        _snippet_reference_rows(),
    )
    _write_csv(
        paths["granularity_comparison"],
        GRANULARITY_COMPARISON_CSV_COLUMNS,
        _granularity_rows(window_metrics_by_size, abnormal_periods),
    )

    comparison_paths = export_comparison_tables(
        [row for window_size in FIXTURE_WINDOW_SIZES for row in window_metrics_by_size[window_size]],
        abnormal_periods,
        stable_windows,
        input_dir,
    )
    figure_paths = _write_fixture_figures(figures_dir)

    return {
        **paths,
        **comparison_paths,
        **figure_paths,
    }


def _window_row_1s(window_index: int) -> dict[str, Any]:
    start_rel_sec = float(window_index)
    end_rel_sec = float(window_index + 1)
    packet_count = 42 + (window_index % 8) * 4
    avg_pkt_len = 150 + (window_index % 5) * 22
    tcp_ratio = 0.38
    udp_ratio = 0.34
    icmp_ratio = 0.18
    syn_ratio = 0.04
    ack_ratio = 0.11
    rst_count = 0
    icmp_echo_request_ratio = 0.06
    icmp_echo_reply_ratio = 0.05
    top_session_share = 0.25
    top_session = f"UDP|10.0.0.{window_index % 20 + 1}|10.0.1.10|5300|53"
    max_pkt_len = 900.0
    p50_pkt_len = 420.0
    p90_pkt_len = 720.0
    unique_sessions = 8 + (window_index % 4)

    if 24 <= window_index <= 35:
        packet_count += 88 + (window_index % 3) * 6
        avg_pkt_len += 45
        tcp_ratio = 0.52
        udp_ratio = 0.16
        icmp_ratio = 0.24
        syn_ratio = 0.09
        ack_ratio = 0.18
        rst_count = 1
        icmp_echo_request_ratio = 0.12
        icmp_echo_reply_ratio = 0.10
        top_session_share = 0.36
        top_session = (
            "ICMP|172.16.0.10|172.16.0.20||"
            if window_index % 2 == 0
            else "TCP|10.0.0.200|10.0.1.20|4000|80"
        )
        max_pkt_len = 1514.0
        p50_pkt_len = 760.0
        p90_pkt_len = 1320.0
        unique_sessions = 6 + (window_index % 3)
    elif 62 <= window_index <= 70:
        packet_count += 72 + (window_index % 2) * 5
        avg_pkt_len += 130
        tcp_ratio = 0.68
        udp_ratio = 0.14
        icmp_ratio = 0.10
        syn_ratio = 0.14
        ack_ratio = 0.24
        rst_count = 1
        icmp_echo_request_ratio = 0.03
        icmp_echo_reply_ratio = 0.03
        top_session_share = 0.48
        top_session = "TCP|10.0.0.250|10.0.1.30|4001|443"
        max_pkt_len = 1514.0
        p50_pkt_len = 980.0
        p90_pkt_len = 1460.0
        unique_sessions = 5 + (window_index % 2)

    tcp_packets, udp_packets, icmp_packets, other_packets = _protocol_counts(
        packet_count,
        tcp_ratio,
        udp_ratio,
        icmp_ratio,
    )
    byte_count = int(packet_count * avg_pkt_len)
    top_session_packets = max(1, int(packet_count * top_session_share))
    top_session_bytes = max(1, int(byte_count * min(0.72, top_session_share + 0.06)))
    syn_count = max(1, int(packet_count * syn_ratio))
    ack_count = max(1, int(packet_count * ack_ratio))
    fin_count = 1
    icmp_echo_request_count = min(icmp_packets, int(packet_count * icmp_echo_request_ratio))
    icmp_echo_reply_count = min(icmp_packets, int(packet_count * icmp_echo_reply_ratio))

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
        "tcp_ratio": tcp_packets / packet_count,
        "udp_ratio": udp_packets / packet_count,
        "icmp_ratio": icmp_packets / packet_count,
        "other_ratio": other_packets / packet_count,
        "syn_count": syn_count,
        "ack_count": ack_count,
        "rst_count": rst_count,
        "fin_count": fin_count,
        "icmp_echo_request_count": icmp_echo_request_count,
        "icmp_echo_reply_count": icmp_echo_reply_count,
        "avg_pkt_len": float(avg_pkt_len),
        "min_pkt_len": 54.0,
        "max_pkt_len": max_pkt_len,
        "p50_pkt_len": p50_pkt_len,
        "p90_pkt_len": p90_pkt_len,
        "unique_sessions": unique_sessions,
        "top_session": top_session,
        "top_session_packets": top_session_packets,
        "top_session_bytes": top_session_bytes,
    }


def _aggregate_window_rows(
    window_metrics_1s: list[dict[str, Any]],
    window_size_sec: int,
) -> list[dict[str, Any]]:
    aggregated_rows: list[dict[str, Any]] = []
    for chunk_start in range(0, len(window_metrics_1s), window_size_sec):
        chunk = window_metrics_1s[chunk_start : chunk_start + window_size_sec]
        if len(chunk) < window_size_sec:
            break

        packet_count = sum(int(row["packet_count"]) for row in chunk)
        byte_count = sum(int(row["byte_count"]) for row in chunk)
        tcp_packets = sum(int(row["tcp_packets"]) for row in chunk)
        udp_packets = sum(int(row["udp_packets"]) for row in chunk)
        icmp_packets = sum(int(row["icmp_packets"]) for row in chunk)
        other_packets = sum(int(row["other_packets"]) for row in chunk)
        syn_count = sum(int(row["syn_count"]) for row in chunk)
        ack_count = sum(int(row["ack_count"]) for row in chunk)
        rst_count = sum(int(row["rst_count"]) for row in chunk)
        fin_count = sum(int(row["fin_count"]) for row in chunk)
        icmp_echo_request_count = sum(int(row["icmp_echo_request_count"]) for row in chunk)
        icmp_echo_reply_count = sum(int(row["icmp_echo_reply_count"]) for row in chunk)
        avg_pkt_len = byte_count / packet_count if packet_count else 0.0
        min_pkt_len = min(float(row["min_pkt_len"]) for row in chunk)
        max_pkt_len = max(float(row["max_pkt_len"]) for row in chunk)
        p50_pkt_len = _weighted_average(chunk, "p50_pkt_len")
        p90_pkt_len = max(float(row["p90_pkt_len"]) for row in chunk)
        top_row = max(
            chunk,
            key=lambda row: (
                int(row["top_session_packets"]),
                int(row["top_session_bytes"]),
                str(row["top_session"]),
            ),
        )

        window_index = chunk_start // window_size_sec
        start_rel_sec = float(chunk_start)
        end_rel_sec = float(chunk_start + window_size_sec)
        aggregated_rows.append(
            {
                "window_size_sec": window_size_sec,
                "window_index": window_index,
                "start_utc": _utc_at_relative_second(start_rel_sec),
                "end_utc": _utc_at_relative_second(end_rel_sec),
                "start_rel_sec": start_rel_sec,
                "end_rel_sec": end_rel_sec,
                "packet_count": packet_count,
                "byte_count": byte_count,
                "pps": packet_count / float(window_size_sec),
                "bps": byte_count * 8 / float(window_size_sec),
                "tcp_packets": tcp_packets,
                "udp_packets": udp_packets,
                "icmp_packets": icmp_packets,
                "other_packets": other_packets,
                "tcp_ratio": tcp_packets / packet_count if packet_count else 0.0,
                "udp_ratio": udp_packets / packet_count if packet_count else 0.0,
                "icmp_ratio": icmp_packets / packet_count if packet_count else 0.0,
                "other_ratio": other_packets / packet_count if packet_count else 0.0,
                "syn_count": syn_count,
                "ack_count": ack_count,
                "rst_count": rst_count,
                "fin_count": fin_count,
                "icmp_echo_request_count": icmp_echo_request_count,
                "icmp_echo_reply_count": icmp_echo_reply_count,
                "avg_pkt_len": avg_pkt_len,
                "min_pkt_len": min_pkt_len,
                "max_pkt_len": max_pkt_len,
                "p50_pkt_len": p50_pkt_len,
                "p90_pkt_len": p90_pkt_len,
                "unique_sessions": max(int(row["unique_sessions"]) for row in chunk) + 1,
                "top_session": str(top_row["top_session"]),
                "top_session_packets": int(top_row["top_session_packets"]),
                "top_session_bytes": int(top_row["top_session_bytes"]),
            }
        )
    return aggregated_rows


def _stable_window_rows(window_metrics_by_size: dict[int, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    stable_specs = [
        (1, 4, 0.21),
        (1, 9, 0.24),
        (1, 14, 0.27),
        (1, 19, 0.29),
        (1, 40, 0.20),
        (1, 45, 0.22),
        (1, 50, 0.25),
        (1, 55, 0.28),
        (10, 0, 0.31),
        (10, 1, 0.33),
        (10, 4, 0.30),
        (10, 5, 0.34),
        (30, 0, 0.32),
        (30, 1, 0.35),
    ]
    index_by_size = {
        window_size: {int(row["window_index"]): row for row in rows}
        for window_size, rows in window_metrics_by_size.items()
    }

    stable_rows: list[dict[str, Any]] = []
    for stable_id, (window_size_sec, window_index, anomaly_score) in enumerate(stable_specs, start=1):
        row = index_by_size[window_size_sec][window_index]
        stable_row = {
            "stable_id": stable_id,
            "window_size_sec": window_size_sec,
            "window_index": window_index,
            "start_rel_sec": row["start_rel_sec"],
            "end_rel_sec": row["end_rel_sec"],
            "anomaly_score": anomaly_score,
            "packet_count": row["packet_count"],
            "byte_count": row["byte_count"],
            "pps": row["pps"],
            "bps": row["bps"],
            "unique_sessions": row["unique_sessions"],
            "syn_count": row["syn_count"],
            "icmp_packets": row["icmp_packets"],
            "top_session_bytes": row["top_session_bytes"],
        }
        if "start_utc" in STABLE_WINDOW_CSV_COLUMNS:
            stable_row["start_utc"] = row["start_utc"]
            stable_row["end_utc"] = row["end_utc"]
        stable_rows.append(stable_row)
    return stable_rows


def _abnormal_period(
    period_id: str,
    window_size_sec: int,
    start_window_index: int,
    end_window_index: int,
    reason_code: str,
) -> dict[str, Any]:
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
        "max_score": 11.8 if reason_code == "short_spike" else 9.6,
        "max_pps": _period_max_pps(window_size_sec, reason_code),
        "max_bps": 354_000.0 if reason_code == "short_spike" else 476_000.0,
        "max_packet_count": 162 if reason_code == "short_spike" else 147,
        "max_top_session_bytes": 63_000 if reason_code == "short_spike" else 78_000,
    }
    if "start_utc" in ABNORMAL_PERIOD_CSV_COLUMNS:
        row["start_utc"] = _utc_at_relative_second(start_rel_sec)
        row["end_utc"] = _utc_at_relative_second(end_rel_sec)
    return row


def _granularity_rows(
    window_metrics_by_size: dict[int, list[dict[str, Any]]],
    abnormal_periods: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    period_count_by_size = {
        window_size: sum(1 for row in abnormal_periods if int(row["window_size_sec"]) == window_size)
        for window_size in FIXTURE_WINDOW_SIZES
    }
    return [
        {
            "window_size_sec": window_size,
            "abnormal_period_count": period_count_by_size[window_size],
            "max_pps": max(float(row["pps"]) for row in window_metrics_by_size[window_size]),
            "max_bps": max(float(row["bps"]) for row in window_metrics_by_size[window_size]),
            "conclusion_consistent": True,
        }
        for window_size in FIXTURE_WINDOW_SIZES
    ]


def _snippet_reference_rows() -> list[dict[str, Any]]:
    return [
        _snippet_row(
            label="Normal-Business",
            sample_count=48,
            packet_count=82.0,
            total_bytes=18_040.0,
            duration_sec=4.2,
            pps=19.5,
            tcp_ratio=0.46,
            udp_ratio=0.31,
            icmp_ratio=0.11,
            syn_ratio=0.03,
            ack_ratio=0.19,
            rst_ratio=0.01,
            fin_ratio=0.02,
            icmp_echo_request_ratio=0.03,
            icmp_echo_reply_ratio=0.03,
            unique_dst_ports=5.0,
            privileged_dst_port_ratio=0.44,
            avg_packet_length=220.0,
        ),
        _snippet_row(
            label="ICMP-Echo-Probe_Flood-Candidate",
            sample_count=48,
            packet_count=240.0,
            total_bytes=31_200.0,
            duration_sec=2.0,
            pps=120.0,
            tcp_ratio=0.08,
            udp_ratio=0.06,
            icmp_ratio=0.82,
            syn_ratio=0.00,
            ack_ratio=0.00,
            rst_ratio=0.00,
            fin_ratio=0.00,
            icmp_echo_request_ratio=0.41,
            icmp_echo_reply_ratio=0.39,
            unique_dst_ports=1.0,
            privileged_dst_port_ratio=0.00,
            avg_packet_length=130.0,
        ),
        _snippet_row(
            label="TCP-Probe_Flood-Candidate",
            sample_count=48,
            packet_count=295.0,
            total_bytes=34_220.0,
            duration_sec=2.1,
            pps=140.0,
            tcp_ratio=0.84,
            udp_ratio=0.07,
            icmp_ratio=0.04,
            syn_ratio=0.29,
            ack_ratio=0.08,
            rst_ratio=0.03,
            fin_ratio=0.01,
            icmp_echo_request_ratio=0.00,
            icmp_echo_reply_ratio=0.00,
            unique_dst_ports=24.0,
            privileged_dst_port_ratio=0.86,
            avg_packet_length=116.0,
        ),
        _snippet_row(
            label="TCP-Service-Port-Abnormal",
            sample_count=48,
            packet_count=178.0,
            total_bytes=160_200.0,
            duration_sec=1.8,
            pps=98.0,
            tcp_ratio=0.88,
            udp_ratio=0.04,
            icmp_ratio=0.03,
            syn_ratio=0.16,
            ack_ratio=0.22,
            rst_ratio=0.04,
            fin_ratio=0.02,
            icmp_echo_request_ratio=0.00,
            icmp_echo_reply_ratio=0.00,
            unique_dst_ports=8.0,
            privileged_dst_port_ratio=0.91,
            avg_packet_length=900.0,
        ),
    ]


def _snippet_row(
    *,
    label: str,
    sample_count: int,
    packet_count: float,
    total_bytes: float,
    duration_sec: float,
    pps: float,
    tcp_ratio: float,
    udp_ratio: float,
    icmp_ratio: float,
    syn_ratio: float,
    ack_ratio: float,
    rst_ratio: float,
    fin_ratio: float,
    icmp_echo_request_ratio: float,
    icmp_echo_reply_ratio: float,
    unique_dst_ports: float,
    privileged_dst_port_ratio: float,
    avg_packet_length: float,
) -> dict[str, Any]:
    base_values = {
        "packet_count": packet_count,
        "total_bytes": total_bytes,
        "duration_sec": duration_sec,
        "pps": pps,
        "tcp_ratio": tcp_ratio,
        "udp_ratio": udp_ratio,
        "icmp_ratio": icmp_ratio,
        "syn_ratio": syn_ratio,
        "ack_ratio": ack_ratio,
        "rst_ratio": rst_ratio,
        "fin_ratio": fin_ratio,
        "icmp_echo_request_ratio": icmp_echo_request_ratio,
        "icmp_echo_reply_ratio": icmp_echo_reply_ratio,
        "unique_dst_ports": unique_dst_ports,
        "privileged_dst_port_ratio": privileged_dst_port_ratio,
        "avg_packet_length": avg_packet_length,
    }
    row: dict[str, Any] = {
        "label": label,
        "split": "combined",
        "sample_count": sample_count,
    }
    for field, value in base_values.items():
        row[f"{field}_mean"] = value
        row[f"{field}_median"] = _scaled_metric(value, 0.94, field)
        row[f"{field}_p90"] = _scaled_metric(value, 1.18, field)
    return row


def _scaled_metric(value: float, multiplier: float, field_name: str) -> float:
    scaled = value * multiplier
    if "ratio" in field_name:
        return max(0.0, min(1.0, scaled))
    return scaled


def _weighted_average(rows: list[dict[str, Any]], field_name: str) -> float:
    total_packets = sum(int(row["packet_count"]) for row in rows)
    if total_packets == 0:
        return 0.0
    weighted_total = sum(float(row[field_name]) * int(row["packet_count"]) for row in rows)
    return weighted_total / total_packets


def _protocol_counts(
    packet_count: int,
    tcp_ratio: float,
    udp_ratio: float,
    icmp_ratio: float,
) -> tuple[int, int, int, int]:
    tcp_packets = int(packet_count * tcp_ratio)
    udp_packets = int(packet_count * udp_ratio)
    icmp_packets = int(packet_count * icmp_ratio)
    other_packets = packet_count - tcp_packets - udp_packets - icmp_packets
    return tcp_packets, udp_packets, icmp_packets, other_packets


def _period_max_pps(window_size_sec: int, reason_code: str) -> float:
    max_packet_count = 162 if reason_code == "short_spike" else 147
    return max_packet_count / float(window_size_sec)


def _utc_at_relative_second(relative_second: float) -> str:
    return datetime.fromtimestamp(
        FIXTURE_CAPTURE_START_EPOCH + relative_second,
        tz=timezone.utc,
    ).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _write_fixture_figures(figures_dir: Path) -> dict[str, Path]:
    import matplotlib  # type: ignore[reportMissingImports]

    matplotlib.use("Agg", force=True)
    import matplotlib.pyplot as plt  # type: ignore[reportMissingImports]

    figure_specs = {
        **{f"window_rates_{window_size}s": f"Synthetic {window_size}s UTC window rates" for window_size in FIXTURE_WINDOW_SIZES},
        "protocol_mix_abnormal_vs_stable": "Synthetic protocol mix",
        "packet_length_distribution_abnormal_vs_stable": "Synthetic packet length distribution",
    }
    figure_paths: dict[str, Path] = {}
    for figure_key, title in figure_specs.items():
        figure_path = figures_dir / f"{figure_key}.png"
        figure_path.parent.mkdir(parents=True, exist_ok=True)
        fig, axis = plt.subplots(figsize=(8, 5), constrained_layout=True)
        x_values = list(range(12))
        y_values = [(index % 4) * 2 + index for index in x_values]
        axis.plot(x_values, y_values, marker="o", linewidth=2)
        axis.fill_between(x_values, y_values, alpha=0.18)
        axis.set_title(title)
        axis.set_xlabel("Fixture sample")
        axis.set_ylabel("Deterministic value")
        fig.savefig(figure_path, dpi=160, bbox_inches="tight", facecolor="white")
        plt.close(fig)
        figure_paths[figure_key] = figure_path
    return figure_paths


def _write_csv(csv_path: Path, fieldnames: list[str], rows: list[dict[str, Any]]) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
