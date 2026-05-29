"""Bounded abnormal-vs-stable comparison exports for Track 2."""

from __future__ import annotations

import csv
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any


PROTOCOL_CATEGORIES = ("TCP", "UDP", "ICMP", "OTHER")

COMPARISON_CSV_COLUMNS = [
    "metric_group",
    "metric_name",
    "comparison_item",
    "abnormal_value",
    "stable_value",
    "delta",
    "ratio",
    "abnormal_count",
    "stable_count",
    "abnormal_window_count",
    "stable_window_count",
    "notes",
]

TOP_SESSIONS_CSV_COLUMNS = [
    "period_id",
    "session_key",
    "protocol",
    "src",
    "dst",
    "sport",
    "dport",
    "packet_count",
    "byte_count",
    "share_of_period_packets",
    "share_of_period_bytes",
    "rank",
]


@dataclass(frozen=True)
class ComparisonWindowRow:
    """Full bounded window metrics needed for comparison exports."""

    window_size_sec: int
    window_index: int
    start_rel_sec: float
    end_rel_sec: float
    packet_count: int
    byte_count: int
    pps: float
    bps: float
    tcp_packets: int
    udp_packets: int
    icmp_packets: int
    other_packets: int
    avg_pkt_len: float
    min_pkt_len: float
    max_pkt_len: float
    p50_pkt_len: float
    p90_pkt_len: float
    top_session: str
    top_session_packets: int
    top_session_bytes: int
    start_utc: str = ""
    end_utc: str = ""

    @property
    def key(self) -> tuple[int, int]:
        return (self.window_size_sec, self.window_index)


@dataclass(frozen=True)
class AbnormalPeriodRef:
    """Minimal abnormal-period range loaded from ``abnormal_periods.csv``."""

    period_id: str
    window_size_sec: int
    start_window_index: int
    end_window_index: int


@dataclass(frozen=True)
class StableWindowRef:
    """Minimal stable-window reference loaded from ``stable_windows.csv``."""

    window_size_sec: int
    window_index: int


def build_abnormal_vs_stable_comparison(
    window_rows: Iterable[ComparisonWindowRow | Mapping[str, Any] | Any],
    abnormal_periods: Iterable[AbnormalPeriodRef | Mapping[str, Any] | Any],
    stable_windows: Iterable[StableWindowRef | Mapping[str, Any] | Any],
) -> list[dict[str, Any]]:
    """Return comparison rows for protocol, length, rate, and top-session dimensions."""

    metrics, periods, stable_refs = _normalize_inputs(window_rows, abnormal_periods, stable_windows)
    abnormal_rows = [row for rows in _windows_by_abnormal_period(metrics, periods).values() for row in rows]
    stable_rows = _stable_metric_rows(metrics, stable_refs)

    rows: list[dict[str, Any]] = []
    rows.extend(_protocol_distribution_rows(abnormal_rows, stable_rows))
    rows.extend(_packet_length_rows(abnormal_rows, stable_rows))
    rows.extend(_rate_rows(abnormal_rows, stable_rows))
    rows.extend(_top_session_summary_rows(abnormal_rows, stable_rows))
    return rows


def summarize_top_sessions_by_abnormal_period(
    window_rows: Iterable[ComparisonWindowRow | Mapping[str, Any] | Any],
    abnormal_periods: Iterable[AbnormalPeriodRef | Mapping[str, Any] | Any],
) -> list[dict[str, Any]]:
    """Summarize deterministic top-session evidence for each abnormal period."""

    metrics = [_window_row_from_any(row) for row in window_rows]
    periods = [_abnormal_period_from_any(period) for period in abnormal_periods]
    period_windows = _windows_by_abnormal_period(metrics, periods)

    output_rows: list[dict[str, Any]] = []
    for period in sorted(periods, key=_period_sort_key):
        rows = period_windows.get(period.period_id, [])
        total_packets = sum(row.packet_count for row in rows)
        total_bytes = sum(row.byte_count for row in rows)
        session_totals: dict[str, dict[str, int]] = defaultdict(lambda: {"packet_count": 0, "byte_count": 0})

        for row in rows:
            if not row.top_session:
                continue
            if row.top_session_packets <= 0 and row.top_session_bytes <= 0:
                continue
            session_totals[row.top_session]["packet_count"] += row.top_session_packets
            session_totals[row.top_session]["byte_count"] += row.top_session_bytes

        ordered_sessions = sorted(
            session_totals.items(),
            key=lambda item: (
                -item[1]["packet_count"],
                -item[1]["byte_count"],
                item[0],
            ),
        )
        for rank, (session_key, totals) in enumerate(ordered_sessions, start=1):
            protocol, src, dst, sport, dport = _split_session_key(session_key)
            output_rows.append(
                {
                    "period_id": period.period_id,
                    "session_key": session_key,
                    "protocol": protocol,
                    "src": src,
                    "dst": dst,
                    "sport": sport,
                    "dport": dport,
                    "packet_count": totals["packet_count"],
                    "byte_count": totals["byte_count"],
                    "share_of_period_packets": _safe_ratio(totals["packet_count"], total_packets),
                    "share_of_period_bytes": _safe_ratio(totals["byte_count"], total_bytes),
                    "rank": rank,
                }
            )
    return output_rows


def export_comparison_tables(
    window_rows: Iterable[ComparisonWindowRow | Mapping[str, Any] | Any],
    abnormal_periods: Iterable[AbnormalPeriodRef | Mapping[str, Any] | Any],
    stable_windows: Iterable[StableWindowRef | Mapping[str, Any] | Any],
    output_dir: str | Path,
) -> dict[str, Path]:
    """Write comparison and abnormal top-session evidence CSVs."""

    metrics = [_window_row_from_any(row) for row in window_rows]
    periods = [_abnormal_period_from_any(period) for period in abnormal_periods]
    stable_refs = [_stable_window_from_any(window) for window in stable_windows]
    output_path = Path(output_dir)

    comparison_path = write_abnormal_vs_stable_comparison_csv(
        build_abnormal_vs_stable_comparison(metrics, periods, stable_refs),
        output_path / "abnormal_vs_stable_comparison.csv",
    )
    top_sessions_path = write_top_sessions_abnormal_periods_csv(
        summarize_top_sessions_by_abnormal_period(metrics, periods),
        output_path / "top_sessions_abnormal_periods.csv",
    )
    return {
        "abnormal_vs_stable_comparison": comparison_path,
        "top_sessions_abnormal_periods": top_sessions_path,
    }


def export_comparisons_from_csvs(
    input_dir: str | Path,
    output_dir: str | Path,
    *,
    window_sizes: Iterable[int] = (1, 10, 30),
) -> dict[str, Path]:
    """Export comparison tables from existing bounded CSV artifacts."""

    input_path = Path(input_dir)
    window_rows: list[ComparisonWindowRow] = []
    for window_size in window_sizes:
        metrics_path = input_path / f"window_metrics_{window_size}s.csv"
        if not metrics_path.exists():
            raise FileNotFoundError(f"missing window metrics CSV: {metrics_path}")
        window_rows.extend(read_window_metrics_csv(metrics_path))

    abnormal_path = input_path / "abnormal_periods.csv"
    if not abnormal_path.exists():
        raise FileNotFoundError(f"missing abnormal periods CSV: {abnormal_path}")
    stable_path = input_path / "stable_windows.csv"
    if not stable_path.exists():
        raise FileNotFoundError(f"missing stable windows CSV: {stable_path}")

    return export_comparison_tables(
        window_rows,
        read_abnormal_periods_csv(abnormal_path),
        read_stable_windows_csv(stable_path),
        output_dir,
    )


def read_window_metrics_csv(csv_path: str | Path) -> list[ComparisonWindowRow]:
    """Load full window metrics needed for abnormal-vs-stable comparison."""

    path = Path(csv_path)
    with path.open(newline="", encoding="utf-8") as csv_file:
        return [_window_row_from_any(row) for row in csv.DictReader(csv_file)]


def read_abnormal_periods_csv(csv_path: str | Path) -> list[AbnormalPeriodRef]:
    """Load abnormal-period ranges from a bounded anomaly export."""

    path = Path(csv_path)
    with path.open(newline="", encoding="utf-8") as csv_file:
        return [_abnormal_period_from_any(row) for row in csv.DictReader(csv_file)]


def read_stable_windows_csv(csv_path: str | Path) -> list[StableWindowRef]:
    """Load stable-window references from a bounded anomaly export."""

    path = Path(csv_path)
    with path.open(newline="", encoding="utf-8") as csv_file:
        return [_stable_window_from_any(row) for row in csv.DictReader(csv_file)]


def write_abnormal_vs_stable_comparison_csv(
    rows: Iterable[Mapping[str, Any]],
    csv_path: str | Path,
) -> Path:
    """Write the abnormal-vs-stable comparison table with a stable schema."""

    path = Path(csv_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=COMPARISON_CSV_COLUMNS)
        writer.writeheader()
        for row in rows:
            writer.writerow({column: row.get(column, "") for column in COMPARISON_CSV_COLUMNS})
    return path


def write_top_sessions_abnormal_periods_csv(
    rows: Iterable[Mapping[str, Any]],
    csv_path: str | Path,
) -> Path:
    """Write deterministic top-session evidence rows for abnormal periods."""

    path = Path(csv_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=TOP_SESSIONS_CSV_COLUMNS)
        writer.writeheader()
        for row in rows:
            writer.writerow({column: row.get(column, "") for column in TOP_SESSIONS_CSV_COLUMNS})
    return path


def _normalize_inputs(
    window_rows: Iterable[ComparisonWindowRow | Mapping[str, Any] | Any],
    abnormal_periods: Iterable[AbnormalPeriodRef | Mapping[str, Any] | Any],
    stable_windows: Iterable[StableWindowRef | Mapping[str, Any] | Any],
) -> tuple[list[ComparisonWindowRow], list[AbnormalPeriodRef], list[StableWindowRef]]:
    return (
        [_window_row_from_any(row) for row in window_rows],
        [_abnormal_period_from_any(period) for period in abnormal_periods],
        [_stable_window_from_any(window) for window in stable_windows],
    )


def _protocol_distribution_rows(
    abnormal_rows: Sequence[ComparisonWindowRow],
    stable_rows: Sequence[ComparisonWindowRow],
) -> list[dict[str, Any]]:
    abnormal_total = sum(row.packet_count for row in abnormal_rows)
    stable_total = sum(row.packet_count for row in stable_rows)
    rows: list[dict[str, Any]] = []
    for protocol in PROTOCOL_CATEGORIES:
        field_name = f"{protocol.lower()}_packets" if protocol != "OTHER" else "other_packets"
        abnormal_count = sum(int(getattr(row, field_name)) for row in abnormal_rows)
        stable_count = sum(int(getattr(row, field_name)) for row in stable_rows)
        rows.append(
            _comparison_row(
                "protocol_distribution",
                "packet_share",
                protocol,
                _safe_ratio(abnormal_count, abnormal_total),
                _safe_ratio(stable_count, stable_total),
                abnormal_count=abnormal_count,
                stable_count=stable_count,
                abnormal_window_count=len(abnormal_rows),
                stable_window_count=len(stable_rows),
                notes="Packet share by protocol family; categories are emitted even when count is zero.",
            )
        )
    return rows


def _packet_length_rows(
    abnormal_rows: Sequence[ComparisonWindowRow],
    stable_rows: Sequence[ComparisonWindowRow],
) -> list[dict[str, Any]]:
    abnormal_traffic = [row for row in abnormal_rows if row.packet_count > 0]
    stable_traffic = [row for row in stable_rows if row.packet_count > 0]
    specs = [
        ("avg_pkt_len_mean", "avg_pkt_len", _mean),
        ("min_pkt_len_min", "min_pkt_len", _min),
        ("max_pkt_len_max", "max_pkt_len", _max),
        ("p50_pkt_len_mean", "p50_pkt_len", _mean),
        ("p90_pkt_len_mean", "p90_pkt_len", _mean),
    ]
    return [
        _comparison_row(
            "packet_length",
            metric_name,
            field_name,
            reducer([float(getattr(row, field_name)) for row in abnormal_traffic]),
            reducer([float(getattr(row, field_name)) for row in stable_traffic]),
            abnormal_window_count=len(abnormal_traffic),
            stable_window_count=len(stable_traffic),
            notes="Window packet-length statistics summarized over traffic-bearing windows.",
        )
        for metric_name, field_name, reducer in specs
    ]


def _rate_rows(
    abnormal_rows: Sequence[ComparisonWindowRow],
    stable_rows: Sequence[ComparisonWindowRow],
) -> list[dict[str, Any]]:
    specs = [
        ("pps_mean", "pps", _mean),
        ("pps_max", "pps", _max),
        ("bps_mean", "bps", _mean),
        ("bps_max", "bps", _max),
        ("packet_count_total", "packet_count", sum),
        ("packet_count_mean", "packet_count", _mean),
        ("byte_count_total", "byte_count", sum),
        ("byte_count_mean", "byte_count", _mean),
    ]
    return [
        _comparison_row(
            "rate",
            metric_name,
            field_name,
            reducer([float(getattr(row, field_name)) for row in abnormal_rows]),
            reducer([float(getattr(row, field_name)) for row in stable_rows]),
            abnormal_window_count=len(abnormal_rows),
            stable_window_count=len(stable_rows),
            notes="Rate and volume metrics use the full selected abnormal/stable window sets.",
        )
        for metric_name, field_name, reducer in specs
    ]


def _top_session_summary_rows(
    abnormal_rows: Sequence[ComparisonWindowRow],
    stable_rows: Sequence[ComparisonWindowRow],
) -> list[dict[str, Any]]:
    abnormal_packets = sum(row.packet_count for row in abnormal_rows)
    stable_packets = sum(row.packet_count for row in stable_rows)
    abnormal_bytes = sum(row.byte_count for row in abnormal_rows)
    stable_bytes = sum(row.byte_count for row in stable_rows)
    abnormal_top_packets = sum(row.top_session_packets for row in abnormal_rows)
    stable_top_packets = sum(row.top_session_packets for row in stable_rows)
    abnormal_top_bytes = sum(row.top_session_bytes for row in abnormal_rows)
    stable_top_bytes = sum(row.top_session_bytes for row in stable_rows)
    abnormal_non_empty = [row for row in abnormal_rows if row.top_session]
    stable_non_empty = [row for row in stable_rows if row.top_session]

    return [
        _comparison_row(
            "top_session_summary",
            "packet_concentration",
            "top_session_packets / packet_count",
            _safe_ratio(abnormal_top_packets, abnormal_packets),
            _safe_ratio(stable_top_packets, stable_packets),
            abnormal_count=abnormal_top_packets,
            stable_count=stable_top_packets,
            abnormal_window_count=len(abnormal_rows),
            stable_window_count=len(stable_rows),
            notes="Concentration is based on exported per-window top-session packet counts.",
        ),
        _comparison_row(
            "top_session_summary",
            "byte_concentration",
            "top_session_bytes / byte_count",
            _safe_ratio(abnormal_top_bytes, abnormal_bytes),
            _safe_ratio(stable_top_bytes, stable_bytes),
            abnormal_count=abnormal_top_bytes,
            stable_count=stable_top_bytes,
            abnormal_window_count=len(abnormal_rows),
            stable_window_count=len(stable_rows),
            notes="Concentration is based on exported per-window top-session byte counts.",
        ),
        _comparison_row(
            "top_session_summary",
            "mean_top_session_packets",
            "top_session_packets",
            _mean([row.top_session_packets for row in abnormal_non_empty]),
            _mean([row.top_session_packets for row in stable_non_empty]),
            abnormal_window_count=len(abnormal_non_empty),
            stable_window_count=len(stable_non_empty),
            notes="Mean top-session packet count across windows with a reproducible top-session key.",
        ),
        _comparison_row(
            "top_session_summary",
            "unique_top_sessions",
            "top_session",
            len({row.top_session for row in abnormal_non_empty}),
            len({row.top_session for row in stable_non_empty}),
            abnormal_window_count=len(abnormal_non_empty),
            stable_window_count=len(stable_non_empty),
            notes="Count of distinct exported top-session keys in each window set.",
        ),
    ]


def _comparison_row(
    metric_group: str,
    metric_name: str,
    comparison_item: str,
    abnormal_value: float | int,
    stable_value: float | int,
    *,
    abnormal_count: int | str = "",
    stable_count: int | str = "",
    abnormal_window_count: int,
    stable_window_count: int,
    notes: str,
) -> dict[str, Any]:
    return {
        "metric_group": metric_group,
        "metric_name": metric_name,
        "comparison_item": comparison_item,
        "abnormal_value": abnormal_value,
        "stable_value": stable_value,
        "delta": float(abnormal_value) - float(stable_value),
        "ratio": _ratio_or_blank(float(abnormal_value), float(stable_value)),
        "abnormal_count": abnormal_count,
        "stable_count": stable_count,
        "abnormal_window_count": abnormal_window_count,
        "stable_window_count": stable_window_count,
        "notes": notes,
    }


def _windows_by_abnormal_period(
    window_rows: Sequence[ComparisonWindowRow],
    periods: Sequence[AbnormalPeriodRef],
) -> dict[str, list[ComparisonWindowRow]]:
    by_size: dict[int, list[ComparisonWindowRow]] = defaultdict(list)
    for row in sorted(window_rows, key=lambda item: (item.window_size_sec, item.window_index)):
        by_size[row.window_size_sec].append(row)

    selected: dict[str, list[ComparisonWindowRow]] = {}
    for period in periods:
        rows = [
            row
            for row in by_size.get(period.window_size_sec, [])
            if period.start_window_index <= row.window_index <= period.end_window_index
        ]
        if not rows:
            raise ValueError(f"no window metrics found for abnormal period {period.period_id}")
        selected[period.period_id] = rows
    return selected


def _stable_metric_rows(
    window_rows: Sequence[ComparisonWindowRow],
    stable_refs: Sequence[StableWindowRef],
) -> list[ComparisonWindowRow]:
    by_key = {row.key: row for row in window_rows}
    rows: list[ComparisonWindowRow] = []
    for stable in sorted(stable_refs, key=lambda item: (item.window_size_sec, item.window_index)):
        row = by_key.get((stable.window_size_sec, stable.window_index))
        if row is None:
            raise ValueError(
                "no window metrics found for stable window "
                f"{stable.window_size_sec}s index {stable.window_index}"
            )
        rows.append(row)
    return rows


def _window_row_from_any(row: ComparisonWindowRow | Mapping[str, Any] | Any) -> ComparisonWindowRow:
    if isinstance(row, ComparisonWindowRow):
        return row
    return ComparisonWindowRow(
        window_size_sec=_int_value(row, "window_size_sec"),
        window_index=_int_value(row, "window_index", aliases=("index",)),
        start_rel_sec=_float_value(row, "start_rel_sec", aliases=("start",)),
        end_rel_sec=_float_value(row, "end_rel_sec", aliases=("end",)),
        packet_count=_int_value(row, "packet_count"),
        byte_count=_int_value(row, "byte_count", aliases=("total_bytes",)),
        pps=_float_value(row, "pps"),
        bps=_float_value(row, "bps"),
        tcp_packets=_int_value(row, "tcp_packets"),
        udp_packets=_int_value(row, "udp_packets"),
        icmp_packets=_int_value(row, "icmp_packets"),
        other_packets=_int_value(row, "other_packets"),
        avg_pkt_len=_float_value(row, "avg_pkt_len", aliases=("mean_packet_length",)),
        min_pkt_len=_float_value(row, "min_pkt_len", aliases=("min_packet_length",)),
        max_pkt_len=_float_value(row, "max_pkt_len", aliases=("max_packet_length",)),
        p50_pkt_len=_float_value(row, "p50_pkt_len", aliases=("p50_packet_length",)),
        p90_pkt_len=_float_value(row, "p90_pkt_len", aliases=("p90_packet_length",)),
        top_session=str(_raw_value(row, "top_session", default="") or ""),
        top_session_packets=_int_value(row, "top_session_packets"),
        top_session_bytes=_int_value(row, "top_session_bytes"),
        start_utc=str(_raw_value(row, "start_utc", default="") or ""),
        end_utc=str(_raw_value(row, "end_utc", default="") or ""),
    )


def _abnormal_period_from_any(period: AbnormalPeriodRef | Mapping[str, Any] | Any) -> AbnormalPeriodRef:
    if isinstance(period, AbnormalPeriodRef):
        return period
    return AbnormalPeriodRef(
        period_id=str(_raw_value(period, "period_id")),
        window_size_sec=_int_value(period, "window_size_sec"),
        start_window_index=_int_value(period, "start_window_index"),
        end_window_index=_int_value(period, "end_window_index"),
    )


def _stable_window_from_any(window: StableWindowRef | Mapping[str, Any] | Any) -> StableWindowRef:
    if isinstance(window, StableWindowRef):
        return window
    return StableWindowRef(
        window_size_sec=_int_value(window, "window_size_sec"),
        window_index=_int_value(window, "window_index", aliases=("index",)),
    )


def _raw_value(
    row: Mapping[str, Any] | Any,
    field_name: str,
    *,
    aliases: Sequence[str] = (),
    default: Any = 0,
) -> Any:
    names = (field_name, *aliases)
    if isinstance(row, Mapping):
        for name in names:
            if name in row:
                return row[name]
        return default
    for name in names:
        if hasattr(row, name):
            return getattr(row, name)
    return default


def _int_value(
    row: Mapping[str, Any] | Any,
    field_name: str,
    *,
    aliases: Sequence[str] = (),
    default: int = 0,
) -> int:
    value = _raw_value(row, field_name, aliases=aliases, default=default)
    if value in (None, ""):
        return default
    return int(float(value))


def _float_value(
    row: Mapping[str, Any] | Any,
    field_name: str,
    *,
    aliases: Sequence[str] = (),
    default: float = 0.0,
) -> float:
    value = _raw_value(row, field_name, aliases=aliases, default=default)
    if value in (None, ""):
        return default
    return float(value)


def _split_session_key(session_key: str) -> tuple[str, str, str, str, str]:
    parts = session_key.split("|")
    padded = [*parts, "", "", "", "", ""][:5]
    return tuple(padded)  # type: ignore[return-value]


def _period_sort_key(period: AbnormalPeriodRef) -> tuple[int, int, int, str]:
    return (
        period.window_size_sec,
        period.start_window_index,
        period.end_window_index,
        period.period_id,
    )


def _safe_ratio(part: float | int, whole: float | int) -> float:
    if float(whole) == 0.0:
        return 0.0
    return float(part) / float(whole)


def _ratio_or_blank(part: float, whole: float) -> float | str:
    if whole == 0.0:
        return ""
    return part / whole


def _mean(values: Iterable[float | int]) -> float:
    materialized = [float(value) for value in values]
    if not materialized:
        return 0.0
    return sum(materialized) / len(materialized)


def _min(values: Iterable[float | int]) -> float:
    materialized = [float(value) for value in values]
    if not materialized:
        return 0.0
    return min(materialized)


def _max(values: Iterable[float | int]) -> float:
    materialized = [float(value) for value in values]
    if not materialized:
        return 0.0
    return max(materialized)
