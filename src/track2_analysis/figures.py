"""Static deterministic figure generation from bounded Track 2 CSV artifacts."""

from __future__ import annotations

import csv
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TypedDict

import matplotlib  # type: ignore[reportMissingImports]

matplotlib.use("Agg", force=True)

import matplotlib.dates as mdates  # type: ignore[reportMissingImports]
import matplotlib.pyplot as plt  # type: ignore[reportMissingImports]
import pandas as pd  # type: ignore[reportMissingImports]
import seaborn as sns  # type: ignore[reportMissingModuleSource]


REQUIRED_FIGURE_NAMES = (
    "window_rates_1s.png",
    "window_rates_10s.png",
    "window_rates_30s.png",
    "protocol_mix_abnormal_vs_stable.png",
    "packet_length_distribution_abnormal_vs_stable.png",
)

_WINDOW_METRIC_COLUMNS = ("packet_count", "pps", "bps")
_PROTOCOL_ORDER = ("TCP", "UDP", "ICMP", "OTHER")
_PACKET_LENGTH_LABELS = {
    "avg_pkt_len_mean": "Average length mean",
    "min_pkt_len_min": "Minimum length",
    "max_pkt_len_max": "Maximum length",
    "p50_pkt_len_mean": "P50 length mean",
    "p90_pkt_len_mean": "P90 length mean",
}


class _AbnormalPeriod(TypedDict):
    period_id: str
    window_size_sec: int
    start_utc: datetime
    end_utc: datetime
    start_rel_sec: float
    end_rel_sec: float


@dataclass(frozen=True)
class FigureGenerationResult:
    """Paths for the required report figures generated from bounded CSVs."""

    window_rates_1s: Path
    window_rates_10s: Path
    window_rates_30s: Path
    protocol_mix_abnormal_vs_stable: Path
    packet_length_distribution_abnormal_vs_stable: Path

    def as_dict(self) -> dict[str, Path]:
        return {
            "window_rates_1s": self.window_rates_1s,
            "window_rates_10s": self.window_rates_10s,
            "window_rates_30s": self.window_rates_30s,
            "protocol_mix_abnormal_vs_stable": self.protocol_mix_abnormal_vs_stable,
            "packet_length_distribution_abnormal_vs_stable": self.packet_length_distribution_abnormal_vs_stable,
        }


def generate_required_figures(
    input_dir: str | Path,
    figures_dir: str | Path,
    *,
    window_sizes: Iterable[int] = (1, 10, 30),
) -> FigureGenerationResult:
    """Generate all required static PNG figures from existing CSV artifacts only."""

    input_path = Path(input_dir)
    output_path = Path(figures_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    periods = _read_abnormal_periods(input_path / "abnormal_periods.csv")
    window_outputs: dict[int, Path] = {}
    for window_size in sorted(int(size) for size in window_sizes):
        metrics_path = input_path / f"window_metrics_{window_size}s.csv"
        if not metrics_path.exists():
            raise FileNotFoundError(f"missing window metrics CSV: {metrics_path}")
        figure_path = output_path / f"window_rates_{window_size}s.png"
        _plot_window_rates(metrics_path, periods, figure_path, window_size)
        window_outputs[window_size] = figure_path

    required_window_sizes = (1, 10, 30)
    missing_windows = [size for size in required_window_sizes if size not in window_outputs]
    if missing_windows:
        raise ValueError(
            "window_sizes must include required sizes 1, 10, and 30; "
            f"missing {missing_windows}"
        )

    comparison_path = input_path / "abnormal_vs_stable_comparison.csv"
    if not comparison_path.exists():
        raise FileNotFoundError(f"missing comparison CSV: {comparison_path}")

    protocol_path = output_path / "protocol_mix_abnormal_vs_stable.png"
    length_path = output_path / "packet_length_distribution_abnormal_vs_stable.png"
    _plot_protocol_mix(comparison_path, protocol_path)
    _plot_packet_lengths(comparison_path, length_path)

    return FigureGenerationResult(
        window_rates_1s=window_outputs[1],
        window_rates_10s=window_outputs[10],
        window_rates_30s=window_outputs[30],
        protocol_mix_abnormal_vs_stable=protocol_path,
        packet_length_distribution_abnormal_vs_stable=length_path,
    )


def _plot_window_rates(
    metrics_path: Path,
    periods: list[_AbnormalPeriod],
    figure_path: Path,
    window_size: int,
) -> None:
    metrics = pd.read_csv(metrics_path)
    _require_columns(
        metrics,
        ["start_utc", "end_utc", "start_rel_sec", "end_rel_sec", *_WINDOW_METRIC_COLUMNS],
        metrics_path,
    )
    if metrics.empty:
        raise ValueError(f"window metrics CSV has no rows: {metrics_path}")

    plot_data = metrics.copy()
    start_dt = pd.to_datetime(plot_data["start_utc"], utc=True)
    end_dt = pd.to_datetime(plot_data["end_utc"], utc=True)
    plot_data["time_mid_utc"] = start_dt + (end_dt - start_dt) / 2
    x_values = plot_data["time_mid_utc"].dt.to_pydatetime()

    sns.set_theme(style="whitegrid", context="notebook")
    fig, axes = plt.subplots(3, 1, figsize=(12, 8.5), sharex=True, constrained_layout=True)
    series_specs = [
        ("packet_count", "Packet count", "#4c78a8"),
        ("pps", "Packets/sec (PPS)", "#f58518"),
        ("bps", "Bits/sec (BPS)", "#54a24b"),
    ]

    highlighted = False
    for axis, (column, label, color) in zip(axes, series_specs, strict=True):
        y_values = plot_data[column].astype(float).to_numpy()
        axis.plot(
            x_values,
            y_values,
            color=color,
            linewidth=1.8,
            marker="o",
            markersize=3.2,
        )
        axis.fill_between(
            x_values,
            y_values,
            color=color,
            alpha=0.12,
        )
        for period in periods:
            if int(period["window_size_sec"]) != window_size:
                continue
            axis.axvspan(
                period["start_utc"],
                period["end_utc"],
                color="#d62728",
                alpha=0.18,
                label="Abnormal period" if not highlighted else None,
            )
            highlighted = True
        axis.set_ylabel(label)
        axis.margins(x=0.01)
        locator = mdates.AutoDateLocator(minticks=4, maxticks=8, tz=timezone.utc)
        formatter = mdates.ConciseDateFormatter(locator, tz=timezone.utc)
        axis.xaxis.set_major_locator(locator)
        axis.xaxis.set_major_formatter(formatter)

    axes[0].set_title(f"Traffic rate metrics over UTC time ({window_size}s windows)")
    axes[-1].set_xlabel("UTC time")
    if highlighted:
        axes[0].legend(loc="upper right")
    _save_and_close(fig, figure_path)


def _plot_protocol_mix(comparison_path: Path, figure_path: Path) -> None:
    rows = _comparison_rows(comparison_path, "protocol_distribution")
    if not rows:
        raise ValueError("comparison CSV has no protocol_distribution rows")

    frame = pd.DataFrame(rows)
    _require_columns(frame, ["comparison_item", "abnormal_value", "stable_value"], comparison_path)
    frame["protocol_order"] = frame["comparison_item"].apply(_protocol_sort_order)
    frame = frame.sort_values("protocol_order")
    plot_data = frame.melt(
        id_vars=["comparison_item"],
        value_vars=["abnormal_value", "stable_value"],
        var_name="traffic_period",
        value_name="packet_share",
    )
    plot_data["traffic_period"] = plot_data["traffic_period"].replace(
        {"abnormal_value": "Abnormal", "stable_value": "Stable"}
    )
    plot_data["packet_share"] = plot_data["packet_share"].astype(float)
    max_packet_share = float(plot_data["packet_share"].to_numpy().max())

    sns.set_theme(style="whitegrid", context="notebook")
    fig, axis = plt.subplots(figsize=(10, 6), constrained_layout=True)
    sns.barplot(
        data=plot_data,
        x="comparison_item",
        y="packet_share",
        hue="traffic_period",
        palette=["#d62728", "#1f77b4"],
        ax=axis,
    )
    axis.set_title("Protocol mix: abnormal vs stable windows")
    axis.set_xlabel("Protocol family")
    axis.set_ylabel("Packet share")
    axis.set_ylim(0, max(1.0, max_packet_share * 1.15))
    axis.legend(title="Traffic period")
    _annotate_bars(axis, percentage=True)
    _save_and_close(fig, figure_path)


def _plot_packet_lengths(comparison_path: Path, figure_path: Path) -> None:
    rows = _comparison_rows(comparison_path, "packet_length")
    if not rows:
        raise ValueError("comparison CSV has no packet_length rows")

    frame = pd.DataFrame(rows)
    _require_columns(frame, ["metric_name", "abnormal_value", "stable_value"], comparison_path)
    ordered_rows = [
        row
        for row in sorted(rows, key=lambda item: _packet_length_sort_order(item["metric_name"]))
        if row["metric_name"] in _PACKET_LENGTH_LABELS
    ]
    if not ordered_rows:
        raise ValueError("comparison CSV has no supported packet_length metrics")
    plot_rows = [
        {
            "metric_label": _packet_length_label(row["metric_name"]),
            "traffic_period": traffic_period,
            "packet_length_bytes": float(row[value_field] or 0.0),
        }
        for row in ordered_rows
        for value_field, traffic_period in (
            ("abnormal_value", "Abnormal"),
            ("stable_value", "Stable"),
        )
    ]
    plot_data = pd.DataFrame(
        plot_rows,
        columns=["metric_label", "traffic_period", "packet_length_bytes"],
    )
    max_packet_length = float(plot_data["packet_length_bytes"].to_numpy().max())

    sns.set_theme(style="whitegrid", context="notebook")
    fig, axis = plt.subplots(figsize=(11, 6.5), constrained_layout=True)
    sns.barplot(
        data=plot_data,
        x="metric_label",
        y="packet_length_bytes",
        hue="traffic_period",
        palette=["#d62728", "#1f77b4"],
        ax=axis,
    )
    axis.set_title("Packet length statistics: abnormal vs stable windows")
    axis.set_xlabel("Packet length metric")
    axis.set_ylabel("Bytes")
    axis.tick_params(axis="x", rotation=20)
    axis.set_ylim(0, max_packet_length * 1.18 + 1.0)
    axis.legend(title="Traffic period")
    _annotate_bars(axis, percentage=False)
    _save_and_close(fig, figure_path)


def _read_abnormal_periods(periods_path: Path) -> list[_AbnormalPeriod]:
    if not periods_path.exists():
        raise FileNotFoundError(f"missing abnormal periods CSV: {periods_path}")

    with periods_path.open(newline="", encoding="utf-8") as csv_file:
        reader = csv.DictReader(csv_file)
        _require_csv_columns(
            reader.fieldnames,
            ["window_size_sec", "start_utc", "end_utc", "start_rel_sec", "end_rel_sec"],
            periods_path,
        )
        rows: list[_AbnormalPeriod] = []
        for row in reader:
            rows.append(
                {
                    "period_id": row.get("period_id", ""),
                    "window_size_sec": _csv_int(row, "window_size_sec"),
                    "start_utc": _parse_utc_datetime(row["start_utc"], periods_path, "start_utc"),
                    "end_utc": _parse_utc_datetime(row["end_utc"], periods_path, "end_utc"),
                    "start_rel_sec": _csv_float(row, "start_rel_sec"),
                    "end_rel_sec": _csv_float(row, "end_rel_sec"),
                }
            )
    return rows


def _comparison_rows(comparison_path: Path, metric_group: str) -> list[dict[str, Any]]:
    with comparison_path.open(newline="", encoding="utf-8") as csv_file:
        return [row for row in csv.DictReader(csv_file) if row.get("metric_group") == metric_group]


def _require_columns(frame: pd.DataFrame, columns: Iterable[str], source_path: Path) -> None:
    missing = [column for column in columns if column not in frame.columns]
    if missing:
        raise ValueError(f"{source_path} missing required columns: {missing}")


def _require_csv_columns(fieldnames: Iterable[str] | None, columns: Iterable[str], source_path: Path) -> None:
    available = set(fieldnames or [])
    missing = [column for column in columns if column not in available]
    if missing:
        raise ValueError(f"{source_path} missing required columns: {missing}")


def _parse_utc_datetime(value: str, source_path: Path, field_name: str) -> datetime:
    raw_value = str(value or "").strip()
    if not raw_value:
        raise ValueError(f"{source_path} has empty required UTC field: {field_name}")
    try:
        parsed = datetime.fromisoformat(raw_value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(
            f"{source_path} has invalid UTC datetime in {field_name}: {raw_value!r}"
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(
            f"{source_path} requires timezone-aware UTC datetime in {field_name}: {raw_value!r}"
        )
    return parsed.astimezone(timezone.utc)


def _protocol_sort_order(protocol: object) -> int:
    protocol_name = str(protocol)
    if protocol_name in _PROTOCOL_ORDER:
        return _PROTOCOL_ORDER.index(protocol_name)
    return len(_PROTOCOL_ORDER)


def _packet_length_label(metric_name: object) -> str:
    return _PACKET_LENGTH_LABELS[str(metric_name)]


def _packet_length_sort_order(metric_name: object) -> int:
    metric_names = list(_PACKET_LENGTH_LABELS)
    return metric_names.index(str(metric_name))


def _annotate_bars(axis: plt.Axes, *, percentage: bool) -> None:
    for container in axis.containers:
        labels: list[str] = []
        for value in container.datavalues:
            numeric_value = float(value)
            labels.append(f"{numeric_value:.1%}" if percentage else f"{numeric_value:.0f}")
        axis.bar_label(container, labels=labels, padding=3, fontsize=8)


def _save_and_close(fig: plt.Figure, figure_path: Path) -> None:
    figure_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(figure_path, dpi=160, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def _csv_int(row: Mapping[str, str], field_name: str) -> int:
    return int(float(row[field_name] or 0))


def _csv_float(row: Mapping[str, str], field_name: str) -> float:
    return float(row[field_name] or 0.0)
