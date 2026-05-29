"""Robust anomaly scoring and stable-window selection for Track 2."""

from __future__ import annotations

import csv
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from statistics import median
from typing import Any

from track2_analysis.windowing import WindowSummary


SCORED_METRICS = (
    "pps",
    "bps",
    "packet_count",
    "unique_sessions",
    "syn_count",
    "icmp_packets",
    "top_session_bytes",
)
SUSTAINED_METRICS = ("bps", "top_session_bytes")
ROBUST_SPIKE_SCORE = 6.0
SHORT_SPIKE_IQR_MULTIPLIER = 3.0
SUSTAINED_IQR_MULTIPLIER = 1.5

ABNORMAL_PERIOD_CSV_COLUMNS = [
    "period_id",
    "window_size_sec",
    "start_utc",
    "end_utc",
    "start_rel_sec",
    "end_rel_sec",
    "start_window_index",
    "end_window_index",
    "window_count",
    "reason_code",
    "max_score",
    "max_pps",
    "max_bps",
    "max_packet_count",
    "max_top_session_bytes",
]
STABLE_WINDOW_CSV_COLUMNS = [
    "stable_id",
    "window_size_sec",
    "window_index",
    "start_utc",
    "end_utc",
    "start_rel_sec",
    "end_rel_sec",
    "anomaly_score",
    "packet_count",
    "byte_count",
    "pps",
    "bps",
    "unique_sessions",
    "syn_count",
    "icmp_packets",
    "top_session_bytes",
]
GRANULARITY_COMPARISON_CSV_COLUMNS = [
    "window_size_sec",
    "abnormal_period_count",
    "max_pps",
    "max_bps",
    "conclusion_consistent",
]


@dataclass(frozen=True)
class MetricThreshold:
    """Median/MAD and IQR thresholds for one metric within one granularity."""

    metric: str
    median: float
    mad: float
    q1: float
    q3: float
    iqr: float
    short_spike_threshold: float
    sustained_threshold: float


@dataclass(frozen=True)
class WindowMetricRow:
    """Window metric row loaded from an exported ``window_metrics_{size}s.csv`` file."""

    window_size_sec: int
    window_index: int
    start_rel_sec: float
    end_rel_sec: float
    packet_count: int
    byte_count: int
    pps: float
    bps: float
    unique_sessions: int
    syn_count: int
    icmp_packets: int
    top_session_bytes: int
    start_utc: str = ""
    end_utc: str = ""

    @property
    def index(self) -> int:
        """Backward-compatible window index alias."""

        return self.window_index

    @property
    def start(self) -> float:
        """Backward-compatible start-time alias."""

        return self.start_rel_sec

    @property
    def end(self) -> float:
        """Backward-compatible end-time alias."""

        return self.end_rel_sec

    @property
    def total_bytes(self) -> int:
        """Backward-compatible byte-count alias."""

        return self.byte_count


@dataclass
class ScoredWindow:
    """A window with robust anomaly scores and detector reason labels."""

    window: WindowSummary | WindowMetricRow
    metric_values: dict[str, float]
    metric_scores: dict[str, float]
    max_score: float
    reason_codes: set[str] = field(default_factory=set)
    reason_metrics: dict[str, set[str]] = field(default_factory=dict)

    @property
    def window_size_sec(self) -> int:
        return _window_size(self.window)

    @property
    def window_index(self) -> int:
        return _window_index(self.window)

    @property
    def start_rel_sec(self) -> float:
        return _window_start(self.window)

    @property
    def end_rel_sec(self) -> float:
        return _window_end(self.window)

    @property
    def start_utc(self) -> str:
        return _window_start_utc(self.window)

    @property
    def end_utc(self) -> str:
        return _window_end_utc(self.window)

    @property
    def reason_code(self) -> str:
        """Return a deterministic compact reason string for CSV/reporting."""

        return "+".join(sorted(self.reason_codes))


@dataclass(frozen=True)
class AbnormalPeriod:
    """Merged abnormal episode spanning one or more fixed-width windows."""

    period_id: str
    window_size_sec: int
    start_utc: str
    end_utc: str
    start_rel_sec: float
    end_rel_sec: float
    start_window_index: int
    end_window_index: int
    window_count: int
    reason_code: str
    max_score: float
    max_pps: float
    max_bps: float
    max_packet_count: int
    max_top_session_bytes: int

    def contains(self, window_index: int) -> bool:
        """Return whether ``window_index`` falls inside this merged period span."""

        return self.start_window_index <= window_index <= self.end_window_index

    def to_csv_row(self) -> dict[str, Any]:
        """Return this period as a stable CSV row."""

        return {
            "period_id": self.period_id,
            "window_size_sec": self.window_size_sec,
            "start_utc": self.start_utc,
            "end_utc": self.end_utc,
            "start_rel_sec": self.start_rel_sec,
            "end_rel_sec": self.end_rel_sec,
            "start_window_index": self.start_window_index,
            "end_window_index": self.end_window_index,
            "window_count": self.window_count,
            "reason_code": self.reason_code,
            "max_score": self.max_score,
            "max_pps": self.max_pps,
            "max_bps": self.max_bps,
            "max_packet_count": self.max_packet_count,
            "max_top_session_bytes": self.max_top_session_bytes,
        }


@dataclass(frozen=True)
class AnomalyDetectionResult:
    """All anomaly/stable outputs for one window granularity."""

    window_size_sec: int
    thresholds: dict[str, MetricThreshold]
    scored_windows: list[ScoredWindow]
    abnormal_periods: list[AbnormalPeriod]
    stable_windows: list[ScoredWindow]


def stable_traffic_windows(windows: Iterable[WindowSummary]) -> list[WindowSummary]:
    """Return only windows that contain traffic."""

    return [window for window in windows if window.packet_count > 0]


def windows_meeting_packet_threshold(
    windows: Iterable[WindowSummary],
    packet_threshold: int,
) -> list[WindowSummary]:
    """Return non-empty windows whose packet count meets a configured threshold."""

    if packet_threshold < 0:
        raise ValueError("packet_threshold must be non-negative")
    return [
        window
        for window in stable_traffic_windows(windows)
        if window.packet_count >= packet_threshold
    ]


def sustained_anomaly_windows(
    windows: Iterable[WindowSummary],
    *,
    min_total_bytes: int,
    min_consecutive: int,
) -> list[WindowSummary]:
    """Find windows in byte-heavy consecutive runs of at least ``min_consecutive``."""

    if min_total_bytes < 0:
        raise ValueError("min_total_bytes must be non-negative")
    if min_consecutive <= 0:
        raise ValueError("min_consecutive must be positive")

    matching_runs: list[WindowSummary] = []
    current_run: list[WindowSummary] = []
    previous_index: int | None = None

    for window in windows:
        is_heavy = window.packet_count > 0 and window.total_bytes >= min_total_bytes
        is_consecutive = previous_index is None or window.index == previous_index + 1

        if is_heavy and is_consecutive:
            current_run.append(window)
        else:
            if len(current_run) >= min_consecutive:
                matching_runs.extend(current_run)
            current_run = [window] if is_heavy else []

        previous_index = window.index

    if len(current_run) >= min_consecutive:
        matching_runs.extend(current_run)

    return matching_runs


def robust_mad_z_scores(values: Iterable[float]) -> list[float]:
    """Return one-sided robust high-side median/MAD z-scores for ``values``."""

    materialized = [float(value) for value in values]
    if not materialized:
        return []
    center = float(median(materialized))
    deviations = [abs(value - center) for value in materialized]
    mad = float(median(deviations))
    return [_robust_high_score(value, center, mad) for value in materialized]


def iqr_threshold(values: Iterable[float], *, multiplier: float = SUSTAINED_IQR_MULTIPLIER) -> float:
    """Return the high-side IQR threshold ``Q3 + multiplier * IQR``."""

    if multiplier < 0:
        raise ValueError("multiplier must be non-negative")

    materialized = [float(value) for value in values]
    if not materialized:
        return 0.0

    q1 = _percentile(materialized, 0.25)
    q3 = _percentile(materialized, 0.75)
    return q3 + multiplier * (q3 - q1)


def compute_metric_thresholds(
    windows: Iterable[WindowSummary | WindowMetricRow],
) -> dict[str, MetricThreshold]:
    """Compute separate robust/IQR thresholds from non-zero windows of one granularity."""

    materialized = list(windows)
    baseline = [window for window in materialized if _packet_count(window) > 0]
    if not baseline:
        baseline = materialized

    thresholds: dict[str, MetricThreshold] = {}
    for metric in SCORED_METRICS:
        values = [_metric_value(window, metric) for window in baseline]
        center = float(median(values)) if values else 0.0
        deviations = [abs(value - center) for value in values]
        mad = float(median(deviations)) if deviations else 0.0
        q1 = _percentile(values, 0.25) if values else 0.0
        q3 = _percentile(values, 0.75) if values else 0.0
        iqr = q3 - q1
        thresholds[metric] = MetricThreshold(
            metric=metric,
            median=center,
            mad=mad,
            q1=q1,
            q3=q3,
            iqr=iqr,
            short_spike_threshold=q3 + SHORT_SPIKE_IQR_MULTIPLIER * iqr,
            sustained_threshold=q3 + SUSTAINED_IQR_MULTIPLIER * iqr,
        )
    return thresholds


def analyze_window_granularity(
    windows: Iterable[WindowSummary | WindowMetricRow],
    *,
    stable_window_count: int | None = None,
) -> AnomalyDetectionResult:
    """Score one granularity, merge abnormal episodes, and choose stable windows."""

    materialized = sorted(list(windows), key=_window_index)
    window_size_sec = _window_size(materialized[0]) if materialized else 0
    thresholds = compute_metric_thresholds(materialized)
    scored_windows = score_windows(materialized, thresholds)
    _mark_short_spikes(scored_windows, thresholds)
    _mark_sustained_large_flows(scored_windows, thresholds)
    abnormal_periods = merge_abnormal_periods(scored_windows)
    stable_windows = select_stable_scored_windows(
        scored_windows,
        abnormal_periods,
        target_count=stable_window_count,
    )
    return AnomalyDetectionResult(
        window_size_sec=window_size_sec,
        thresholds=thresholds,
        scored_windows=scored_windows,
        abnormal_periods=abnormal_periods,
        stable_windows=stable_windows,
    )


def detect_abnormal_periods(
    windows: Iterable[WindowSummary | WindowMetricRow],
) -> list[AbnormalPeriod]:
    """Return merged abnormal periods for one granularity."""

    return analyze_window_granularity(windows).abnormal_periods


def score_windows(
    windows: Iterable[WindowSummary | WindowMetricRow],
    thresholds: Mapping[str, MetricThreshold] | None = None,
) -> list[ScoredWindow]:
    """Attach robust high-side scores for all configured metrics to each window."""

    materialized = sorted(list(windows), key=_window_index)
    metric_thresholds = dict(thresholds or compute_metric_thresholds(materialized))
    scored: list[ScoredWindow] = []
    for window in materialized:
        metric_values = {metric: _metric_value(window, metric) for metric in SCORED_METRICS}
        metric_scores = {
            metric: _robust_high_score(
                metric_values[metric],
                metric_thresholds[metric].median,
                metric_thresholds[metric].mad,
            )
            for metric in SCORED_METRICS
        }
        scored.append(
            ScoredWindow(
                window=window,
                metric_values=metric_values,
                metric_scores=metric_scores,
                max_score=max(metric_scores.values(), default=0.0),
            )
        )
    return scored


def merge_abnormal_periods(scored_windows: Sequence[ScoredWindow]) -> list[AbnormalPeriod]:
    """Merge abnormal windows separated by at most one fixed-width gap."""

    abnormal = sorted(
        (scored for scored in scored_windows if scored.reason_codes),
        key=lambda scored: scored.window_index,
    )
    if not abnormal:
        return []

    periods: list[AbnormalPeriod] = []
    current_run = [abnormal[0]]
    previous_index = abnormal[0].window_index
    for scored in abnormal[1:]:
        if scored.window_index <= previous_index + 2:
            current_run.append(scored)
        else:
            periods.append(_build_abnormal_period(current_run, scored_windows, len(periods) + 1))
            current_run = [scored]
        previous_index = scored.window_index

    periods.append(_build_abnormal_period(current_run, scored_windows, len(periods) + 1))
    return periods


def select_stable_scored_windows(
    scored_windows: Sequence[ScoredWindow],
    abnormal_periods: Sequence[AbnormalPeriod],
    *,
    target_count: int | None = None,
) -> list[ScoredWindow]:
    """Choose deterministic non-zero low-score windows outside abnormal periods."""

    excluded_ranges = list(abnormal_periods)
    candidates = [
        scored
        for scored in scored_windows
        if _packet_count(scored.window) > 0
        and not any(period.contains(scored.window_index) for period in excluded_ranges)
    ]
    if target_count is None:
        target_count = sum(period.window_count for period in abnormal_periods)
        if target_count == 0:
            target_count = len(candidates)
    if target_count < 0:
        raise ValueError("target_count must be non-negative")

    ordered = sorted(
        candidates,
        key=lambda scored: (
            scored.max_score,
            scored.metric_values["packet_count"],
            scored.metric_values["bps"],
            scored.window_size_sec,
            scored.window_index,
        ),
    )
    return ordered[:target_count]


def read_window_metrics_csv(csv_path: str | Path) -> list[WindowMetricRow]:
    """Load only the bounded window metric fields needed for anomaly detection."""

    path = Path(csv_path)
    with path.open(newline="", encoding="utf-8") as csv_file:
        reader = csv.DictReader(csv_file)
        return [_window_metric_row_from_csv(row) for row in reader]


def export_anomaly_detection(
    window_groups: Mapping[int, Iterable[WindowSummary | WindowMetricRow]],
    output_dir: str | Path,
) -> dict[str, Path]:
    """Write abnormal periods, stable windows, and granularity comparison CSVs."""

    results = [
        analyze_window_granularity(window_groups[window_size])
        for window_size in sorted(window_groups)
    ]
    output_path = Path(output_dir)
    abnormal_path = write_abnormal_periods_csv(
        [period for result in results for period in result.abnormal_periods],
        output_path / "abnormal_periods.csv",
    )
    stable_path = write_stable_windows_csv(
        [window for result in results for window in result.stable_windows],
        output_path / "stable_windows.csv",
    )
    comparison_path = write_granularity_comparison_csv(
        results,
        output_path / "granularity_comparison.csv",
    )
    return {
        "abnormal_periods": abnormal_path,
        "stable_windows": stable_path,
        "granularity_comparison": comparison_path,
    }


def export_anomaly_detection_from_metrics(
    input_dir: str | Path,
    output_dir: str | Path,
    *,
    window_sizes: Iterable[int] = (1, 10, 30),
) -> dict[str, Path]:
    """Export anomaly outputs from existing ``window_metrics_{size}s.csv`` files."""

    input_path = Path(input_dir)
    window_groups: dict[int, list[WindowMetricRow]] = {}
    for window_size in window_sizes:
        metrics_path = input_path / f"window_metrics_{window_size}s.csv"
        if not metrics_path.exists():
            raise FileNotFoundError(f"missing window metrics CSV: {metrics_path}")
        window_groups[window_size] = read_window_metrics_csv(metrics_path)
    return export_anomaly_detection(window_groups, output_dir)


def write_abnormal_periods_csv(periods: Iterable[AbnormalPeriod], csv_path: str | Path) -> Path:
    """Write merged abnormal episodes with a stable schema."""

    path = Path(csv_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=ABNORMAL_PERIOD_CSV_COLUMNS)
        writer.writeheader()
        for period in periods:
            writer.writerow(period.to_csv_row())
    return path


def write_stable_windows_csv(windows: Iterable[ScoredWindow], csv_path: str | Path) -> Path:
    """Write selected stable windows with non-zero traffic only."""

    path = Path(csv_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=STABLE_WINDOW_CSV_COLUMNS)
        writer.writeheader()
        for index, scored in enumerate(windows, start=1):
            writer.writerow(_stable_window_csv_row(scored, index))
    return path


def write_granularity_comparison_csv(
    results: Iterable[AnomalyDetectionResult],
    csv_path: str | Path,
) -> Path:
    """Write a compact multi-granularity detector consistency comparison."""

    materialized = list(results)
    detected_flags = {bool(result.abnormal_periods) for result in materialized}
    conclusion_consistent = len(detected_flags) <= 1

    path = Path(csv_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=GRANULARITY_COMPARISON_CSV_COLUMNS)
        writer.writeheader()
        for result in materialized:
            writer.writerow(
                {
                    "window_size_sec": result.window_size_sec,
                    "abnormal_period_count": len(result.abnormal_periods),
                    "max_pps": max(
                        (scored.metric_values["pps"] for scored in result.scored_windows),
                        default=0.0,
                    ),
                    "max_bps": max(
                        (scored.metric_values["bps"] for scored in result.scored_windows),
                        default=0.0,
                    ),
                    "conclusion_consistent": conclusion_consistent,
                }
            )
    return path


def _mark_short_spikes(
    scored_windows: Sequence[ScoredWindow],
    thresholds: Mapping[str, MetricThreshold],
) -> None:
    for scored in scored_windows:
        if _packet_count(scored.window) <= 0:
            continue

        score_hits = [
            metric
            for metric, score in scored.metric_scores.items()
            if score >= ROBUST_SPIKE_SCORE
        ]
        iqr_hits = [
            metric
            for metric in SCORED_METRICS
            if thresholds[metric].iqr > 0
            and scored.metric_values[metric] > thresholds[metric].short_spike_threshold
        ]
        hits = set(score_hits + iqr_hits)
        if hits:
            scored.reason_codes.add("short_spike")
            scored.reason_metrics.setdefault("short_spike", set()).update(hits)


def _mark_sustained_large_flows(
    scored_windows: Sequence[ScoredWindow],
    thresholds: Mapping[str, MetricThreshold],
) -> None:
    if not scored_windows:
        return

    min_consecutive = 3 if scored_windows[0].window_size_sec == 1 else 2
    for metric in SUSTAINED_METRICS:
        qualifying_runs = _contiguous_runs(
            [
                scored
                for scored in scored_windows
                if _packet_count(scored.window) > 0
                and scored.metric_values[metric] > thresholds[metric].sustained_threshold
            ]
        )
        for run in qualifying_runs:
            if len(run) < min_consecutive:
                continue
            for scored in run:
                scored.reason_codes.add("sustained_large_flow")
                scored.reason_metrics.setdefault("sustained_large_flow", set()).add(metric)


def _contiguous_runs(scored_windows: Sequence[ScoredWindow]) -> list[list[ScoredWindow]]:
    ordered = sorted(scored_windows, key=lambda scored: scored.window_index)
    if not ordered:
        return []

    runs: list[list[ScoredWindow]] = []
    current_run = [ordered[0]]
    previous_index = ordered[0].window_index
    for scored in ordered[1:]:
        if scored.window_index == previous_index + 1:
            current_run.append(scored)
        else:
            runs.append(current_run)
            current_run = [scored]
        previous_index = scored.window_index
    runs.append(current_run)
    return runs


def _build_abnormal_period(
    abnormal_run: Sequence[ScoredWindow],
    all_scored_windows: Sequence[ScoredWindow],
    period_number: int,
) -> AbnormalPeriod:
    start_index = abnormal_run[0].window_index
    end_index = abnormal_run[-1].window_index
    window_size_sec = abnormal_run[0].window_size_sec
    span_windows = [
        scored
        for scored in all_scored_windows
        if start_index <= scored.window_index <= end_index
    ]
    reason_codes = sorted({reason for scored in abnormal_run for reason in scored.reason_codes})
    return AbnormalPeriod(
        period_id=f"{window_size_sec}s-{period_number:03d}",
        window_size_sec=window_size_sec,
        start_utc=abnormal_run[0].start_utc,
        end_utc=abnormal_run[-1].end_utc,
        start_rel_sec=abnormal_run[0].start_rel_sec,
        end_rel_sec=abnormal_run[-1].end_rel_sec,
        start_window_index=start_index,
        end_window_index=end_index,
        window_count=end_index - start_index + 1,
        reason_code="+".join(reason_codes),
        max_score=max((scored.max_score for scored in span_windows), default=0.0),
        max_pps=max((scored.metric_values["pps"] for scored in span_windows), default=0.0),
        max_bps=max((scored.metric_values["bps"] for scored in span_windows), default=0.0),
        max_packet_count=int(
            max((scored.metric_values["packet_count"] for scored in span_windows), default=0.0)
        ),
        max_top_session_bytes=int(
            max(
                (scored.metric_values["top_session_bytes"] for scored in span_windows),
                default=0.0,
            )
        ),
    )


def _stable_window_csv_row(scored: ScoredWindow, stable_id: int) -> dict[str, Any]:
    window = scored.window
    return {
        "stable_id": stable_id,
        "window_size_sec": scored.window_size_sec,
        "window_index": scored.window_index,
        "start_utc": scored.start_utc,
        "end_utc": scored.end_utc,
        "start_rel_sec": scored.start_rel_sec,
        "end_rel_sec": scored.end_rel_sec,
        "anomaly_score": scored.max_score,
        "packet_count": _packet_count(window),
        "byte_count": _byte_count(window),
        "pps": scored.metric_values["pps"],
        "bps": scored.metric_values["bps"],
        "unique_sessions": int(scored.metric_values["unique_sessions"]),
        "syn_count": int(scored.metric_values["syn_count"]),
        "icmp_packets": int(scored.metric_values["icmp_packets"]),
        "top_session_bytes": int(scored.metric_values["top_session_bytes"]),
    }


def _window_metric_row_from_csv(row: Mapping[str, str]) -> WindowMetricRow:
    return WindowMetricRow(
        window_size_sec=_csv_int(row, "window_size_sec"),
        window_index=_csv_int(row, "window_index"),
        start_rel_sec=_csv_float(row, "start_rel_sec"),
        end_rel_sec=_csv_float(row, "end_rel_sec"),
        packet_count=_csv_int(row, "packet_count"),
        byte_count=_csv_int(row, "byte_count"),
        pps=_csv_float(row, "pps"),
        bps=_csv_float(row, "bps"),
        unique_sessions=_csv_int(row, "unique_sessions"),
        syn_count=_csv_int(row, "syn_count"),
        icmp_packets=_csv_int(row, "icmp_packets"),
        top_session_bytes=_csv_int(row, "top_session_bytes"),
        start_utc=_csv_str(row, "start_utc"),
        end_utc=_csv_str(row, "end_utc"),
    )


def _csv_int(row: Mapping[str, str], field_name: str) -> int:
    return int(float(row[field_name] or 0))


def _csv_float(row: Mapping[str, str], field_name: str) -> float:
    return float(row[field_name] or 0.0)


def _csv_str(row: Mapping[str, str], field_name: str) -> str:
    return str(row.get(field_name, "") or "")


def _metric_value(window: WindowSummary | WindowMetricRow, metric: str) -> float:
    return float(getattr(window, metric))


def _packet_count(window: WindowSummary | WindowMetricRow) -> int:
    return int(window.packet_count)


def _byte_count(window: WindowSummary | WindowMetricRow) -> int:
    return int(getattr(window, "byte_count"))


def _window_size(window: WindowSummary | WindowMetricRow) -> int:
    return int(window.window_size_sec)


def _window_index(window: WindowSummary | WindowMetricRow) -> int:
    return int(window.window_index)


def _window_start(window: WindowSummary | WindowMetricRow) -> float:
    return float(window.start_rel_sec)


def _window_end(window: WindowSummary | WindowMetricRow) -> float:
    return float(window.end_rel_sec)


def _window_start_utc(window: WindowSummary | WindowMetricRow) -> str:
    return str(getattr(window, "start_utc", "") or "")


def _window_end_utc(window: WindowSummary | WindowMetricRow) -> str:
    return str(getattr(window, "end_utc", "") or "")


def _robust_high_score(value: float, center: float, mad: float) -> float:
    deviation = float(value) - float(center)
    if deviation <= 0:
        return 0.0
    if mad > 0:
        return 0.6745 * deviation / mad
    return deviation / max(abs(float(center)), 1.0)


def _percentile(values: Sequence[float], percentile: float) -> float:
    if not values:
        return 0.0
    if not 0 <= percentile <= 1:
        raise ValueError("percentile must be between 0 and 1")

    ordered = sorted(float(value) for value in values)
    if len(ordered) == 1:
        return ordered[0]

    position = (len(ordered) - 1) * percentile
    lower_index = int(position)
    upper_index = min(lower_index + 1, len(ordered) - 1)
    fraction = position - lower_index
    return ordered[lower_index] + (ordered[upper_index] - ordered[lower_index]) * fraction
