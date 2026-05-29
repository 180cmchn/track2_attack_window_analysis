#!/usr/bin/env python3
"""Strict validator for final Track 2 analysis artifacts."""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlparse


SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from track2_analysis.anomaly_detection import (  # noqa: E402  # type: ignore[reportMissingImports]
    ABNORMAL_PERIOD_CSV_COLUMNS,
    GRANULARITY_COMPARISON_CSV_COLUMNS,
    STABLE_WINDOW_CSV_COLUMNS,
)
from track2_analysis.comparison import (  # noqa: E402  # type: ignore[reportMissingImports]
    COMPARISON_CSV_COLUMNS,
    TOP_SESSIONS_CSV_COLUMNS,
)
from track2_analysis.figures import REQUIRED_FIGURE_NAMES  # noqa: E402  # type: ignore[reportMissingImports]
from track2_analysis.snippet_reference import (  # noqa: E402  # type: ignore[reportMissingImports]
    LABEL_ORDER,
    SNIPPET_REFERENCE_CSV_COLUMNS,
)
from track2_analysis.windowing import WINDOW_CSV_COLUMNS  # noqa: E402  # type: ignore[reportMissingImports]


EXPECTED_WINDOW_SIZES = (1, 10, 30)
EXPECTED_WINDOW_SIZE_SET = set(EXPECTED_WINDOW_SIZES)
CSV_SCHEMAS = {
    "window_metrics_1s.csv": WINDOW_CSV_COLUMNS,
    "window_metrics_10s.csv": WINDOW_CSV_COLUMNS,
    "window_metrics_30s.csv": WINDOW_CSV_COLUMNS,
    "abnormal_periods.csv": ABNORMAL_PERIOD_CSV_COLUMNS,
    "stable_windows.csv": STABLE_WINDOW_CSV_COLUMNS,
    "granularity_comparison.csv": GRANULARITY_COMPARISON_CSV_COLUMNS,
    "abnormal_vs_stable_comparison.csv": COMPARISON_CSV_COLUMNS,
    "top_sessions_abnormal_periods.csv": TOP_SESSIONS_CSV_COLUMNS,
    "snippet_reference_summary.csv": SNIPPET_REFERENCE_CSV_COLUMNS,
}
REQUIRED_HEADINGS = (
    "# 赛道二：攻击窗口定位与异常分析",
    "## 指标说明",
    "## 异常时间窗口定位",
    "## 异常窗口与平稳窗口对比",
    "## 窗口粒度敏感性分析",
    "## TCP、ICMP、UDP 与大流会话影响",
    "## 结论",
)
FORBIDDEN_PLACEHOLDERS = (
    "TODO",
    "TBD",
    "FIXME",
    "PLACEHOLDER",
    "[DECISION NEEDED]",
    "待补充",
)
STALE_REPORT_REFERENCES = (
    "window_metrics_5s.csv",
    "window_rates_5s.png",
    "1 秒与 5 秒窗口对比",
)
MIN_FIGURE_BYTES = 10_000
MARKDOWN_LINK_PATTERN = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")


class ValidationError(Exception):
    """Raised when final Track 2 artifact validation fails."""


def validate_outputs(output_dir: Path, report_path: Path) -> dict[str, object]:
    """Validate all required CSV, figure, and Markdown report artifacts."""

    output_dir = output_dir.resolve()
    report_path = report_path.resolve()
    csv_summary = _validate_csv_artifacts(output_dir)
    figure_summary = _validate_figures(report_path.parent / "figures")
    report_summary = _validate_report(report_path, output_dir, figure_summary["paths"])
    return {
        "csv": csv_summary,
        "figures": {"count": figure_summary["count"], "sizes": figure_summary["sizes"]},
        "report": report_summary,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate final Track 2 CSV, PNG, and report artifacts.")
    parser.add_argument("--output-dir", required=True, help="Directory containing final-run CSV artifacts.")
    parser.add_argument("--report", required=True, help="Rendered Markdown report path.")
    args = parser.parse_args(argv)

    try:
        summary = validate_outputs(Path(args.output_dir), Path(args.report))
    except ValidationError as exc:
        print(f"VALIDATION_ERROR: {exc}")
        return 1

    payload = {
        "ok": True,
        "output_dir": str(Path(args.output_dir)),
        "report": str(Path(args.report)),
        "summary": summary,
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    print("VALIDATION PASSED")
    return 0


def _validate_csv_artifacts(output_dir: Path) -> dict[str, object]:
    if not output_dir.exists():
        raise ValidationError(f"Output directory does not exist: {output_dir}")

    row_counts: dict[str, int] = {}
    rows_by_name: dict[str, list[dict[str, str]]] = {}
    for csv_name, expected_columns in CSV_SCHEMAS.items():
        csv_path = output_dir / csv_name
        fieldnames, rows = _read_csv_dicts(csv_path)
        _expect_columns(csv_path, fieldnames, expected_columns)
        if {"start_utc", "end_utc"}.issubset(expected_columns):
            _validate_utc_interval_columns(csv_name, rows)
        row_counts[csv_name] = len(rows)
        rows_by_name[csv_name] = rows

    for window_size in EXPECTED_WINDOW_SIZES:
        csv_name = f"window_metrics_{window_size}s.csv"
        if row_counts[csv_name] == 0:
            raise ValidationError(f"{csv_name} must contain at least one data row")
        _validate_metric_window_size(csv_name, rows_by_name[csv_name], window_size)
    if row_counts["abnormal_periods.csv"] == 0:
        raise ValidationError("abnormal_periods.csv must be non-empty")

    stable_sizes = {
        _int_field(row, "window_size_sec", source="stable_windows.csv")
        for row in rows_by_name["stable_windows.csv"]
    }
    if stable_sizes != EXPECTED_WINDOW_SIZE_SET:
        raise ValidationError(
            "stable_windows.csv must contain stable windows for exactly 1s, 10s, and 30s; "
            f"got {sorted(stable_sizes)}"
        )

    granularity_sizes = {
        _int_field(row, "window_size_sec", source="granularity_comparison.csv")
        for row in rows_by_name["granularity_comparison.csv"]
    }
    if granularity_sizes != EXPECTED_WINDOW_SIZE_SET:
        raise ValidationError(
            "granularity_comparison.csv must contain exactly 1s, 10s, and 30s rows; "
            f"got {sorted(granularity_sizes)}"
        )

    snippet_labels = [row.get("label", "") for row in rows_by_name["snippet_reference_summary.csv"]]
    if snippet_labels != list(LABEL_ORDER):
        raise ValidationError(
            "snippet_reference_summary.csv labels are not in the required order: "
            f"{snippet_labels}"
        )

    return {
        "row_counts": row_counts,
        "stable_window_sizes": sorted(stable_sizes),
        "snippet_labels": snippet_labels,
    }


def _validate_figures(figures_dir: Path) -> dict[str, object]:
    if not figures_dir.exists():
        raise ValidationError(f"Figures directory does not exist: {figures_dir}")

    sizes: dict[str, int] = {}
    paths: list[Path] = []
    for figure_name in REQUIRED_FIGURE_NAMES:
        figure_path = figures_dir / figure_name
        if not figure_path.exists():
            raise ValidationError(f"Missing required figure: {figure_path}")
        size = figure_path.stat().st_size
        if size <= MIN_FIGURE_BYTES:
            raise ValidationError(
                f"Figure is too small: {figure_path} has {size} bytes, "
                f"expected > {MIN_FIGURE_BYTES}"
            )
        sizes[figure_name] = size
        paths.append(figure_path.resolve())
    return {"count": len(paths), "sizes": sizes, "paths": paths}


def _validate_report(report_path: Path, output_dir: Path, figure_paths: object) -> dict[str, object]:
    if not report_path.exists():
        raise ValidationError(f"Report does not exist: {report_path}")
    report_text = report_path.read_text(encoding="utf-8")

    stale_references = [token for token in STALE_REPORT_REFERENCES if token in report_text]
    if stale_references:
        raise ValidationError(f"Report contains stale 5s references: {stale_references}")

    missing_headings = [heading for heading in REQUIRED_HEADINGS if heading not in report_text]
    if missing_headings:
        raise ValidationError(f"Report missing required headings: {missing_headings}")

    found_placeholders = [token for token in FORBIDDEN_PLACEHOLDERS if token in report_text]
    if found_placeholders:
        raise ValidationError(f"Report contains forbidden placeholders: {found_placeholders}")

    resolved_links = _resolve_report_links(report_text, report_path.parent)
    required_paths = [
        *((output_dir / csv_name).resolve() for csv_name in CSV_SCHEMAS),
        *(path for path in _path_list(figure_paths)),
    ]
    missing_links = [str(path) for path in required_paths if path not in resolved_links]
    if missing_links:
        raise ValidationError(f"Report does not link to required produced files: {missing_links}")

    return {
        "heading_count": len(REQUIRED_HEADINGS),
        "link_count": len(resolved_links),
    }


def _resolve_report_links(report_text: str, report_dir: Path) -> set[Path]:
    resolved: set[Path] = set()
    for match in MARKDOWN_LINK_PATTERN.finditer(report_text):
        raw_target = match.group(1).strip()
        target = _link_path(raw_target)
        if target is None:
            continue
        linked_path = (report_dir / target).resolve()
        if not linked_path.exists():
            raise ValidationError(f"Report link does not resolve to a file: {raw_target}")
        resolved.add(linked_path)
    return resolved


def _link_path(raw_target: str) -> str | None:
    target = raw_target.strip().strip("<>")
    if " " in target:
        target = target.split(" ", 1)[0]
    parsed = urlparse(target)
    if parsed.scheme or target.startswith("#"):
        return None
    path = unquote(parsed.path)
    if not path:
        return None
    return path


def _read_csv_dicts(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    if not path.exists():
        raise ValidationError(f"Missing CSV file: {path}")
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            raise ValidationError(f"CSV has no header: {path}")
        rows = list(reader)
        return list(reader.fieldnames), rows


def _expect_columns(path: Path, actual: list[str], expected: list[str]) -> None:
    if actual != expected:
        raise ValidationError(
            f"Invalid columns in {path}: expected {','.join(expected)}, got {','.join(actual)}"
        )


def _validate_utc_interval_columns(source: str, rows: list[dict[str, str]]) -> None:
    for row_number, row in enumerate(rows, start=2):
        start_utc = _utc_datetime_field(row, "start_utc", source=source, row_number=row_number)
        end_utc = _utc_datetime_field(row, "end_utc", source=source, row_number=row_number)
        if not start_utc < end_utc:
            raise ValidationError(
                f"{source} row {row_number} must satisfy start_utc < end_utc; "
                f"got {row.get('start_utc')!r} and {row.get('end_utc')!r}"
            )


def _validate_metric_window_size(
    source: str,
    rows: list[dict[str, str]],
    expected_window_size: int,
) -> None:
    for row_number, row in enumerate(rows, start=2):
        actual_window_size = _int_field(row, "window_size_sec", source=source)
        if actual_window_size != expected_window_size:
            raise ValidationError(
                f"{source} row {row_number} has window_size_sec={actual_window_size}; "
                f"expected {expected_window_size}"
            )


def _utc_datetime_field(
    row: dict[str, str],
    field_name: str,
    *,
    source: str,
    row_number: int,
) -> datetime:
    value = row.get(field_name, "")
    if not value:
        raise ValidationError(f"{source} row {row_number} has empty {field_name}")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError(
            f"{source} row {row_number} has unparseable {field_name}: {value!r}"
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ValidationError(
            f"{source} row {row_number} {field_name} must be timezone-aware UTC: {value!r}"
        )
    return parsed


def _int_field(row: dict[str, str], field_name: str, *, source: str) -> int:
    value = row.get(field_name, "")
    try:
        return int(float(value))
    except ValueError as exc:
        raise ValidationError(f"{source} has non-integer {field_name}: {value!r}") from exc


def _path_list(value: object) -> list[Path]:
    if not isinstance(value, list) or not all(isinstance(item, Path) for item in value):
        raise ValidationError("internal validator error: figure path list is invalid")
    return value


if __name__ == "__main__":
    raise SystemExit(main())
