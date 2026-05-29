#!/usr/bin/env python3
"""Track 2 command entry point."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent
SRC_DIR = PROJECT_ROOT / "src"
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from probe_environment import write_environment  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Track 2 attack-window analysis helpers.")
    parser.add_argument("--pcap", help="Input pcap path for later full-analysis tasks.")
    parser.add_argument("--labels-root", help="Labeled snippet root for later full-analysis tasks.")
    parser.add_argument(
        "--window-sizes",
        nargs="+",
        type=int,
        default=[1, 10, 30],
        help="Window sizes in seconds for later full-analysis tasks (default: 1 10 30).",
    )
    parser.add_argument(
        "--output-dir",
        default="results/qa",
        help="Output directory; probe-only writes environment.json here.",
    )
    parser.add_argument(
        "--probe-only",
        action="store_true",
        help="Write environment.json and exit without parsing any pcap.",
    )
    parser.add_argument(
        "--export-window-metrics",
        action="store_true",
        help="Write only window_metrics_{size}s.csv files for smoke/synthetic QA.",
    )
    parser.add_argument(
        "--export-snippet-reference",
        action="store_true",
        help="Write bounded snippet_reference_summary.csv from labeled train/test snippets.",
    )
    parser.add_argument(
        "--detect-anomalies",
        action="store_true",
        help="Write anomaly CSVs from existing window_metrics_{size}s.csv files.",
    )
    parser.add_argument(
        "--export-comparisons",
        action="store_true",
        help="Write comparison CSVs from existing window/anomaly CSV files.",
    )
    parser.add_argument(
        "--generate-figures",
        action="store_true",
        help="Write static PNG report figures from existing bounded CSV artifacts.",
    )
    parser.add_argument(
        "--figures-dir",
        help="Output directory for --generate-figures; defaults to --output-dir.",
    )
    parser.add_argument(
        "--input-dir",
        help="Input directory for bounded modes that consume existing CSV artifacts.",
    )
    parser.add_argument(
        "--sample-per-class",
        type=int,
        default=300,
        help="Maximum labeled snippet pcaps to sample per class for snippet reference export.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Deterministic sampling seed for bounded snippet reference export.",
    )
    args = parser.parse_args(argv)

    if args.probe_only:
        output_path = write_environment(Path(args.output_dir) / "environment.json")
        print(f"Wrote environment probe to {output_path}")
        return 0

    if args.export_window_metrics:
        if not args.pcap:
            parser.error("--pcap is required with --export-window-metrics")
        from track2_analysis.windowing import export_pcap_window_metrics  # type: ignore[reportMissingImports]

        exported = export_pcap_window_metrics(
            args.pcap,
            args.output_dir,
            window_sizes=args.window_sizes,
        )
        for window_size, output_path in exported.items():
            print(f"Wrote {window_size}s window metrics to {output_path}")
        return 0

    if args.export_snippet_reference:
        if not args.labels_root:
            parser.error("--labels-root is required with --export-snippet-reference")
        from track2_analysis.snippet_reference import export_snippet_reference_summary  # type: ignore[reportMissingImports]

        output_path = export_snippet_reference_summary(
            args.labels_root,
            args.output_dir,
            sample_per_class=args.sample_per_class,
            seed=args.seed,
        )
        print(f"Wrote snippet reference summary to {output_path}")
        return 0

    if args.detect_anomalies:
        if not args.input_dir:
            parser.error("--input-dir is required with --detect-anomalies")
        from track2_analysis.anomaly_detection import export_anomaly_detection_from_metrics  # type: ignore[reportMissingImports]

        exported = export_anomaly_detection_from_metrics(
            args.input_dir,
            args.output_dir,
            window_sizes=args.window_sizes,
        )
        for output_name, output_path in exported.items():
            print(f"Wrote {output_name} to {output_path}")
        return 0

    if args.export_comparisons:
        if not args.input_dir:
            parser.error("--input-dir is required with --export-comparisons")
        from track2_analysis.comparison import export_comparisons_from_csvs  # type: ignore[reportMissingImports]

        exported = export_comparisons_from_csvs(
            args.input_dir,
            args.output_dir,
            window_sizes=args.window_sizes,
        )
        for output_name, output_path in exported.items():
            print(f"Wrote {output_name} to {output_path}")
        return 0

    if args.generate_figures:
        if not args.input_dir:
            parser.error("--input-dir is required with --generate-figures")
        from track2_analysis.figures import generate_required_figures  # type: ignore[reportMissingImports]

        exported = generate_required_figures(
            args.input_dir,
            args.figures_dir or args.output_dir,
            window_sizes=args.window_sizes,
        )
        for output_name, output_path in exported.as_dict().items():
            print(f"Wrote {output_name} to {output_path}")
        return 0

    return _run_full_analysis(args, parser)


def _run_full_analysis(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Run the canonical real-data pipeline from pcap and labeled snippets."""

    if not args.pcap:
        parser.error("--pcap is required for full analysis")
    if not args.labels_root:
        parser.error("--labels-root is required for full analysis")

    output_dir = Path(args.output_dir)
    figures_dir = Path(args.figures_dir) if args.figures_dir else PROJECT_ROOT / "reports" / "figures"

    from track2_analysis.anomaly_detection import export_anomaly_detection_from_metrics  # type: ignore[reportMissingImports]
    from track2_analysis.comparison import export_comparisons_from_csvs  # type: ignore[reportMissingImports]
    from track2_analysis.figures import generate_required_figures  # type: ignore[reportMissingImports]
    from track2_analysis.snippet_reference import export_snippet_reference_summary  # type: ignore[reportMissingImports]
    from track2_analysis.windowing import export_pcap_window_metrics  # type: ignore[reportMissingImports]

    print("Starting full Track 2 analysis")
    environment_path = write_environment(output_dir / "environment.json")
    print(f"Wrote environment probe to {environment_path}")

    window_exports = export_pcap_window_metrics(
        args.pcap,
        output_dir,
        window_sizes=args.window_sizes,
    )
    for window_size, output_path in window_exports.items():
        print(f"Wrote {window_size}s window metrics to {output_path}")

    snippet_path = export_snippet_reference_summary(
        args.labels_root,
        output_dir,
        sample_per_class=args.sample_per_class,
        seed=args.seed,
    )
    print(f"Wrote snippet reference summary to {snippet_path}")

    anomaly_exports = export_anomaly_detection_from_metrics(
        output_dir,
        output_dir,
        window_sizes=args.window_sizes,
    )
    for output_name, output_path in anomaly_exports.items():
        print(f"Wrote {output_name} to {output_path}")

    comparison_exports = export_comparisons_from_csvs(
        output_dir,
        output_dir,
        window_sizes=args.window_sizes,
    )
    for output_name, output_path in comparison_exports.items():
        print(f"Wrote {output_name} to {output_path}")

    figure_exports = generate_required_figures(
        output_dir,
        figures_dir,
        window_sizes=args.window_sizes,
    )
    for output_name, output_path in figure_exports.as_dict().items():
        print(f"Wrote {output_name} to {output_path}")

    print("Full Track 2 analysis complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
