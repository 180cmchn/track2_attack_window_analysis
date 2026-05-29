#!/usr/bin/env python3
"""Render the Track 2 Chinese Markdown report from bounded CSV and figure artifacts."""

from __future__ import annotations

import argparse
import csv
import os
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any


REQUIRED_CSV_NAMES = (
    "window_metrics_1s.csv",
    "window_metrics_10s.csv",
    "window_metrics_30s.csv",
    "abnormal_periods.csv",
    "stable_windows.csv",
    "abnormal_vs_stable_comparison.csv",
    "top_sessions_abnormal_periods.csv",
    "snippet_reference_summary.csv",
)
OPTIONAL_CSV_NAMES = ("granularity_comparison.csv",)
REQUIRED_FIGURE_NAMES = (
    "window_rates_1s.png",
    "window_rates_10s.png",
    "window_rates_30s.png",
    "protocol_mix_abnormal_vs_stable.png",
    "packet_length_distribution_abnormal_vs_stable.png",
)
REASON_LABELS = {
    "short_spike": "短时突发",
    "sustained_large_flow": "持续大流",
}
PACKET_LENGTH_LABELS = {
    "avg_pkt_len_mean": "平均包长均值",
    "min_pkt_len_min": "最小包长最小值",
    "max_pkt_len_max": "最大包长最大值",
    "p50_pkt_len_mean": "包长 P50 均值",
    "p90_pkt_len_mean": "包长 P90 均值",
}
RATE_LABELS = {
    "pps_mean": "平均 PPS",
    "pps_max": "峰值 PPS",
    "bps_mean": "平均 BPS",
    "bps_max": "峰值 BPS",
    "packet_count_total": "总包数量",
    "packet_count_mean": "平均包数量",
    "byte_count_total": "总字节数",
    "byte_count_mean": "平均字节数",
}
TOP_SESSION_LABELS = {
    "packet_concentration": "Top 会话包数量集中度",
    "byte_concentration": "Top 会话字节集中度",
    "mean_top_session_packets": "Top 会话平均包数量",
    "unique_top_sessions": "Top 会话键数量",
}
SNIPPET_LABEL_ORDER = (
    "Normal-Business",
    "ICMP-Echo-Probe_Flood-Candidate",
    "TCP-Probe_Flood-Candidate",
    "TCP-Service-Port-Abnormal",
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render the Track 2 Chinese Markdown report.")
    parser.add_argument("--input-dir", required=True, help="Directory containing generated CSV artifacts.")
    parser.add_argument("--output-report", required=True, help="Markdown report path to write.")
    args = parser.parse_args(argv)

    input_dir = Path(args.input_dir).resolve()
    output_report = Path(args.output_report).resolve()
    render_report(input_dir=input_dir, output_report=output_report)
    print(f"Wrote Track 2 report to {output_report}")
    return 0


def render_report(*, input_dir: Path, output_report: Path) -> Path:
    csv_paths = _validate_csv_paths(input_dir)
    figure_paths = _validate_figure_paths(output_report.parent)

    data = {name: _read_csv(path) for name, path in csv_paths.items() if path.exists()}
    abnormal_periods = _sorted_abnormal_periods(data["abnormal_periods.csv"])
    stable_windows = _sorted_stable_windows(data["stable_windows.csv"])
    comparison_rows = data["abnormal_vs_stable_comparison.csv"]
    top_sessions = _sorted_top_sessions(data["top_sessions_abnormal_periods.csv"])
    snippet_rows = _sorted_snippet_rows(data["snippet_reference_summary.csv"])

    report_text = "\n".join(
        [
            "# 赛道二：攻击窗口定位与异常分析",
            "",
            (
                "本报告严格根据 `--input-dir` 中已经生成的 CSV 工件和 `reports/figures/` 中已有的 PNG 图渲染，"
                "不回放原始 `pcap`，也不假设已知攻击真值时间。文中坐标时间基于 pcap 报文时间戳的绝对 UTC 时间（RFC 3339 `Z` 格式）；"
                "相对首包秒数仅作为辅助参考。"
            ),
            "",
            _render_metric_section(output_report.parent, csv_paths),
            "",
            _render_abnormal_period_section(
                report_dir=output_report.parent,
                abnormal_periods=abnormal_periods,
                csv_paths=csv_paths,
                figure_paths=figure_paths,
            ),
            "",
            _render_comparison_section(
                report_dir=output_report.parent,
                stable_windows=stable_windows,
                comparison_rows=comparison_rows,
                csv_paths=csv_paths,
                figure_paths=figure_paths,
            ),
            "",
            _render_granularity_section(
                report_dir=output_report.parent,
                granularity_rows=data.get("granularity_comparison.csv", []),
                abnormal_periods=abnormal_periods,
                csv_paths=csv_paths,
            ),
            "",
            _render_protocol_session_section(
                report_dir=output_report.parent,
                comparison_rows=comparison_rows,
                top_sessions=top_sessions,
                snippet_rows=snippet_rows,
                csv_paths=csv_paths,
            ),
            "",
            _render_conclusion_section(
                abnormal_periods=abnormal_periods,
                comparison_rows=comparison_rows,
                granularity_rows=data.get("granularity_comparison.csv", []),
            ),
            "",
        ]
    ).strip() + "\n"

    output_report.parent.mkdir(parents=True, exist_ok=True)
    output_report.write_text(report_text, encoding="utf-8")
    return output_report


def _render_metric_section(report_dir: Path, csv_paths: dict[str, Path]) -> str:
    csv_links = [
        _markdown_link(name, _relative_path(report_dir, csv_paths[name])) for name in REQUIRED_CSV_NAMES
    ]
    if csv_paths.get("granularity_comparison.csv") and csv_paths["granularity_comparison.csv"].exists():
        csv_links.append(
            _markdown_link(
                "granularity_comparison.csv",
                _relative_path(report_dir, csv_paths["granularity_comparison.csv"]),
            )
        )
    return "\n".join(
        [
            "## 指标说明",
            "",
            "- `PPS` 表示每秒报文数，最适合观察 1 秒级或几秒级窗口里的短时突发。",
            "- `BPS` 表示每秒比特数，能更直接反映持续的大字节流量和长时间的大流会话。",
            "- `packet count`，即包数量，表示窗口内的原始报文总数，可与 `PPS`、`BPS` 交叉核对异常是否同时体现在密度和总体体量上。",
            "- 当 `PPS` 与包数量同时跳高时，更容易看到短 burst；当 `BPS` 与 `top_session_bytes` 持续偏高时，更容易定位持续的大流阶段。",
            "- labeled train/test snippets 只作为参考签名和校准依据，不是 `lab.pcap` 的精确时间真值。",
            f"- CSV 工件链接：{'，'.join(csv_links)}。",
        ]
    )


def _render_abnormal_period_section(
    *,
    report_dir: Path,
    abnormal_periods: list[dict[str, str]],
    csv_paths: dict[str, Path],
    figure_paths: dict[str, Path],
) -> str:
    abnormal_count = len(abnormal_periods)
    counts_by_size = Counter(int(_float(row, "window_size_sec")) for row in abnormal_periods)
    counts_by_reason = Counter(_reason_text(row.get("reason_code", "")) for row in abnormal_periods)
    abnormal_table = _abnormal_period_table(abnormal_periods, cap=8)
    reason_text = "，".join(f"{label} {count} 个" for label, count in counts_by_reason.items()) or "未检测到异常周期"
    size_distribution = "，".join(
        f"{size} 秒窗口 {count} 个"
        for size, count in sorted(counts_by_size.items())
    )
    metrics_csv_links = "、".join(
        _markdown_link(name, _relative_path(report_dir, csv_paths[name]))
        for name in REQUIRED_CSV_NAMES
        if name.startswith("window_metrics_")
    )

    return "\n".join(
        [
            "## 异常时间窗口定位",
            "",
            (
                f"当前工件共识别出 {abnormal_count} 个异常候选周期，其中 {size_distribution}。"
                f"原因分布为：{reason_text}。"
            ),
            (
                "合并不同粒度的候选周期可以从瞬时尖峰和持续区间两个角度交叉验证，"
                "提高可疑窗口的可信度。"
            ),
            (
                f"- 关键输入：{_markdown_link('abnormal_periods.csv', _relative_path(report_dir, csv_paths['abnormal_periods.csv']))}，"
                f"{metrics_csv_links}。"
            ),
            "",
            abnormal_table,
            "",
            f"![1 秒窗口速率图]({_relative_path(report_dir, figure_paths['window_rates_1s.png'])})",
            "",
            f"![10 秒窗口速率图]({_relative_path(report_dir, figure_paths['window_rates_10s.png'])})",
            "",
            f"![30 秒窗口速率图]({_relative_path(report_dir, figure_paths['window_rates_30s.png'])})",
        ]
    )


def _render_comparison_section(
    *,
    report_dir: Path,
    stable_windows: list[dict[str, str]],
    comparison_rows: list[dict[str, str]],
    csv_paths: dict[str, Path],
    figure_paths: dict[str, Path],
) -> str:
    stable_table = _stable_window_table(stable_windows, cap=8)
    protocol_rows = _group_rows(comparison_rows, "protocol_distribution")
    packet_length_rows = _group_rows(comparison_rows, "packet_length")
    rate_rows = _group_rows(comparison_rows, "rate")
    top_session_rows = _group_rows(comparison_rows, "top_session_summary")
    rate_summary = _rate_summary_text(rate_rows)
    protocol_summary = _protocol_summary_text(protocol_rows)
    length_summary = _packet_length_summary_text(packet_length_rows)

    return "\n".join(
        [
            "## 异常窗口与平稳窗口对比",
            "",
            (
                f"平稳窗口共选取 {len(stable_windows)} 个，来源于 `stable_windows.csv` 中的低分非零窗口。"
                "把异常窗口和这组窗口对比，可以区分短时尖峰与日常背景波动。"
            ),
            (
                f"- 对比输入：{_markdown_link('stable_windows.csv', _relative_path(report_dir, csv_paths['stable_windows.csv']))}，"
                f"{_markdown_link('abnormal_vs_stable_comparison.csv', _relative_path(report_dir, csv_paths['abnormal_vs_stable_comparison.csv']))}。"
            ),
            f"- 速率与体量总结：{rate_summary}",
            f"- 协议分布总结：{protocol_summary}",
            f"- 包长总结：{length_summary}",
            "",
            stable_table,
            "",
            _comparison_markdown_table(
                title="协议分布对比",
                headers=["协议", "异常窗口", "平稳窗口", "差值"],
                rows=[
                    [
                        row.get("comparison_item", ""),
                        _percent(_float(row, "abnormal_value")),
                        _percent(_float(row, "stable_value")),
                        _signed_percent_points(_float(row, "delta")),
                    ]
                    for row in protocol_rows
                ],
            ),
            "",
            _comparison_markdown_table(
                title="速率与体量对比",
                headers=["指标", "异常窗口", "平稳窗口", "比值"],
                rows=[
                    [
                        RATE_LABELS.get(row.get("metric_name", ""), row.get("metric_name", "")),
                        _format_number(_float(row, "abnormal_value")),
                        _format_number(_float(row, "stable_value")),
                        _ratio_text(row.get("ratio", "")),
                    ]
                    for row in rate_rows
                ],
            ),
            "",
            _comparison_markdown_table(
                title="包长统计对比",
                headers=["指标", "异常窗口", "平稳窗口", "比值"],
                rows=[
                    [
                        PACKET_LENGTH_LABELS.get(row.get("metric_name", ""), row.get("metric_name", "")),
                        _format_number(_float(row, "abnormal_value")),
                        _format_number(_float(row, "stable_value")),
                        _ratio_text(row.get("ratio", "")),
                    ]
                    for row in packet_length_rows
                ],
            ),
            "",
            _comparison_markdown_table(
                title="Top 会话摘要对比",
                headers=["指标", "异常窗口", "平稳窗口", "比值"],
                rows=[
                    [
                        TOP_SESSION_LABELS.get(row.get("metric_name", ""), row.get("metric_name", "")),
                        _format_top_session_value(row),
                        _format_top_session_value(row, abnormal=False),
                        _ratio_text(row.get("ratio", "")),
                    ]
                    for row in top_session_rows
                ],
            ),
            "",
            f"![异常与平稳窗口协议占比对比图]({_relative_path(report_dir, figure_paths['protocol_mix_abnormal_vs_stable.png'])})",
            "",
            f"![异常与平稳窗口包长分布对比图]({_relative_path(report_dir, figure_paths['packet_length_distribution_abnormal_vs_stable.png'])})",
        ]
    )


def _render_granularity_section(
    *,
    report_dir: Path,
    granularity_rows: list[dict[str, str]],
    abnormal_periods: list[dict[str, str]],
    csv_paths: dict[str, Path],
) -> str:
    if not granularity_rows:
        counts_by_size = Counter(int(_float(row, "window_size_sec")) for row in abnormal_periods)
        size_dist = "，".join(
            f"{size} 秒窗口 {counts_by_size.get(size, 0)} 个"
            for size in sorted(counts_by_size)
        )
        return "\n".join(
            [
                "## 窗口粒度敏感性分析",
                "",
                "当前输入目录未提供 `granularity_comparison.csv`，因此本节只依据现有异常周期数量做定性说明。",
                (
                    f"现有异常周期数量为 {size_dist}。没有额外一致性字段时，不应把这一步解释成攻击真值。"
                ),
            ]
        )

    sorted_rows = sorted(granularity_rows, key=lambda row: _float(row, "window_size_sec"))
    consistent = all(_bool_text(row.get("conclusion_consistent", "")) == "是" for row in sorted_rows)
    consistency_text = "一致" if consistent else "不一致"
    count_text = "，".join(
        f"{int(_float(row, 'window_size_sec'))} 秒窗口识别到 {int(_float(row, 'abnormal_period_count'))} 个异常周期"
        for row in sorted_rows
    )
    peak_row = max(sorted_rows, key=lambda row: _float(row, "max_pps"))
    peak_size = int(_float(peak_row, "window_size_sec"))

    return "\n".join(
        [
            "## 窗口粒度敏感性分析",
            "",
            (
                f"- 粒度输入：{_markdown_link('granularity_comparison.csv', _relative_path(report_dir, csv_paths['granularity_comparison.csv']))}。"
            ),
            (
                f"{count_text}。`granularity_comparison.csv` 给出的结论一致性为：{consistency_text}。"
            ),
            (
                f"其中 {peak_size} 秒窗口记录到最高的峰值 PPS，说明 1 秒粒度最擅长保留短时突发；"
                "10 秒粒度有助于将相邻突发合并为可操作的可疑区间，30 秒粒度则提供持续/战役级别的宏观视角。"
            ),
            "",
            _comparison_markdown_table(
                title="1 秒、10 秒、30 秒窗口对比",
                headers=["窗口粒度", "异常周期数", "最大 PPS", "最大 BPS", "结论一致"],
                rows=[
                    [
                        f"{int(_float(row, 'window_size_sec'))} 秒",
                        str(int(_float(row, "abnormal_period_count"))),
                        _format_number(_float(row, "max_pps")),
                        _format_number(_float(row, "max_bps")),
                        _bool_text(row.get("conclusion_consistent", "")),
                    ]
                    for row in sorted_rows
                ],
            ),
        ]
    )


def _render_protocol_session_section(
    *,
    report_dir: Path,
    comparison_rows: list[dict[str, str]],
    top_sessions: list[dict[str, str]],
    snippet_rows: list[dict[str, str]],
    csv_paths: dict[str, Path],
) -> str:
    protocol_rows = _group_rows(comparison_rows, "protocol_distribution")
    top_session_rows = _group_rows(comparison_rows, "top_session_summary")
    dominant_sessions = [row for row in top_sessions if int(_float(row, "rank")) == 1]
    top_session_table_rows = [
        [
            row.get("period_id", ""),
            row.get("protocol", ""),
            _inline_code(row.get("session_key", "")),
            _format_number(_float(row, "packet_count"), digits=0),
            _format_number(_float(row, "byte_count"), digits=0),
            _percent(_float(row, "share_of_period_packets")),
            _percent(_float(row, "share_of_period_bytes")),
        ]
        for row in dominant_sessions[:8]
    ]
    snippet_table_rows = [
        [
            row.get("label", ""),
            row.get("sample_count", "0"),
            _format_number(_float(row, "pps_mean")),
            _percent(_float(row, "tcp_ratio_mean")),
            _percent(_float(row, "icmp_ratio_mean")),
            _format_number(_float(row, "avg_packet_length_mean")),
        ]
        for row in snippet_rows
    ]
    protocol_text = _protocol_influence_text(protocol_rows)
    session_text = _session_influence_text(top_session_rows, dominant_sessions)
    reference_text = _snippet_reference_text(snippet_rows)

    return "\n".join(
        [
            "## TCP、ICMP、UDP 与大流会话影响",
            "",
            (
                f"- 证据输入：{_markdown_link('top_sessions_abnormal_periods.csv', _relative_path(report_dir, csv_paths['top_sessions_abnormal_periods.csv']))}，"
                f"{_markdown_link('snippet_reference_summary.csv', _relative_path(report_dir, csv_paths['snippet_reference_summary.csv']))}。"
            ),
            f"- TCP、ICMP、UDP 影响：{protocol_text}",
            f"- 大流会话影响：{session_text}",
            f"- 参考签名校准：{reference_text}",
            "",
            _comparison_markdown_table(
                title="各异常周期的主导 Top 会话",
                headers=["周期", "协议", "会话键", "包数量", "字节数", "周期内包占比", "周期内字节占比"],
                rows=top_session_table_rows,
            ),
            "",
            _comparison_markdown_table(
                title="labeled snippet 参考签名摘录",
                headers=["标签", "样本数", "PPS 均值", "TCP 占比均值", "ICMP 占比均值", "平均包长均值"],
                rows=snippet_table_rows,
            ),
            "",
            (
                "这些 labeled train/test 片段只用于参考签名和校准，不应被解释成 `lab.pcap` 的精确时间定位，"
                "更不能替代真实抓包的时间真值。"
            ),
        ]
    )


def _render_conclusion_section(
    *,
    abnormal_periods: list[dict[str, str]],
    comparison_rows: list[dict[str, str]],
    granularity_rows: list[dict[str, str]],
) -> str:
    rate_rows = _group_rows(comparison_rows, "rate")
    pps_mean = _row_by_metric(rate_rows, "pps_mean")
    bps_mean = _row_by_metric(rate_rows, "bps_mean")
    packet_mean = _row_by_metric(rate_rows, "packet_count_mean")

    size_periods: dict[int, list[dict[str, str]]] = defaultdict(list)
    for row in abnormal_periods:
        size = int(_float(row, "window_size_sec"))
        size_periods[size].append(row)

    consistency_text = "未提供粒度一致性 CSV"
    if granularity_rows:
        consistent = all(_bool_text(row.get("conclusion_consistent", "")) == "是" for row in granularity_rows)
        sizes_text = "、".join(
            f"{int(_float(row, 'window_size_sec'))} 秒"
            for row in sorted(granularity_rows, key=lambda r: _float(r, "window_size_sec"))
        )
        consistency_text = f"{sizes_text}结论一致" if consistent else f"{sizes_text}结论不完全一致"

    period_spans = "；".join(
        f"{size} 秒粒度主要异常区间在 {_period_span_text(rows[:2])}"
        for size, rows in sorted(size_periods.items())
    )

    return "\n".join(
        [
            "## 结论",
            "",
            f"- 当前输入工件对不同粒度的异常定位如下：{period_spans}。",
            (
                f"- 与平稳窗口相比，异常窗口的平均 PPS、平均 BPS、平均包数量分别达到"
                f" {_ratio_text(pps_mean.get('ratio', ''))}、{_ratio_text(bps_mean.get('ratio', ''))}、{_ratio_text(packet_mean.get('ratio', ''))}，"
                "说明这里既有短时突发，也有持续高流量阶段。"
            ),
            f"- 粒度敏感性方面，{consistency_text}；细粒度更保留尖峰，粗粒度更突出持续区间。",
            (
                "- TCP、ICMP、UDP 和 Top 会话集中度的变化可以作为继续排查的方向，但 labeled snippet 只提供弱签名参考，"
                "不能被当作 `lab.pcap` 的精确时间真值。"
            ),
        ]
    )


def _validate_csv_paths(input_dir: Path) -> dict[str, Path]:
    if not input_dir.exists():
        raise FileNotFoundError(f"input directory does not exist: {input_dir}")
    csv_paths = {name: input_dir / name for name in (*REQUIRED_CSV_NAMES, *OPTIONAL_CSV_NAMES)}
    missing = [name for name in REQUIRED_CSV_NAMES if not csv_paths[name].exists()]
    if missing:
        raise FileNotFoundError(f"missing required CSV artifacts: {missing}")
    return csv_paths


def _validate_figure_paths(report_dir: Path) -> dict[str, Path]:
    figures_dir = report_dir / "figures"
    figure_paths = {name: figures_dir / name for name in REQUIRED_FIGURE_NAMES}
    missing = [name for name, path in figure_paths.items() if not path.exists()]
    if missing:
        raise FileNotFoundError(f"missing required report figures in {figures_dir}: {missing}")
    return figure_paths


def _read_csv(csv_path: Path) -> list[dict[str, str]]:
    with csv_path.open(newline="", encoding="utf-8") as csv_file:
        return list(csv.DictReader(csv_file))


def _sorted_abnormal_periods(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    return sorted(
        rows,
        key=lambda row: (
            _float(row, "window_size_sec"),
            _float(row, "start_window_index"),
            _float(row, "end_window_index"),
            row.get("period_id", ""),
        ),
    )


def _sorted_stable_windows(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    return sorted(
        rows,
        key=lambda row: (
            _float(row, "anomaly_score"),
            _float(row, "window_size_sec"),
            _float(row, "window_index"),
        ),
    )


def _sorted_top_sessions(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    return sorted(
        rows,
        key=lambda row: (
            row.get("period_id", ""),
            _float(row, "rank"),
            row.get("session_key", ""),
        ),
    )


def _sorted_snippet_rows(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    order = {label: index for index, label in enumerate(SNIPPET_LABEL_ORDER)}
    return sorted(rows, key=lambda row: order.get(row.get("label", ""), len(order)))


def _group_rows(rows: list[dict[str, str]], metric_group: str) -> list[dict[str, str]]:
    grouped = [row for row in rows if row.get("metric_group") == metric_group]
    if metric_group == "protocol_distribution":
        protocol_order = {"TCP": 0, "UDP": 1, "ICMP": 2, "OTHER": 3}
        return sorted(grouped, key=lambda row: protocol_order.get(row.get("comparison_item", ""), 99))
    if metric_group == "packet_length":
        order = {name: index for index, name in enumerate(PACKET_LENGTH_LABELS)}
        return sorted(grouped, key=lambda row: order.get(row.get("metric_name", ""), 99))
    if metric_group == "rate":
        order = {name: index for index, name in enumerate(RATE_LABELS)}
        return sorted(grouped, key=lambda row: order.get(row.get("metric_name", ""), 99))
    if metric_group == "top_session_summary":
        order = {name: index for index, name in enumerate(TOP_SESSION_LABELS)}
        return sorted(grouped, key=lambda row: order.get(row.get("metric_name", ""), 99))
    return grouped


def _row_by_metric(rows: list[dict[str, str]], metric_name: str) -> dict[str, str]:
    for row in rows:
        if row.get("metric_name") == metric_name:
            return row
    return {}


def _abnormal_period_table(rows: list[dict[str, str]], *, cap: int) -> str:
    display_rows = rows[:cap]
    table_rows = [
        [
            row.get("period_id", ""),
            f"{int(_float(row, 'window_size_sec'))} 秒",
            _time_span_text(row),
            row.get("window_count", "0"),
            _reason_text(row.get("reason_code", "")),
            _format_number(_float(row, "max_pps")),
            _format_number(_float(row, "max_bps")),
            _format_number(_float(row, "max_packet_count"), digits=0),
        ]
        for row in display_rows
    ]
    lines = [
        (
            f"下表展示异常候选周期，共 {len(rows)} 条。"
            f"若 CSV 更长，这里最多展示前 {cap} 条，完整结果请查看 `abnormal_periods.csv`。"
        ),
        "",
        _markdown_table(
            headers=["周期 ID", "窗口粒度", "时间范围", "窗口数", "原因", "最大 PPS", "最大 BPS", "最大包数量"],
            rows=table_rows,
        ),
    ]
    return "\n".join(lines)


def _stable_window_table(rows: list[dict[str, str]], *, cap: int) -> str:
    display_rows = rows[:cap]
    return "\n".join(
        [
            (
                f"下表展示平稳窗口样本，共 {len(rows)} 条。"
                f"若 CSV 更长，这里最多展示前 {cap} 条，完整结果请查看 `stable_windows.csv`。"
            ),
            "",
            _markdown_table(
                headers=["stable_id", "窗口粒度", "窗口索引", "时间范围", "异常分数", "PPS", "BPS", "包数量"],
                rows=[
                    [
                        row.get("stable_id", ""),
                        f"{int(_float(row, 'window_size_sec'))} 秒",
                        row.get("window_index", ""),
                        _time_span_text(row),
                        _format_number(_float(row, "anomaly_score"), digits=2),
                        _format_number(_float(row, "pps")),
                        _format_number(_float(row, "bps")),
                        _format_number(_float(row, "packet_count"), digits=0),
                    ]
                    for row in display_rows
                ],
            ),
        ]
    )


def _comparison_markdown_table(*, title: str, headers: list[str], rows: list[list[str]]) -> str:
    return "\n".join([f"**{title}**", "", _markdown_table(headers=headers, rows=rows)])


def _markdown_table(*, headers: list[str], rows: list[list[str]]) -> str:
    if not rows:
        rows = [["无数据" for _ in headers]]
    separator = ["---" for _ in headers]
    lines = [
        "| " + " | ".join(_escape_markdown_table_cell(header) for header in headers) + " |",
        "| " + " | ".join(separator) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(_escape_markdown_table_cell(cell) for cell in row) + " |")
    return "\n".join(lines)


def _escape_markdown_table_cell(cell: object) -> str:
    text = str(cell)
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\r", "").replace("\n", "<br>")


def _inline_code(text: str) -> str:
    return f"`{text}`" if text else ""


def _rate_summary_text(rate_rows: list[dict[str, str]]) -> str:
    pps_mean = _row_by_metric(rate_rows, "pps_mean")
    bps_mean = _row_by_metric(rate_rows, "bps_mean")
    packet_mean = _row_by_metric(rate_rows, "packet_count_mean")
    return (
        f"异常窗口平均 PPS 为 {_format_number(_float(pps_mean, 'abnormal_value'))}，"
        f"平稳窗口为 {_format_number(_float(pps_mean, 'stable_value'))}，约 {_ratio_text(pps_mean.get('ratio', ''))}；"
        f"平均 BPS 约为 {_ratio_text(bps_mean.get('ratio', ''))}；"
        f"平均包数量约为 {_ratio_text(packet_mean.get('ratio', ''))}。"
    )


def _protocol_summary_text(protocol_rows: list[dict[str, str]]) -> str:
    tcp_row = _row_by_item(protocol_rows, "TCP")
    udp_row = _row_by_item(protocol_rows, "UDP")
    icmp_row = _row_by_item(protocol_rows, "ICMP")
    return (
        f"TCP 占比从 {_percent(_float(tcp_row, 'stable_value'))} 变为 {_percent(_float(tcp_row, 'abnormal_value'))}，"
        f"变化 {_signed_percent_points(_float(tcp_row, 'delta'))}；"
        f"ICMP 占比变化 {_signed_percent_points(_float(icmp_row, 'delta'))}；"
        f"UDP 占比变化 {_signed_percent_points(_float(udp_row, 'delta'))}。"
    )


def _packet_length_summary_text(packet_length_rows: list[dict[str, str]]) -> str:
    avg_row = _row_by_metric(packet_length_rows, "avg_pkt_len_mean")
    p90_row = _row_by_metric(packet_length_rows, "p90_pkt_len_mean")
    return (
        f"异常窗口平均包长为 {_format_number(_float(avg_row, 'abnormal_value'))}，"
        f"平稳窗口为 {_format_number(_float(avg_row, 'stable_value'))}；"
        f"包长 P90 的比值约为 {_ratio_text(p90_row.get('ratio', ''))}。"
    )


def _protocol_influence_text(protocol_rows: list[dict[str, str]]) -> str:
    parts = []
    for protocol in ("TCP", "ICMP", "UDP"):
        row = _row_by_item(protocol_rows, protocol)
        delta = _float(row, "delta")
        direction = "上升" if delta > 0 else "下降"
        parts.append(
            f"{protocol} 的异常窗口包占比为 {_percent(_float(row, 'abnormal_value'))}，相对平稳窗口{direction} {_abs_percent_points(delta)}"
        )
    return "；".join(parts) + "。"


def _session_influence_text(
    top_session_rows: list[dict[str, str]],
    dominant_sessions: list[dict[str, str]],
) -> str:
    packet_row = _row_by_metric(top_session_rows, "packet_concentration")
    byte_row = _row_by_metric(top_session_rows, "byte_concentration")
    if dominant_sessions:
        strongest = max(dominant_sessions, key=lambda row: _float(row, "share_of_period_bytes"))
        strongest_text = (
            f"其中 {strongest.get('period_id', '')} 的主导会话 `{strongest.get('session_key', '')}` 占该周期字节量"
            f" {_percent(_float(strongest, 'share_of_period_bytes'))}"
        )
    else:
        strongest_text = "当前 CSV 中没有可用的主导会话记录"
    return (
        f"异常窗口的 Top 会话包集中度为 {_percent(_float(packet_row, 'abnormal_value'))}，"
        f"平稳窗口为 {_percent(_float(packet_row, 'stable_value'))}；"
        f"Top 会话字节集中度为 {_percent(_float(byte_row, 'abnormal_value'))}。{strongest_text}。"
    )


def _snippet_reference_text(snippet_rows: list[dict[str, str]]) -> str:
    by_label = {row.get("label", ""): row for row in snippet_rows}
    icmp_row = by_label.get("ICMP-Echo-Probe_Flood-Candidate", {})
    tcp_probe_row = by_label.get("TCP-Probe_Flood-Candidate", {})
    tcp_service_row = by_label.get("TCP-Service-Port-Abnormal", {})
    return (
        f"ICMP-Echo 参考片段的 ICMP 占比均值为 {_percent(_float(icmp_row, 'icmp_ratio_mean'))}，"
        f"PPS 均值为 {_format_number(_float(icmp_row, 'pps_mean'))}；"
        f"TCP-Probe 参考片段的 TCP 占比均值为 {_percent(_float(tcp_probe_row, 'tcp_ratio_mean'))}；"
        f"TCP-Service-Port-Abnormal 的平均包长均值为 {_format_number(_float(tcp_service_row, 'avg_packet_length_mean'))}。"
    )


def _row_by_item(rows: list[dict[str, str]], comparison_item: str) -> dict[str, str]:
    for row in rows:
        if row.get("comparison_item") == comparison_item:
            return row
    return {}


def _format_top_session_value(row: dict[str, str], *, abnormal: bool = True) -> str:
    field = "abnormal_value" if abnormal else "stable_value"
    metric_name = row.get("metric_name", "")
    if "concentration" in metric_name:
        return _percent(_float(row, field))
    return _format_number(_float(row, field))


def _reason_text(reason_code: str) -> str:
    if not reason_code:
        return "未标注"
    return "、".join(REASON_LABELS.get(part, part) for part in reason_code.split("+"))


def _bool_text(value: str) -> str:
    normalized = str(value).strip().lower()
    return "是" if normalized in {"1", "true", "yes"} else "否"


def _time_span_text(row: dict[str, str]) -> str:
    start_utc = row.get("start_utc", "")
    end_utc = row.get("end_utc", "")
    rel_span = f"{_format_number(_float(row, 'start_rel_sec'))}s 到 {_format_number(_float(row, 'end_rel_sec'))}s"
    if start_utc and end_utc:
        return f"{start_utc} 到 {end_utc}（相对 {rel_span}）"
    return rel_span


def _period_span_text(rows: list[dict[str, str]]) -> str:
    if not rows:
        return "未检出"
    spans = []
    for row in rows:
        start_utc = row.get("start_utc", "")
        end_utc = row.get("end_utc", "")
        rel_span = f"{_format_number(_float(row, 'start_rel_sec'))}s 到 {_format_number(_float(row, 'end_rel_sec'))}s"
        if start_utc and end_utc:
            spans.append(f"{start_utc} 到 {end_utc}（相对 {rel_span}）")
        else:
            spans.append(rel_span)
    return "、".join(spans)


def _relative_path(base_dir: Path, target_path: Path) -> str:
    return Path(os.path.relpath(target_path, start=base_dir)).as_posix()


def _markdown_link(label: str, relative_path: str) -> str:
    return f"[{label}]({relative_path})"


def _percent(value: float) -> str:
    return f"{value * 100:.1f}%"


def _signed_percent_points(value: float) -> str:
    return f"{value * 100:+.1f} 个百分点"


def _abs_percent_points(value: float) -> str:
    return f"{abs(value) * 100:.1f} 个百分点"


def _ratio_text(value: str | float) -> str:
    if value in ("", None):
        return "无法计算"
    return f"{float(value):.2f} 倍"


def _format_number(value: float, *, digits: int = 1) -> str:
    if digits == 0:
        return f"{int(round(value)):,}"
    return f"{value:,.{digits}f}"


def _float(row: dict[str, str], field_name: str) -> float:
    if not row:
        return 0.0
    value = row.get(field_name, 0)
    if value in (None, ""):
        return 0.0
    return float(value)


if __name__ == "__main__":
    raise SystemExit(main())
