# pyright: reportMissingImports=false

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from tests.fixtures.report_artifacts import write_synthetic_report_artifacts


def test_cli_renders_chinese_markdown_report_from_bounded_artifacts(tmp_path):
    project_root = Path(__file__).resolve().parents[2]
    script_path = project_root / "scripts" / "render_track2_report.py"
    input_dir = tmp_path / "results" / "final_run"
    report_dir = tmp_path / "reports"
    output_report = report_dir / "track2_attack_window_analysis.md"

    write_synthetic_report_artifacts(input_dir, report_dir / "figures")

    result = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--input-dir",
            str(input_dir),
            "--output-report",
            str(output_report),
        ],
        cwd=project_root,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert output_report.exists()
    report_text = output_report.read_text(encoding="utf-8")

    required_headings = [
        "# 赛道二：攻击窗口定位与异常分析",
        "## 指标说明",
        "## 异常时间窗口定位",
        "## 异常窗口与平稳窗口对比",
        "## 窗口粒度敏感性分析",
        "## TCP、ICMP、UDP 与大流会话影响",
        "## 结论",
    ]
    for heading in required_headings:
        assert heading in report_text

    forbidden_tokens = ["TODO", "TBD", "待补充", "[DECISION NEEDED]"]
    for token in forbidden_tokens:
        assert token not in report_text

    required_links = [
        "../results/final_run/window_metrics_1s.csv",
        "../results/final_run/window_metrics_10s.csv",
        "../results/final_run/window_metrics_30s.csv",
        "../results/final_run/abnormal_periods.csv",
        "../results/final_run/stable_windows.csv",
        "../results/final_run/abnormal_vs_stable_comparison.csv",
        "../results/final_run/top_sessions_abnormal_periods.csv",
        "../results/final_run/snippet_reference_summary.csv",
        "../results/final_run/granularity_comparison.csv",
        "figures/window_rates_1s.png",
        "figures/window_rates_10s.png",
        "figures/window_rates_30s.png",
        "figures/protocol_mix_abnormal_vs_stable.png",
        "figures/packet_length_distribution_abnormal_vs_stable.png",
    ]
    for link in required_links:
        assert link in report_text

    assert "不是 `lab.pcap` 的精确时间真值" in report_text
    assert "PPS" in report_text
    assert "BPS" in report_text
    assert "包数量" in report_text
    assert "`TCP\\|10.0.0.250\\|10.0.1.30\\|4001\\|443`" in report_text
    assert "| 1s-002 | TCP | `TCP\\|10.0.0.250\\|10.0.1.30\\|4001\\|443` |" in report_text

    assert "Z" in report_text
    assert "pcap 报文时间戳" in report_text
    assert "UTC" in report_text
    assert "2023-11-14T22:13:" in report_text

    stale_5s_tokens = [
        "../results/final_run/window_metrics_5s.csv",
        "figures/window_rates_5s.png",
        "1 秒与 5 秒窗口对比",
        "文中时间均为相对首包时间",
    ]
    for token in stale_5s_tokens:
        assert token not in report_text, f"stale 5s reference found: {token}"
