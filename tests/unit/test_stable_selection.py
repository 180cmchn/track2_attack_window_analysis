# pyright: reportMissingImports=false

from __future__ import annotations

from track2_analysis.anomaly_detection import WindowMetricRow, analyze_window_granularity


def test_stable_window_selection_excludes_zero_traffic_and_abnormal_episode_windows():
    windows = [
        _metric_window(0, packet_count=10, byte_count=1_000),
        _metric_window(1, packet_count=0, byte_count=0),
        _metric_window(2, packet_count=11, byte_count=1_100),
        _metric_window(3, packet_count=100, byte_count=10_000),
        _metric_window(4, packet_count=0, byte_count=0),
        _metric_window(5, packet_count=12, byte_count=1_200),
        _metric_window(6, packet_count=10, byte_count=1_000),
    ]

    result = analyze_window_granularity(windows)
    stable_indices = [scored.window_index for scored in result.stable_windows]

    assert result.abnormal_periods
    assert 3 not in stable_indices
    assert 1 not in stable_indices
    assert 4 not in stable_indices
    assert all(scored.window.packet_count > 0 for scored in result.stable_windows)


def test_stable_window_selection_uses_lowest_scores_with_deterministic_ties():
    windows = [
        _metric_window(0, packet_count=10, byte_count=1_000),
        _metric_window(1, packet_count=10, byte_count=1_000),
        _metric_window(2, packet_count=12, byte_count=1_200),
        _metric_window(3, packet_count=13, byte_count=1_300),
        _metric_window(4, packet_count=100, byte_count=10_000),
        _metric_window(5, packet_count=90, byte_count=9_000),
        _metric_window(6, packet_count=11, byte_count=1_100),
    ]

    first = analyze_window_granularity(windows, stable_window_count=3)
    second = analyze_window_granularity(reversed(windows), stable_window_count=3)

    assert [scored.window_index for scored in first.stable_windows] == [0, 1, 6]
    assert [scored.window_index for scored in second.stable_windows] == [0, 1, 6]


def test_stable_window_count_matches_abnormal_window_count_when_possible():
    windows = [_metric_window(index, packet_count=10, byte_count=1_000) for index in range(10)]
    windows[4] = _metric_window(4, packet_count=100, byte_count=10_000)
    windows[6] = _metric_window(6, packet_count=95, byte_count=9_500)

    result = analyze_window_granularity(windows)

    abnormal_window_count = sum(period.window_count for period in result.abnormal_periods)
    assert abnormal_window_count == 3
    assert len(result.stable_windows) == abnormal_window_count
    assert not any(4 <= scored.window_index <= 6 for scored in result.stable_windows)


def test_stable_window_selection_returns_available_non_zero_windows_when_target_exceeds_candidates():
    windows = [
        _metric_window(0, packet_count=0, byte_count=0),
        _metric_window(1, packet_count=10, byte_count=1_000),
        _metric_window(2, packet_count=10, byte_count=1_000),
        _metric_window(3, packet_count=10, byte_count=1_000),
        _metric_window(4, packet_count=100, byte_count=10_000),
        _metric_window(5, packet_count=0, byte_count=0),
    ]

    result = analyze_window_granularity(windows, stable_window_count=5)

    assert [scored.window_index for scored in result.stable_windows] == [1, 2, 3]
    assert all(scored.window.packet_count > 0 for scored in result.stable_windows)


def _metric_window(
    window_index: int,
    *,
    window_size_sec: int = 1,
    packet_count: int,
    byte_count: int,
) -> WindowMetricRow:
    return WindowMetricRow(
        window_size_sec=window_size_sec,
        window_index=window_index,
        start_rel_sec=float(window_index * window_size_sec),
        end_rel_sec=float((window_index + 1) * window_size_sec),
        packet_count=packet_count,
        byte_count=byte_count,
        pps=packet_count / window_size_sec,
        bps=byte_count * 8 / window_size_sec,
        unique_sessions=1 if packet_count else 0,
        syn_count=0,
        icmp_packets=0,
        top_session_bytes=byte_count,
    )
