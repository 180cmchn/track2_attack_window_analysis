"""Synthetic Scapy pcaps generated only inside pytest temporary paths."""

from __future__ import annotations

from pathlib import Path

from scapy.all import Ether, ICMP, IP, Raw, TCP, UDP, wrpcap  # type: ignore[reportMissingImports]


BASE_TIME = 1_700_000_000.0


def write_mixed_attack_pcap(tmp_path: Path) -> Path:
    """Write deterministic traffic covering burst, steady, sustained, gap, and no-port cases."""

    pcap_path = tmp_path / "mixed_attack_windows.pcap"
    packets = []

    def add(packet, relative_time: float) -> None:
        packet.time = BASE_TIME + relative_time
        packets.append(packet)

    # TCP SYN burst in the first second.
    for offset in (0.00, 0.10, 0.20, 0.30, 0.40, 0.50):
        add(
            Ether()
            / IP(src="10.0.0.10", dst="10.0.0.20")
            / TCP(sport=40_000 + int(offset * 100), dport=80, flags="S"),
            offset,
        )

    # ICMP echo burst with no TCP/UDP ports in the second one-second window.
    for index, offset in enumerate((1.00, 1.20, 1.40, 1.60)):
        add(
            Ether()
            / IP(src="10.0.0.30", dst="10.0.0.40")
            / ICMP(type="echo-request", id=100 + index, seq=index),
            offset,
        )

    # Two equal-count UDP sessions for deterministic top-session tie handling.
    for offset in (2.00, 2.30):
        add(
            Ether()
            / IP(src="10.0.0.50", dst="10.0.0.60")
            / UDP(sport=5300, dport=53)
            / Raw(load=b"dns-a"),
            offset,
        )
    for offset in (2.10, 2.40):
        add(
            Ether()
            / IP(src="10.0.0.51", dst="10.0.0.61")
            / UDP(sport=5301, dport=53)
            / Raw(load=b"dns-b"),
            offset,
        )

    # Sustained large TCP flow across consecutive one-second windows.
    for offset in (6.00, 6.25, 6.50, 7.00, 7.25, 7.50):
        add(
            Ether()
            / IP(src="10.0.0.70", dst="10.0.0.80")
            / TCP(sport=443, dport=50_000, flags="PA")
            / Raw(load=b"x" * 600),
            offset,
        )

    # Non-TCP/UDP IP packet to exercise no-port packet handling outside ICMP.
    add(
        Ether()
        / IP(src="10.0.0.90", dst="10.0.0.91", proto=47)
        / Raw(load=b"gre-like"),
        9.00,
    )

    wrpcap(str(pcap_path), packets)
    return pcap_path
