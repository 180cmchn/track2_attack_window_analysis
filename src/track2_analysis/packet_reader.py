"""Streaming packet reader and normalized record contract for Track 2."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from scapy.all import ICMP, IP, TCP, UDP, PcapReader  # type: ignore[reportMissingImports]


@dataclass(frozen=True)
class PacketRecord:
    """Normalized packet fields used by downstream window metrics."""

    timestamp: float
    relative_sec: float
    frame_len: int
    ip_proto_name: str
    src: str | None
    dst: str | None
    sport: int | None
    dport: int | None
    tcp_flags: str
    is_icmp_echo_request: bool
    is_icmp_echo_reply: bool
    session_key: tuple[str, str | None, str | None, int | None, int | None]


def iter_packet_records(pcap_path: str | Path) -> Iterator[PacketRecord]:
    """Yield normalized packet records from ``pcap_path`` without loading it fully."""

    path = Path(pcap_path)
    first_timestamp: float | None = None

    with PcapReader(str(path)) as packets:
        for packet in packets:
            timestamp = float(packet.time)
            if first_timestamp is None:
                first_timestamp = timestamp

            ip_proto_name = _ip_proto_name(packet)
            src, dst = _addresses(packet)
            sport, dport = _ports(packet)
            tcp_flags = _tcp_flags(packet)
            is_echo_request, is_echo_reply = _icmp_echo_flags(packet)

            yield PacketRecord(
                timestamp=timestamp,
                relative_sec=round(timestamp - first_timestamp, 9),
                frame_len=len(packet),
                ip_proto_name=ip_proto_name,
                src=src,
                dst=dst,
                sport=sport,
                dport=dport,
                tcp_flags=tcp_flags,
                is_icmp_echo_request=is_echo_request,
                is_icmp_echo_reply=is_echo_reply,
                session_key=(ip_proto_name, src, dst, sport, dport),
            )


def read_packet_records(pcap_path: str | Path) -> list[PacketRecord]:
    """Return normalized records for small captures and tests."""

    return list(iter_packet_records(pcap_path))


def _ip_proto_name(packet) -> str:
    if TCP in packet:
        return "TCP"
    if UDP in packet:
        return "UDP"
    if ICMP in packet:
        return "ICMP"
    if IP in packet:
        return f"IP-{int(packet[IP].proto)}"
    return "OTHER"


def _addresses(packet) -> tuple[str | None, str | None]:
    if IP not in packet:
        return None, None
    ip = packet[IP]
    return str(ip.src), str(ip.dst)


def _ports(packet) -> tuple[int | None, int | None]:
    if TCP in packet:
        tcp = packet[TCP]
        return int(tcp.sport), int(tcp.dport)
    if UDP in packet:
        udp = packet[UDP]
        return int(udp.sport), int(udp.dport)
    return None, None


def _tcp_flags(packet) -> str:
    if TCP not in packet:
        return ""
    return str(packet[TCP].flags)


def _icmp_echo_flags(packet) -> tuple[bool, bool]:
    if ICMP not in packet:
        return False, False
    icmp_type = int(packet[ICMP].type)
    return icmp_type == 8, icmp_type == 0
