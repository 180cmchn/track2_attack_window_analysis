# pyright: reportMissingImports=false

from __future__ import annotations

from pathlib import Path

from scapy.all import Ether, ICMP, IP, Raw, TCP, UDP, wrpcap  # type: ignore[reportMissingImports]

from track2_analysis.packet_reader import iter_packet_records, read_packet_records


BASE_TIME = 1_700_000_100.0


def test_packet_reader_normalizes_timestamps_tcp_ports_and_flags(tmp_path):
    pcap_path = _write_packet_reader_pcap(tmp_path)

    records = read_packet_records(pcap_path)

    tcp = records[0]

    assert tcp.timestamp == BASE_TIME
    assert [record.relative_sec for record in records] == [0.0, 0.25, 0.5, 0.75, 1.0, 1.25]
    assert tcp.frame_len == 59
    assert tcp.ip_proto_name == "TCP"
    assert tcp.src == "192.0.2.10"
    assert tcp.dst == "198.51.100.20"
    assert tcp.sport == 12345
    assert tcp.dport == 443
    assert tcp.tcp_flags == "SA"
    assert tcp.is_icmp_echo_request is False
    assert tcp.is_icmp_echo_reply is False


def test_packet_reader_handles_udp_icmp_other_ip_and_non_ip_without_dropping(tmp_path):
    pcap_path = _write_packet_reader_pcap(tmp_path)

    records = read_packet_records(pcap_path)
    udp, echo_request, echo_reply, other_ip, non_ip = records[1:]

    assert udp.ip_proto_name == "UDP"
    assert (udp.sport, udp.dport) == (5300, 53)
    assert udp.tcp_flags == ""
    assert udp.session_key == ("UDP", "192.0.2.11", "198.51.100.21", 5300, 53)

    assert echo_request.ip_proto_name == "ICMP"
    assert (echo_request.sport, echo_request.dport) == (None, None)
    assert echo_request.is_icmp_echo_request is True
    assert echo_request.is_icmp_echo_reply is False

    assert echo_reply.ip_proto_name == "ICMP"
    assert (echo_reply.sport, echo_reply.dport) == (None, None)
    assert echo_reply.is_icmp_echo_request is False
    assert echo_reply.is_icmp_echo_reply is True

    assert other_ip.ip_proto_name == "IP-47"
    assert other_ip.src == "192.0.2.14"
    assert other_ip.dst == "198.51.100.24"
    assert (other_ip.sport, other_ip.dport) == (None, None)
    assert other_ip.session_key == ("IP-47", "192.0.2.14", "198.51.100.24", None, None)

    assert non_ip.ip_proto_name == "OTHER"
    assert non_ip.src is None
    assert non_ip.dst is None
    assert (non_ip.sport, non_ip.dport) == (None, None)
    assert non_ip.session_key == ("OTHER", None, None, None, None)


def test_session_keys_are_deterministic_and_distinguish_protocol_address_and_ports(tmp_path):
    pcap_path = _write_packet_reader_pcap(tmp_path)

    first_pass = [record.session_key for record in read_packet_records(pcap_path)]
    second_pass = [record.session_key for record in read_packet_records(pcap_path)]

    assert first_pass == second_pass
    assert len(set(first_pass)) == len(first_pass)
    assert first_pass[0] == ("TCP", "192.0.2.10", "198.51.100.20", 12345, 443)
    assert first_pass[2] == ("ICMP", "192.0.2.12", "198.51.100.22", None, None)


def test_iter_packet_records_is_streaming_iterator(tmp_path):
    pcap_path = _write_packet_reader_pcap(tmp_path)

    records = iter_packet_records(pcap_path)

    assert iter(records) is records
    assert next(records).ip_proto_name == "TCP"
    assert next(records).ip_proto_name == "UDP"


def test_packet_reader_implementation_does_not_use_rdpcap():
    source = Path("src/track2_analysis/packet_reader.py").read_text(encoding="utf-8")

    assert "rdpcap(" not in source
    assert "PcapReader" in source or "RawPcapReader" in source


def _write_packet_reader_pcap(tmp_path: Path) -> Path:
    pcap_path = tmp_path / "packet_reader_cases.pcap"
    packets = []

    def add(packet, relative_time: float) -> None:
        packet.time = BASE_TIME + relative_time
        packets.append(packet)

    add(
        Ether()
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=12345, dport=443, flags="SA")
        / Raw(load=b"hello"),
        0.0,
    )
    add(
        Ether()
        / IP(src="192.0.2.11", dst="198.51.100.21")
        / UDP(sport=5300, dport=53)
        / Raw(load=b"dns"),
        0.25,
    )
    add(
        Ether()
        / IP(src="192.0.2.12", dst="198.51.100.22")
        / ICMP(type="echo-request", id=1, seq=1),
        0.5,
    )
    add(
        Ether()
        / IP(src="192.0.2.13", dst="198.51.100.23")
        / ICMP(type="echo-reply", id=1, seq=1),
        0.75,
    )
    add(
        Ether()
        / IP(src="192.0.2.14", dst="198.51.100.24", proto=47)
        / Raw(load=b"gre-like"),
        1.0,
    )
    add(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / Raw(load=b"non-ip"), 1.25)

    wrpcap(str(pcap_path), packets)
    return pcap_path
