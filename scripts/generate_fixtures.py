#!/usr/bin/env python3
"""Generate deterministic synthetic .pcap fixtures for netwatch-rs."""

import argparse
import ipaddress
import pathlib
import struct

LINKTYPE_ETHERNET = 1
BASE_TS = 1_795_346_000


def ethernet_frame(payload: bytes) -> bytes:
    dst_mac = b"\x00\x11\x22\x33\x44\x55"
    src_mac = b"\x66\x77\x88\x99\xaa\xbb"
    return dst_mac + src_mac + struct.pack("!H", 0x0800) + payload


def ipv4_packet(src: str, dst: str, proto: int, payload: bytes, ttl: int = 64) -> bytes:
    total_len = 20 + len(payload)
    src_b = ipaddress.IPv4Address(src).packed
    dst_b = ipaddress.IPv4Address(dst).packed
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        ttl,
        proto,
        0,
        src_b,
        dst_b,
    )
    return ethernet_frame(header + payload)


def tcp_segment(src_port: int, dst_port: int, flags: int, payload: bytes = b"") -> bytes:
    header = struct.pack(
        "!HHIIHHHH",
        src_port,
        dst_port,
        1000,
        0,
        (5 << 12) | flags,
        65535,
        0,
        0,
    )
    return header + payload


def udp_datagram(src_port: int, dst_port: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    return struct.pack("!HHHH", src_port, dst_port, length, 0) + payload


def icmp_echo(icmp_type: int = 8, seq: int = 1) -> bytes:
    return struct.pack("!BBHHH", icmp_type, 0, 0, 1, seq) + b"netwatch-ping"


def dns_query_payload(domain: str, qid: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", qid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split("."))
    return header + labels + b"\x00" + struct.pack("!HH", 1, 1)


def write_pcap(path: pathlib.Path, packets: list[tuple[float, bytes]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as f:
        f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET))
        for ts, frame in packets:
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            if usec >= 1_000_000:
                sec += 1
                usec -= 1_000_000
            f.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            f.write(frame)


def build_syn_spike() -> list[tuple[float, bytes]]:
    packets: list[tuple[float, bytes]] = []
    for i in range(60):
        ts = BASE_TS + i * 0.01
        frame = ipv4_packet("10.0.0.99", "192.168.1.10", 6, tcp_segment(40_000 + i, 80, 0x02))
        packets.append((ts, frame))
    for i in range(4):
        ts = BASE_TS + 0.7 + i * 0.05
        frame = ipv4_packet("192.168.1.45", "8.8.8.8", 17, udp_datagram(51_000 + i, 53, dns_query_payload("api.github.com", i + 1)))
        packets.append((ts, frame))
    return packets


def build_dns_burst() -> list[tuple[float, bytes]]:
    packets: list[tuple[float, bytes]] = []
    for i in range(60):
        ts = BASE_TS + i * 0.04
        domain = f"node-{i}.telemetry.example.test"
        frame = ipv4_packet("192.168.1.45", "8.8.8.8", 17, udp_datagram(52_000 + i, 53, dns_query_payload(domain, i + 1)))
        packets.append((ts, frame))
    for i in range(6):
        ts = BASE_TS + 2.5 + i * 0.05
        frame = ipv4_packet("192.168.1.10", "93.184.216.34", 6, tcp_segment(50_000 + i, 443, 0x10, b"x" * 120))
        packets.append((ts, frame))
    return packets


def build_normal_traffic() -> list[tuple[float, bytes]]:
    packets: list[tuple[float, bytes]] = []
    domains = ["github.com", "crates.io", "docs.rs", "example.org"]
    for sec in range(8):
        t = BASE_TS + sec
        for j in range(3):
            frame = ipv4_packet("192.168.1.10", "140.82.121.4", 6, tcp_segment(53_100 + sec, 443, 0x18, b"data" * (20 + j * 15)))
            packets.append((t + j * 0.12, frame))
        frame_ack = ipv4_packet("140.82.121.4", "192.168.1.10", 6, tcp_segment(443, 53_100 + sec, 0x10, b"ok" * 40))
        packets.append((t + 0.4, frame_ack))
        frame_dns = ipv4_packet("192.168.1.45", "8.8.8.8", 17, udp_datagram(54_000 + sec, 53, dns_query_payload(domains[sec % len(domains)], sec + 1)))
        packets.append((t + 0.55, frame_dns))
        frame_udp = ipv4_packet("192.168.1.22", "1.1.1.1", 17, udp_datagram(45_000 + sec, 443, b"quic" * 30))
        packets.append((t + 0.7, frame_udp))
        if sec % 2 == 0:
            frame_icmp = ipv4_packet("192.168.1.10", "1.1.1.1", 1, icmp_echo(8, sec + 1))
            packets.append((t + 0.85, frame_icmp))
    return packets


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=pathlib.Path, default=pathlib.Path("tests/fixtures"))
    args = parser.parse_args()
    write_pcap(args.out_dir / "sample_syn_spike.pcap", build_syn_spike())
    write_pcap(args.out_dir / "sample_dns_burst.pcap", build_dns_burst())
    write_pcap(args.out_dir / "sample_normal.pcap", build_normal_traffic())
    print(f"generated fixtures in {args.out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
