#!/usr/bin/env python3
"""Generate deterministic sample_features.pcap covering all netwatch-rs features."""

import argparse
import ipaddress
import pathlib
import struct

LINKTYPE_ETHERNET = 1
BASE_TS = 1_795_346_000


def ethernet_frame(ethertype: int, payload: bytes) -> bytes:
    dst_mac = b"\x00\x11\x22\x33\x44\x55"
    src_mac = b"\x66\x77\x88\x99\xaa\xbb"
    return dst_mac + src_mac + struct.pack("!H", ethertype) + payload


def ipv4_packet(
    src: str,
    dst: str,
    proto: int,
    payload: bytes,
    ident: int = 1,
    offset_bytes: int = 0,
    more_fragments: bool = False,
    ttl: int = 64,
) -> bytes:
    total_len = 20 + len(payload)
    flags_frag = (offset_bytes // 8) | (0x2000 if more_fragments else 0)
    src_b = ipaddress.IPv4Address(src).packed
    dst_b = ipaddress.IPv4Address(dst).packed
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ident & 0xFFFF,
        flags_frag,
        ttl,
        proto,
        0,
        src_b,
        dst_b,
    )
    return ethernet_frame(0x0800, header + payload)


def ipv6_fragment_packet(
    src: str,
    dst: str,
    inner_proto: int,
    ident: int,
    offset_bytes: int,
    more_fragments: bool,
    payload: bytes,
    hop_limit: int = 64,
) -> bytes:
    src_b = ipaddress.IPv6Address(src).packed
    dst_b = ipaddress.IPv6Address(dst).packed
    payload_len = 8 + len(payload)
    v6_header = struct.pack("!IHBB16s16s", 0x60000000, payload_len, 44, hop_limit, src_b, dst_b)
    off_flags = (offset_bytes & 0xFFF8) | (1 if more_fragments else 0)
    frag_header = struct.pack("!BBHI", inner_proto, 0, off_flags, ident & 0xFFFFFFFF)
    return ethernet_frame(0x86DD, v6_header + frag_header + payload)


def tcp_segment(
    src_port: int,
    dst_port: int,
    flags: int,
    payload: bytes = b"",
    seq: int = 1000,
) -> bytes:
    header = struct.pack(
        "!HHIIHHHH",
        src_port,
        dst_port,
        seq,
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


def dns_query_payload(domain: str, qid: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", qid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split("."))
    return header + labels + b"\x00" + struct.pack("!HH", 1, 1)


def tls_client_hello(sni: str) -> bytes:
    sni_b = sni.encode("ascii")
    entry = struct.pack("!BH", 0, len(sni_b)) + sni_b
    sni_list = struct.pack("!H", len(entry)) + entry
    ext = struct.pack("!HH", 0, len(sni_list)) + sni_list
    ch = (
        b"\x03\x03"
        + (b"\xaa" * 32)
        + b"\x00"
        + struct.pack("!H", 2)
        + b"\x13\x01"
        + b"\x01\x00"
        + struct.pack("!H", len(ext))
        + ext
    )
    hs_len = len(ch)
    hs = bytes([1, (hs_len >> 16) & 0xFF, (hs_len >> 8) & 0xFF, hs_len & 0xFF]) + ch
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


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


def build_features_pcap() -> list[tuple[float, bytes]]:
    packets: list[tuple[float, bytes]] = []

    for w in range(5):
        t = BASE_TS + w * 5.5
        for p in (80, 443):
            packets.append((t + p * 0.0001, ipv4_packet("10.0.0.50", "192.168.1.10", 6, tcp_segment(41000 + p, p, 0x02), ident=100 + w)))
            packets.append((t + p * 0.0001 + 0.01, ipv4_packet("192.168.1.10", "10.0.0.50", 6, tcp_segment(p, 41000 + p, 0x10), ident=200 + w)))

    spike_t = BASE_TS + 28.0
    for idx in range(20):
        packets.append((spike_t + idx * 0.01, ipv4_packet("10.0.0.50", "192.168.1.10", 6, tcp_segment(50000 + idx, 1000 + idx, 0x02), ident=300 + idx)))

    t = BASE_TS + 28.5
    hello1 = tls_client_hello("github.com")
    packets.append((t, ipv4_packet("192.168.1.20", "140.82.121.4", 6, tcp_segment(54001, 443, 0x18, hello1), ident=400)))

    hello2 = tls_client_hello("api.crates.io")
    mid = len(hello2) // 2
    packets.append((t + 0.05, ipv4_packet("192.168.1.21", "104.16.0.1", 6, tcp_segment(54002, 8443, 0x18, hello2[:mid], seq=1), ident=401)))
    packets.append((t + 0.06, ipv4_packet("192.168.1.21", "104.16.0.1", 6, tcp_segment(54002, 8443, 0x18, hello2[mid:], seq=1 + mid), ident=402)))

    http_req = b"GET /ratatui HTTP/1.1\r\nHost: docs.rs\r\nUser-Agent: netwatch-demo\r\n\r\n"
    packets.append((t + 0.1, ipv4_packet("192.168.1.22", "13.35.0.1", 6, tcp_segment(54003, 80, 0x18, http_req), ident=403)))

    dns_v4 = udp_datagram(55001, 53, dns_query_payload("ipv4-frag.example.org", 41))
    packets.append((t + 0.2, ipv4_packet("192.168.1.30", "8.8.8.8", 17, dns_v4[16:], ident=500, offset_bytes=16, more_fragments=False)))
    packets.append((t + 0.21, ipv4_packet("192.168.1.30", "8.8.8.8", 17, dns_v4[:16], ident=500, offset_bytes=0, more_fragments=True)))

    dns_v6 = udp_datagram(55002, 53, dns_query_payload("ipv6-frag.example.org", 61))
    packets.append((t + 0.3, ipv6_fragment_packet("2001:db8::10", "2001:4860:4860::8888", 17, 0x11223344, 16, False, dns_v6[16:])))
    packets.append((t + 0.31, ipv6_fragment_packet("2001:db8::10", "2001:4860:4860::8888", 17, 0x11223344, 0, True, dns_v6[:16])))

    packets.append((t + 0.4, ipv4_packet("10.0.0.77", "192.168.1.10", 17, b"A" * 24, ident=600, offset_bytes=0, more_fragments=True)))
    packets.append((t + 0.41, ipv4_packet("10.0.0.77", "192.168.1.10", 17, b"B" * 16, ident=600, offset_bytes=8, more_fragments=False)))

    return packets


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=pathlib.Path, default=pathlib.Path("tests/fixtures/sample_features.pcap"))
    args = parser.parse_args()
    write_pcap(args.out, build_features_pcap())
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
