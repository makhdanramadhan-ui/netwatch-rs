#!/usr/bin/env python3
"""Run a timed loopback-only traffic sequence for netwatch-rs live capture."""

import argparse
import random
import socket
import struct
import threading
import time

LOOPBACK_HOSTS = {"127.0.0.1", "::1"}


def dns_query(name: str) -> bytes:
    packet = struct.pack("!HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        packet += bytes([len(label)]) + label.encode("ascii")
    return packet + b"\x00" + struct.pack("!HH", 1, 1)


def run_echo_server(host: str, stop: threading.Event) -> int:
    family = socket.AF_INET6 if host == "::1" else socket.AF_INET
    srv = socket.socket(family, socket.SOCK_STREAM)
    srv.bind((host, 0))
    srv.listen(32)
    srv.settimeout(0.2)
    port = srv.getsockname()[1]

    def loop() -> None:
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
                with conn:
                    conn.recv(256)
                    conn.sendall(b"ok")
            except TimeoutError:
                continue
            except OSError:
                break
        srv.close()

    threading.Thread(target=loop, daemon=True).start()
    return port


def send_normal_tick(host: str, tcp_port: int, step: int) -> None:
    family = socket.AF_INET6 if host == "::1" else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.settimeout(0.2)
        if s.connect_ex((host, tcp_port)) == 0:
            s.sendall(f"ping-{step}".encode("ascii"))
            s.recv(64)
    with socket.socket(family, socket.SOCK_DGRAM) as u:
        u.sendto(b"netwatch-udp-heartbeat", (host, 49152))
    if step % 3 == 0:
        with socket.socket(family, socket.SOCK_DGRAM) as d:
            d.sendto(dns_query("crates.io"), (host, 53))


def phase_normal(host: str, tcp_port: int, seconds: float) -> None:
    print(f"[phase] normal traffic ({seconds:.0f}s)", flush=True)
    end = time.monotonic() + seconds
    step = 0
    while time.monotonic() < end:
        send_normal_tick(host, tcp_port, step)
        step += 1
        time.sleep(0.35)


def phase_port_scan(host: str, ports: int) -> None:
    print(f"[phase] port scan ({ports} ports)", flush=True)
    family = socket.AF_INET6 if host == "::1" else socket.AF_INET
    sockets = []
    for offset in range(ports):
        s = socket.socket(family, socket.SOCK_STREAM)
        s.setblocking(False)
        s.connect_ex((host, 20000 + offset))
        sockets.append(s)
        time.sleep(0.03)
    time.sleep(0.15)
    for s in sockets:
        s.close()


def phase_syn_spike(host: str, count: int) -> None:
    print(f"[phase] syn spike ({count} attempts)", flush=True)
    family = socket.AF_INET6 if host == "::1" else socket.AF_INET
    sockets = []
    for _ in range(count):
        s = socket.socket(family, socket.SOCK_STREAM)
        s.setblocking(False)
        s.connect_ex((host, 65500))
        sockets.append(s)
    time.sleep(0.2)
    for s in sockets:
        s.close()


def phase_dns_burst(host: str, count: int) -> None:
    print(f"[phase] dns burst ({count} queries)", flush=True)
    family = socket.AF_INET6 if host == "::1" else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        for index in range(count):
            name = f"burst-{index}-{random.randrange(1_000_000)}.example.test"
            sock.sendto(dns_query(name), (host, 53))
            time.sleep(0.015)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1", help="loopback host only")
    parser.add_argument("--normal-secs", type=float, default=15.0)
    parser.add_argument("--gap-secs", type=float, default=12.0)
    args = parser.parse_args()
    if args.host not in LOOPBACK_HOSTS:
        parser.error("--host must be 127.0.0.1 or ::1")

    stop = threading.Event()
    tcp_port = run_echo_server(args.host, stop)
    try:
        phase_normal(args.host, tcp_port, args.normal_secs)
        phase_port_scan(args.host, 20)
        phase_normal(args.host, tcp_port, args.gap_secs)
        phase_syn_spike(args.host, 80)
        phase_normal(args.host, tcp_port, args.gap_secs)
        phase_dns_burst(args.host, 60)
        phase_normal(args.host, tcp_port, 10.0)
    finally:
        stop.set()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
