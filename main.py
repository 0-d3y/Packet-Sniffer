#!/usr/bin/env python3
"""
Packet-Sniffer v2.0.0 — Lightweight Network Packet Inspector by S4Tech (@0-d3y).
Powered by Scapy with BPF filtering, interface selection, optional PCAP export,
and live protocol telemetry summaries.

Authorized network diagnostics and educational use only.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import sys
from typing import Any


def render_banner() -> str:
    try:
        import pyfiglet
        from termcolor import colored

        art = pyfiglet.figlet_format("Packet Sniffer", font="slant")
        return colored(art, color="cyan") + "S4Tech (@0-d3y) | Telegram: @ye_7q | Instagram: @ye.rip\n"
    except ImportError:
        return (
            "=== Packet Sniffer v2.0.0 ===\n"
            "S4Tech (@0-d3y) | Telegram: @ye_7q | Instagram: @ye.rip\n"
        )


def detect_protocol(packet: Any) -> str:
    """Identify the primary transport/network protocol of a packet."""
    for proto in ("DNS", "TCP", "UDP", "ICMP", "ARP", "IPv6", "IP"):
        if hasattr(packet, "haslayer") and packet.haslayer(proto):
            return proto
    return "OTHER"


def format_packet_line(index: int, packet: Any) -> str:
    """Format a captured packet into a clean timestamped log line."""
    ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
    proto = detect_protocol(packet)
    size = len(packet) if hasattr(packet, "__len__") else 0
    summary = packet.summary() if hasattr(packet, "summary") else str(packet)
    return f"[{ts}] #{index:04d} [{proto:<5}] ({size:>4} B) {summary}"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="packet-sniffer",
        description="Real-time network packet sniffer and protocol telemetry CLI (Scapy).",
    )
    parser.add_argument(
        "-i",
        "--interface",
        default=None,
        help="Network interface to listen on (e.g. eth0, wlan0). Defaults to Scapy default.",
    )
    parser.add_argument(
        "-f",
        "--filter",
        dest="bpf_filter",
        default=None,
        help="BPF capture filter (e.g. 'tcp port 443' or 'icmp').",
    )
    parser.add_argument(
        "-c",
        "--count",
        type=int,
        default=0,
        help="Number of packets to capture before stopping (0 = unlimited).",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Optional output path to save captured packets as a .pcap file.",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Suppress ASCII art banner.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.count < 0:
        print("Error: --count must be >= 0", file=sys.stderr)
        return 2

    if not args.no_banner:
        print(render_banner())

    try:
        from scapy.all import sniff, wrpcap
    except ImportError:
        print(
            "Error: Scapy is not installed. Run `pip install -r requirements.txt` first.",
            file=sys.stderr,
        )
        return 1

    proto_counts: Counter[str] = Counter()
    captured: list[Any] = []

    def handle_packet(packet: Any) -> None:
        captured.append(packet)
        proto_counts[detect_protocol(packet)] += 1
        print(format_packet_line(len(captured), packet))

    print(
        f"[*] Capturing packets"
        f"{f' on {args.interface}' if args.interface else ''}"
        f"{f' with filter \"{args.bpf_filter}\"' if args.bpf_filter else ''}"
        " — Press Ctrl+C to stop.\n"
    )

    try:
        sniff(
            iface=args.interface,
            filter=args.bpf_filter,
            count=args.count,
            prn=handle_packet,
            store=False,
        )
    except KeyboardInterrupt:
        print("\n[*] Capture stopped by user.")
    except PermissionError:
        print(
            "Error: Packet capture requires elevated privileges (run with sudo / Administrator).",
            file=sys.stderr,
        )
        return 1

    print(f"\n=== Capture Summary ({len(captured)} packets) ===")
    for proto, count in proto_counts.most_common():
        print(f"  {proto:<6}: {count}")

    if args.output and captured:
        wrpcap(args.output, captured)
        print(f"[+] Saved {len(captured)} packet(s) to {args.output}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
