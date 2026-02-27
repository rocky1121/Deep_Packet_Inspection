#!/usr/bin/env python3
"""
DPI Engine — Deep Packet Inspection System (Python)

Usage:
    python main.py <input.pcap> <output.pcap> [options]

Options:
    --block-ip <ip>        Block all traffic from this source IP
    --block-app <app>      Block an application (YouTube, TikTok, Facebook …)
    --block-domain <dom>   Block any SNI/Host containing this substring
    --lbs <n>              Number of Load Balancer threads (default: 2, multi-threaded only)
    --fps <n>              Fast Path threads per LB   (default: 2, multi-threaded only)

Examples:
    python main.py test_dpi.pcap output.pcap
    python main.py test_dpi.pcap output.pcap --block-app YouTube --block-ip 192.168.1.50
    python main.py test_dpi.pcap output.pcap --block-domain tiktok --lbs 2 --fps 4
"""

import sys
import os

# Add dpi_core/ to path so all internal bare imports resolve correctly
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "dpi_core"))


# =============================================================================
# Usage / helpers
# =============================================================================

def _print_usage(prog: str):
    print(f"""
DPI Engine — Deep Packet Inspection System
==========================================

Usage: python {prog} <input.pcap> <output.pcap> [options]

Options:
  --block-ip <ip>        Block traffic from source IP
  --block-app <app>      Block application (YouTube, Facebook, TikTok …)
  --block-domain <dom>   Block domain (substring match)
  --lbs <n>              Load Balancer threads  (default: 2, multi-threaded only)
  --fps <n>              Fast Path threads      (default: 2, multi-threaded only)

Examples:
  python {prog} test_dpi.pcap output.pcap
  python {prog} test_dpi.pcap output.pcap --block-app YouTube --block-ip 192.168.1.50
  python {prog} test_dpi.pcap output.pcap --block-domain facebook --lbs 2 --fps 4
""")


# =============================================================================
# Single-threaded engine  (mirrors main_working.cpp)
# =============================================================================

def _run_simple(input_file: str, output_file: str, args: list):
    from dpi_types import AppType, app_type_to_string, sni_to_app_type, FiveTuple
    from packet_parser import PacketParser
    from pcap_reader import PcapReader, PcapWriter
    from sni_extractor import SNIExtractor, HTTPHostExtractor
    from rule_manager import RuleManager

    # ---- parse blocking args ----
    rules = RuleManager()
    i = 0
    while i < len(args):
        flag = args[i]
        if flag == "--block-ip" and i + 1 < len(args):
            i += 1; rules.block_ip(args[i])
        elif flag == "--block-app" and i + 1 < len(args):
            i += 1; rules.block_app_by_name(args[i])
        elif flag == "--block-domain" and i + 1 < len(args):
            i += 1; rules.block_domain(args[i])
        i += 1

    # ---- banner ----
    print()
    print("╔══════════════════════════════════════════════════════════════╗")
    print("║                DPI ENGINE v1.0 (Single-threaded)              ║")
    print("╚══════════════════════════════════════════════════════════════╝")
    print()

    # ---- helpers ----
    def ip_str_to_int(ip: str) -> int:
        result, shift = 0, 0
        for octet in ip.split("."):
            result |= int(octet) << shift
            shift += 8
        return result

    def get_payload_offset(data: bytes) -> int:
        if len(data) < 15:
            return len(data)
        ip_ihl = data[14] & 0x0F
        ip_end = 14 + ip_ihl * 4
        if len(data) < ip_end + 13:
            return len(data)
        tcp_offset = (data[ip_end + 12] >> 4) & 0x0F
        return ip_end + tcp_offset * 4

    # ---- open files ----
    reader = PcapReader()
    if not reader.open(input_file):
        return 1
    writer = PcapWriter(output_file, reader.global_header)

    # ---- flow table ----
    class Flow:
        __slots__ = ("tuple", "app_type", "sni", "packets", "bytes", "blocked")
        def __init__(self, t):
            self.tuple = t; self.app_type = AppType.UNKNOWN
            self.sni = ""; self.packets = 0; self.bytes = 0; self.blocked = False

    flows: dict = {}
    total_packets = forwarded = dropped = 0
    app_stats: dict = {}

    print("[Reader] Processing packets...")

    for raw in reader.packets():
        total_packets += 1
        data = raw.data

        parsed = PacketParser.parse(raw)
        if parsed is None:
            continue
        if not parsed.has_ip or (not parsed.has_tcp and not parsed.has_udp):
            continue

        tuple_ = FiveTuple(
            src_ip=ip_str_to_int(parsed.src_ip),
            dst_ip=ip_str_to_int(parsed.dest_ip),
            src_port=parsed.src_port,
            dst_port=parsed.dest_port,
            protocol=parsed.protocol,
        )

        if tuple_ not in flows:
            flows[tuple_] = Flow(tuple_)
        flow = flows[tuple_]
        flow.packets += 1
        flow.bytes += len(data)

        # TLS SNI (port 443)
        if (parsed.has_tcp and parsed.dest_port == 443
                and flow.app_type in (AppType.UNKNOWN, AppType.HTTPS)
                and not flow.sni):
            pay_off = get_payload_offset(data)
            payload = data[pay_off:]
            if len(payload) > 5:
                sni = SNIExtractor.extract(payload)
                if sni:
                    flow.sni = sni
                    flow.app_type = sni_to_app_type(sni)

        # HTTP Host (port 80)
        if (parsed.has_tcp and parsed.dest_port == 80
                and flow.app_type in (AppType.UNKNOWN, AppType.HTTP)
                and not flow.sni):
            pay_off = get_payload_offset(data)
            payload = data[pay_off:]
            if payload:
                host = HTTPHostExtractor.extract(payload)
                if host:
                    flow.sni = host
                    flow.app_type = sni_to_app_type(host)

        # DNS fallback
        if (flow.app_type == AppType.UNKNOWN
                and (parsed.dest_port == 53 or parsed.src_port == 53)):
            flow.app_type = AppType.DNS

        # Port-based fallback
        if flow.app_type == AppType.UNKNOWN:
            if parsed.dest_port == 443:
                flow.app_type = AppType.HTTPS
            elif parsed.dest_port == 80:
                flow.app_type = AppType.HTTP

        # Blocking
        if not flow.blocked:
            flow.blocked = rules.is_blocked(tuple_.src_ip, flow.app_type, flow.sni)
            if flow.blocked:
                desc = app_type_to_string(flow.app_type)
                extra = f": {flow.sni}" if flow.sni else ""
                print(f"[Rules] Blocked: {desc}{extra} ({parsed.src_ip} -> {parsed.dest_ip})")

        app_stats[flow.app_type] = app_stats.get(flow.app_type, 0) + 1

        if flow.blocked:
            dropped += 1
        else:
            forwarded += 1
            writer.write_packet(raw)

    reader.close()
    writer.close()

    # ---- report ----
    print()
    print("╔══════════════════════════════════════════════════════════════╗")
    print("║                      PROCESSING REPORT                       ║")
    print("╠══════════════════════════════════════════════════════════════╣")
    print(f"║ Total Packets:      {total_packets:>10}                             ║")
    print(f"║ Forwarded:          {forwarded:>10}                             ║")
    print(f"║ Dropped:            {dropped:>10}                             ║")
    print(f"║ Active Flows:       {len(flows):>10}                             ║")
    print("╠══════════════════════════════════════════════════════════════╣")
    print("║                    APPLICATION BREAKDOWN                     ║")
    print("╠══════════════════════════════════════════════════════════════╣")

    for app, count in sorted(app_stats.items(), key=lambda x: -x[1]):
        pct = 100.0 * count / max(total_packets, 1)
        bar = "#" * int(pct / 5)
        name = app_type_to_string(app)
        print(f"║ {name:<15}{count:>8} {pct:>5.1f}% {bar:<20}  ║")

    print("╚══════════════════════════════════════════════════════════════╝")
    print()
    print("[Detected Applications / Domains]")
    for flow in flows.values():
        if flow.sni:
            print(f"  - {flow.sni} -> {app_type_to_string(flow.app_type)}")

    print(f"\nOutput written to: {output_file}")
    return 0


# =============================================================================
# Multi-threaded engine  (mirrors dpi_mt.cpp)
# =============================================================================

def _run_multithreaded(input_file: str, output_file: str, args: list):
    from dpi_engine import DPIEngine, DPIConfig

    config = DPIConfig()
    block_ips: list = []
    block_apps: list = []
    block_domains: list = []

    i = 0
    while i < len(args):
        flag = args[i]
        if flag == "--block-ip" and i + 1 < len(args):
            block_ips.append(args[i + 1]); i += 2
        elif flag == "--block-app" and i + 1 < len(args):
            block_apps.append(args[i + 1]); i += 2
        elif flag == "--block-domain" and i + 1 < len(args):
            block_domains.append(args[i + 1]); i += 2
        elif flag == "--lbs" and i + 1 < len(args):
            config.num_load_balancers = int(args[i + 1]); i += 2
        elif flag == "--fps" and i + 1 < len(args):
            config.fps_per_lb = int(args[i + 1]); i += 2
        else:
            i += 1

    engine = DPIEngine(config)

    for ip in block_ips:        engine.block_ip(ip)
    for app in block_apps:      engine.block_app(app)
    for dom in block_domains:   engine.block_domain(dom)

    if not engine.process_file(input_file, output_file):
        print("Processing failed.", file=sys.stderr)
        return 1
    return 0


# =============================================================================
# Main entry point — mirrors C++ interactive menu
# =============================================================================

def main():
    args = sys.argv[1:]

    if len(args) < 2 or "--help" in args or "-h" in args:
        _print_usage(sys.argv[0])
        sys.exit(0 if ("--help" in args or "-h" in args) else 1)

    input_file  = args[0]
    output_file = args[1]
    extra_args  = args[2:]

    # ---- Mode selection (mirrors C++ interactive menu) ----
    print()
    print("╔══════════════════════════════════════════════════════════════╗")
    print("║                    DPI ENGINE — Python                        ║")
    print("╠══════════════════════════════════════════════════════════════╣")
    print("║  Select processing mode:                                      ║")
    print("║    1) Single-threaded  (simple, low overhead)                 ║")
    print("║    2) Multi-threaded   (parallel, higher throughput)          ║")
    print("╚══════════════════════════════════════════════════════════════╝")
    print()

    while True:
        choice = input("Enter choice [1/2]: ").strip()
        if choice in ("1", "2"):
            break
        print("Please enter 1 or 2.")

    print()

    if choice == "1":
        sys.exit(_run_simple(input_file, output_file, extra_args))
    else:
        sys.exit(_run_multithreaded(input_file, output_file, extra_args))


if __name__ == "__main__":
    main()
