#!/usr/bin/env python3
"""
main_dpi.py - Full multi-threaded DPI engine entry point
Equivalent to: src/dpi_mt.cpp + src/main_dpi.cpp

Usage:
    python main_dpi.py <input.pcap> <output.pcap> [options]

Options:
    --block-ip <ip>         Block source IP address
    --block-app <app>       Block application (YouTube, TikTok, etc.)
    --block-domain <domain> Block domain (substring match)
    --block-port <port>     Block destination port
    --rules <file>          Load blocking rules from file
    --lbs <n>               Number of load balancer threads (default: 2)
    --fps <n>               FP threads per LB (default: 2)
    --verbose               Enable verbose output

Example:
    python main_dpi.py capture.pcap filtered.pcap
    python main_dpi.py capture.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50
    python main_dpi.py capture.pcap filtered.pcap --block-domain facebook --lbs 2 --fps 4
"""

import sys
sys.path.insert(0, ".")

from dpi_engine import DPIEngine, DPIConfig


USAGE = """\

╔══════════════════════════════════════════════════════════════╗
║                    DPI ENGINE v2.0 (Python)                   ║
║               Deep Packet Inspection System                   ║
╚══════════════════════════════════════════════════════════════╝

Usage: python main_dpi.py <input.pcap> <output.pcap> [options]

Arguments:
  input.pcap     Input PCAP file (captured user traffic)
  output.pcap    Output PCAP file (filtered traffic)

Options:
  --block-ip <ip>        Block packets from source IP
  --block-app <app>      Block application (e.g., YouTube, Facebook)
  --block-domain <dom>   Block domain (substring match)
  --block-port <port>    Block destination port
  --rules <file>         Load blocking rules from file
  --lbs <n>              Number of load balancer threads (default: 2)
  --fps <n>              FP threads per LB (default: 2)
  --verbose              Enable verbose output

Supported Apps for Blocking:
  Google, YouTube, Facebook, Instagram, Twitter/X, Netflix, Amazon,
  Microsoft, Apple, WhatsApp, Telegram, TikTok, Spotify, Zoom, Discord, GitHub

Architecture:
  PCAP Reader
       │
       ▼ hash(5-tuple) % num_lbs
  Load Balancers (LB threads)
       │
       ▼ hash(5-tuple) % fps_per_lb
  Fast Path Processors (FP threads: DPI + blocking)
       │
       ▼
  Output Writer → output.pcap
"""


def main():
    args = sys.argv[1:]

    if len(args) < 2 or "--help" in args or "-h" in args:
        print(USAGE)
        sys.exit(0 if ("--help" in args or "-h" in args) else 1)

    input_file  = args[0]
    output_file = args[1]

    config = DPIConfig()
    block_ips:     list = []
    block_apps:    list = []
    block_domains: list = []
    block_ports:   list = []
    rules_file = ""

    i = 2
    while i < len(args):
        a = args[i]
        if a == "--block-ip" and i + 1 < len(args):
            block_ips.append(args[i + 1]); i += 2
        elif a == "--block-app" and i + 1 < len(args):
            block_apps.append(args[i + 1]); i += 2
        elif a == "--block-domain" and i + 1 < len(args):
            block_domains.append(args[i + 1]); i += 2
        elif a == "--block-port" and i + 1 < len(args):
            block_ports.append(int(args[i + 1])); i += 2
        elif a == "--rules" and i + 1 < len(args):
            rules_file = args[i + 1]; i += 2
        elif a == "--lbs" and i + 1 < len(args):
            config.num_load_balancers = int(args[i + 1]); i += 2
        elif a == "--fps" and i + 1 < len(args):
            config.fps_per_lb = int(args[i + 1]); i += 2
        elif a == "--verbose":
            config.verbose = True; i += 1
        else:
            i += 1

    engine = DPIEngine(config)

    if rules_file:
        engine.load_rules(rules_file)

    for ip  in block_ips:    engine.block_ip(ip)
    for app in block_apps:   engine.block_app(app)
    for dom in block_domains: engine.block_domain(dom)
    for p   in block_ports:   engine._rule_manager.block_port(p)

    if not engine.process_file(input_file, output_file):
        print("Processing failed.", file=sys.stderr)
        sys.exit(1)

    print(f"\nProcessing complete!")
    print(f"Output written to: {output_file}")


if __name__ == "__main__":
    main()
