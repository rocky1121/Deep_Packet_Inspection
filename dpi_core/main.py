#!/usr/bin/env python3
"""
main.py - Simple single-threaded packet analyzer
Equivalent to: src/main.cpp

Usage:
    python main.py <pcap_file> [max_packets]

Example:
    python main.py test_dpi.pcap
    python main.py test_dpi.pcap 10
"""

import sys
import datetime

sys.path.insert(0, ".")

from pcap_reader import PcapReader
from packet_parser import PacketParser
from dpi_types import EtherType


def print_packet_summary(parsed, packet_num: int):
    ts = datetime.datetime.fromtimestamp(parsed.timestamp_sec)
    print(f"\n========== Packet #{packet_num} ==========")
    print(f"Time: {ts.strftime('%Y-%m-%d %H:%M:%S')}.{parsed.timestamp_usec:06d}")

    # Ethernet
    print("\n[Ethernet]")
    print(f"  Source MAC:      {parsed.src_mac}")
    print(f"  Destination MAC: {parsed.dest_mac}")
    etype_label = {EtherType.IPv4: " (IPv4)", EtherType.IPv6: " (IPv6)",
                   EtherType.ARP: " (ARP)"}.get(parsed.ether_type, "")
    print(f"  EtherType:       0x{parsed.ether_type:04x}{etype_label}")

    # IP
    if parsed.has_ip:
        print(f"\n[IPv{parsed.ip_version}]")
        print(f"  Source IP:      {parsed.src_ip}")
        print(f"  Destination IP: {parsed.dest_ip}")
        proto_map = {1: "ICMP", 6: "TCP", 17: "UDP"}
        print(f"  Protocol:       {proto_map.get(parsed.protocol, str(parsed.protocol))}")
        print(f"  TTL:            {parsed.ttl}")

    # TCP
    if parsed.has_tcp:
        from packet_parser import PacketParser
        print("\n[TCP]")
        print(f"  Source Port:      {parsed.src_port}")
        print(f"  Destination Port: {parsed.dest_port}")
        print(f"  Sequence Number:  {parsed.seq_number}")
        print(f"  Ack Number:       {parsed.ack_number}")
        print(f"  Flags:            {PacketParser.tcp_flags_to_string(parsed.tcp_flags)}")

    # UDP
    if parsed.has_udp:
        print("\n[UDP]")
        print(f"  Source Port:      {parsed.src_port}")
        print(f"  Destination Port: {parsed.dest_port}")

    # Payload
    if parsed.payload_length > 0:
        print("\n[Payload]")
        print(f"  Length: {parsed.payload_length} bytes")
        preview = parsed.payload_data[:32]
        hex_str = " ".join(f"{b:02x}" for b in preview)
        ellipsis = " ..." if parsed.payload_length > 32 else ""
        print(f"  Preview: {hex_str}{ellipsis}")


def print_usage(prog: str):
    print(f"Usage: python {prog} <pcap_file> [max_packets]")
    print("\nArguments:")
    print("  pcap_file   - Path to a .pcap file captured by Wireshark")
    print("  max_packets - (Optional) Maximum number of packets to display")
    print("\nExample:")
    print(f"  python {prog} capture.pcap")
    print(f"  python {prog} capture.pcap 10")


def main():
    print("====================================")
    print("     Packet Analyzer v1.0 (Python)")
    print("====================================\n")

    if len(sys.argv) < 2:
        print_usage(sys.argv[0])
        sys.exit(1)

    filename    = sys.argv[1]
    max_packets = int(sys.argv[2]) if len(sys.argv) >= 3 else -1

    reader = PcapReader()
    if not reader.open(filename):
        sys.exit(1)

    print("\n--- Reading packets ---")
    packet_count = 0
    parse_errors = 0

    for raw in reader.packets():
        packet_count += 1
        parsed = PacketParser.parse(raw)
        if parsed:
            print_packet_summary(parsed, packet_count)
        else:
            print(f"Warning: Failed to parse packet #{packet_count}", file=sys.stderr)
            parse_errors += 1

        if 0 < max_packets <= packet_count:
            print(f"\n(Stopped after {max_packets} packets)")
            break

    print("\n====================================")
    print("Summary:")
    print(f"  Total packets read:  {packet_count}")
    print(f"  Parse errors:        {parse_errors}")
    print("====================================")
    reader.close()


if __name__ == "__main__":
    main()
