#!/usr/bin/env python3
"""
main_simple.py - Simple single-threaded packet viewer with SNI extraction
Equivalent to: src/main_simple.cpp

Usage:
    python main_simple.py <pcap_file>
"""

import sys
sys.path.insert(0, ".")

from pcap_reader import PcapReader
from packet_parser import PacketParser
from sni_extractor import SNIExtractor


def main():
    if len(sys.argv) < 2:
        print(f"Usage: python {sys.argv[0]} <pcap_file>")
        sys.exit(1)

    reader = PcapReader()
    if not reader.open(sys.argv[1]):
        sys.exit(1)

    count = tls_count = 0
    print("Processing packets...")

    for raw in reader.packets():
        count += 1
        parsed = PacketParser.parse(raw)
        if not parsed or not parsed.has_ip:
            continue

        line = f"Packet {count}: {parsed.src_ip}:{parsed.src_port} -> {parsed.dest_ip}:{parsed.dest_port}"

        if parsed.has_tcp and parsed.dest_port == 443 and parsed.payload_length > 0:
            # Compute payload offset
            ip_ihl       = (raw.data[14] & 0x0F) * 4
            tcp_start    = 14 + ip_ihl
            tcp_offset   = (raw.data[tcp_start + 12] >> 4) & 0x0F
            payload_off  = tcp_start + tcp_offset * 4
            if payload_off < len(raw.data):
                payload = raw.data[payload_off:]
                sni = SNIExtractor.extract(payload)
                if sni:
                    line += f" [SNI: {sni}]"
                    tls_count += 1

        print(line)

    print(f"\nTotal packets: {count}")
    print(f"SNI extracted: {tls_count}")
    reader.close()


if __name__ == "__main__":
    main()
