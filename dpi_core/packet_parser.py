"""
packet_parser.py - Parse Ethernet/IP/TCP/UDP headers from raw bytes
Equivalent to: include/packet_parser.h + src/packet_parser.cpp
"""

import struct
from dataclasses import dataclass
from typing import Optional
from pcap_reader import RawPacket
from dpi_types import EtherType, Protocol, TCPFlags

ETH_HEADER_LEN = 14


@dataclass
class ParsedPacket:
    timestamp_sec:  int   = 0
    timestamp_usec: int   = 0
    src_mac:        str   = ""
    dest_mac:       str   = ""
    ether_type:     int   = 0
    has_ip:         bool  = False
    ip_version:     int   = 0
    src_ip:         str   = ""
    dest_ip:        str   = ""
    protocol:       int   = 0
    ttl:            int   = 0
    has_tcp:        bool  = False
    has_udp:        bool  = False
    src_port:       int   = 0
    dest_port:      int   = 0
    tcp_flags:      int   = 0
    seq_number:     int   = 0
    ack_number:     int   = 0
    payload_length: int   = 0
    payload_data:   bytes = b""


class PacketParser:
    """Parse raw bytes into protocol fields. Equivalent to class PacketParser."""

    @staticmethod
    def parse(raw: RawPacket) -> Optional[ParsedPacket]:
        """Parse a RawPacket and return a ParsedPacket (or None on failure)."""
        p   = ParsedPacket()
        p.timestamp_sec  = raw.header.ts_sec
        p.timestamp_usec = raw.header.ts_usec
        data = raw.data

        # Ethernet
        if len(data) < 14:
            return None
        p.dest_mac   = ":".join(f"{b:02x}" for b in data[0:6])
        p.src_mac    = ":".join(f"{b:02x}" for b in data[6:12])
        p.ether_type = struct.unpack_from(">H", data, 12)[0]
        offset = 14

        # IPv4 only
        if p.ether_type == EtherType.IPv4:
            if len(data) < offset + 20:
                return None
            version_ihl = data[offset]
            version     = (version_ihl >> 4) & 0xF
            if version != 4:
                return None
            ihl = (version_ihl & 0xF) * 4
            if ihl < 20 or len(data) < offset + ihl:
                return None
            p.ip_version = version
            p.ttl        = data[offset + 8]
            p.protocol   = data[offset + 9]
            p.src_ip     = f"{data[offset+12]}.{data[offset+13]}.{data[offset+14]}.{data[offset+15]}"
            p.dest_ip    = f"{data[offset+16]}.{data[offset+17]}.{data[offset+18]}.{data[offset+19]}"
            p.has_ip     = True
            offset       += ihl

            # TCP
            if p.protocol == Protocol.TCP:
                if len(data) < offset + 20:
                    return None
                p.src_port  = struct.unpack_from(">H", data, offset)[0]
                p.dest_port = struct.unpack_from(">H", data, offset + 2)[0]
                p.seq_number = struct.unpack_from(">I", data, offset + 4)[0]
                p.ack_number = struct.unpack_from(">I", data, offset + 8)[0]
                data_offset  = (data[offset + 12] >> 4) & 0xF
                tcp_hdr_len  = data_offset * 4
                if tcp_hdr_len < 20 or len(data) < offset + tcp_hdr_len:
                    return None
                p.tcp_flags = data[offset + 13]
                p.has_tcp   = True
                offset      += tcp_hdr_len

            # UDP
            elif p.protocol == Protocol.UDP:
                if len(data) < offset + 8:
                    return None
                p.src_port  = struct.unpack_from(">H", data, offset)[0]
                p.dest_port = struct.unpack_from(">H", data, offset + 2)[0]
                p.has_udp   = True
                offset      += 8

        p.payload_data   = data[offset:]
        p.payload_length = len(p.payload_data)
        return p

    @staticmethod
    def mac_to_string(mac_bytes: bytes) -> str:
        return ":".join(f"{b:02x}" for b in mac_bytes)

    @staticmethod
    def protocol_to_string(protocol: int) -> str:
        return {1: "ICMP", 6: "TCP", 17: "UDP"}.get(protocol, f"Unknown({protocol})")

    @staticmethod
    def tcp_flags_to_string(flags: int) -> str:
        parts = []
        if flags & TCPFlags.SYN: parts.append("SYN")
        if flags & TCPFlags.ACK: parts.append("ACK")
        if flags & TCPFlags.FIN: parts.append("FIN")
        if flags & TCPFlags.RST: parts.append("RST")
        if flags & TCPFlags.PSH: parts.append("PSH")
        if flags & TCPFlags.URG: parts.append("URG")
        return " ".join(parts) if parts else "none"
