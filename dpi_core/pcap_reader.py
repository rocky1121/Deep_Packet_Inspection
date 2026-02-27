"""
pcap_reader.py - Read Wireshark .pcap files
Equivalent to: include/pcap_reader.h + src/pcap_reader.cpp
"""

import struct
from dataclasses import dataclass, field
from typing import Optional, Iterator, Tuple

PCAP_MAGIC_NATIVE  = 0xa1b2c3d4
PCAP_MAGIC_SWAPPED = 0xd4c3b2a1

GLOBAL_HEADER_FMT = "<IHHiIII"   # little-endian
GLOBAL_HEADER_SZ  = struct.calcsize(GLOBAL_HEADER_FMT)

PACKET_HEADER_SZ = 16  # always 16 bytes


@dataclass
class PcapGlobalHeader:
    magic_number:  int = 0
    version_major: int = 0
    version_minor: int = 0
    thiszone:      int = 0
    sigfigs:       int = 0
    snaplen:       int = 0
    network:       int = 0

    def to_bytes(self) -> bytes:
        return struct.pack("<IHHiIII",
                           self.magic_number,
                           self.version_major,
                           self.version_minor,
                           self.thiszone,
                           self.sigfigs,
                           self.snaplen,
                           self.network)


@dataclass
class PcapPacketHeader:
    ts_sec:   int = 0
    ts_usec:  int = 0
    incl_len: int = 0
    orig_len: int = 0

    def to_bytes(self) -> bytes:
        return struct.pack("<IIII", self.ts_sec, self.ts_usec, self.incl_len, self.orig_len)


@dataclass
class RawPacket:
    header: PcapPacketHeader = field(default_factory=PcapPacketHeader)
    data:   bytes = b""


class PcapReader:
    """Reads .pcap files packet by packet. Equivalent to class PcapReader."""

    def __init__(self):
        self._file = None
        self.global_header: Optional[PcapGlobalHeader] = None
        self._swap = False

    def open(self, filename: str) -> bool:
        try:
            self._file = open(filename, "rb")
        except OSError as e:
            print(f"Error: Could not open file: {filename} ({e})")
            return False

        raw = self._file.read(GLOBAL_HEADER_SZ)
        if len(raw) < GLOBAL_HEADER_SZ:
            print("Error: Could not read PCAP global header")
            self.close()
            return False

        magic = struct.unpack_from("<I", raw)[0]
        if magic == PCAP_MAGIC_NATIVE:
            self._swap = False
        elif magic == PCAP_MAGIC_SWAPPED:
            self._swap = True
        else:
            print(f"Error: Invalid PCAP magic number: 0x{magic:08X}")
            self.close()
            return False

        bo = ">" if self._swap else "<"
        vals = struct.unpack(bo + "IHHiIII", raw)
        self.global_header = PcapGlobalHeader(*vals)

        link_type_str = " (Ethernet)" if self.global_header.network == 1 else ""
        pass  # file opened successfully
        return True

    def close(self):
        if self._file:
            self._file.close()
            self._file = None

    def read_next_packet(self) -> Optional[RawPacket]:
        if not self._file:
            return None
        raw_hdr = self._file.read(PACKET_HEADER_SZ)
        if len(raw_hdr) < PACKET_HEADER_SZ:
            return None
        bo = ">" if self._swap else "<"
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(bo + "IIII", raw_hdr)
        if incl_len > 65535:
            print(f"Error: Invalid packet length: {incl_len}")
            return None
        data = self._file.read(incl_len)
        if len(data) < incl_len:
            print("Error: Could not read packet data")
            return None
        hdr = PcapPacketHeader(ts_sec=ts_sec, ts_usec=ts_usec, incl_len=incl_len, orig_len=orig_len)
        return RawPacket(header=hdr, data=data)

    def packets(self) -> Iterator[RawPacket]:
        """Generator that yields all packets."""
        while True:
            pkt = self.read_next_packet()
            if pkt is None:
                break
            yield pkt

    def is_open(self) -> bool:
        return self._file is not None


class PcapWriter:
    """Write a valid PCAP file. Equivalent to the C++ output writing logic."""

    def __init__(self, filename: str, global_header: PcapGlobalHeader):
        self._fh = open(filename, "wb")
        self._fh.write(global_header.to_bytes())

    def write_packet(self, raw: "RawPacket"):
        hdr = struct.pack("<IIII",
                          raw.header.ts_sec, raw.header.ts_usec,
                          len(raw.data), len(raw.data))
        self._fh.write(hdr)
        self._fh.write(raw.data)

    def write_raw(self, ts_sec: int, ts_usec: int, data: bytes):
        hdr = struct.pack("<IIII", ts_sec, ts_usec, len(data), len(data))
        self._fh.write(hdr)
        self._fh.write(data)

    def close(self):
        if self._fh:
            self._fh.close()
            self._fh = None

    def __enter__(self): return self
    def __exit__(self, *_): self.close()
