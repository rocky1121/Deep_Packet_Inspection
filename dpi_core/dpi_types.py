"""
types_.py - Core data types for the DPI Engine
Equivalent to: include/types.h + src/types.cpp

Note: Named types_ (not types) to avoid shadowing Python's stdlib 'types' module.
"""

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Optional
import time


class AppType(IntEnum):
    UNKNOWN    = 0
    HTTP       = 1
    HTTPS      = 2
    DNS        = 3
    TLS        = 4
    QUIC       = 5
    GOOGLE     = 6
    FACEBOOK   = 7
    YOUTUBE    = 8
    TWITTER    = 9
    INSTAGRAM  = 10
    NETFLIX    = 11
    AMAZON     = 12
    MICROSOFT  = 13
    APPLE      = 14
    WHATSAPP   = 15
    TELEGRAM   = 16
    TIKTOK     = 17
    SPOTIFY    = 18
    ZOOM       = 19
    DISCORD    = 20
    GITHUB     = 21
    CLOUDFLARE = 22


APP_TYPE_NAMES = {
    AppType.UNKNOWN:    "Unknown",
    AppType.HTTP:       "HTTP",
    AppType.HTTPS:      "HTTPS",
    AppType.DNS:        "DNS",
    AppType.TLS:        "TLS",
    AppType.QUIC:       "QUIC",
    AppType.GOOGLE:     "Google",
    AppType.FACEBOOK:   "Facebook",
    AppType.YOUTUBE:    "YouTube",
    AppType.TWITTER:    "Twitter/X",
    AppType.INSTAGRAM:  "Instagram",
    AppType.NETFLIX:    "Netflix",
    AppType.AMAZON:     "Amazon",
    AppType.MICROSOFT:  "Microsoft",
    AppType.APPLE:      "Apple",
    AppType.WHATSAPP:   "WhatsApp",
    AppType.TELEGRAM:   "Telegram",
    AppType.TIKTOK:     "TikTok",
    AppType.SPOTIFY:    "Spotify",
    AppType.ZOOM:       "Zoom",
    AppType.DISCORD:    "Discord",
    AppType.GITHUB:     "GitHub",
    AppType.CLOUDFLARE: "Cloudflare",
}


def app_type_to_string(app: AppType) -> str:
    return APP_TYPE_NAMES.get(app, "Unknown")


def sni_to_app_type(sni: str) -> AppType:
    """Map a domain/SNI string to an AppType."""
    if not sni:
        return AppType.UNKNOWN
    s = sni.lower()

    if any(k in s for k in ["youtube", "ytimg", "youtu.be", "yt3.ggpht"]):
        return AppType.YOUTUBE
    if any(k in s for k in ["google", "gstatic", "googleapis", "ggpht", "gvt1"]):
        return AppType.GOOGLE
    if any(k in s for k in ["instagram", "cdninstagram"]):
        return AppType.INSTAGRAM
    if any(k in s for k in ["whatsapp", "wa.me"]):
        return AppType.WHATSAPP
    if any(k in s for k in ["facebook", "fbcdn", "fb.com", "fbsbx", "meta.com"]):
        return AppType.FACEBOOK
    if any(k in s for k in ["twitter", "twimg", "x.com", "t.co"]):
        return AppType.TWITTER
    if any(k in s for k in ["netflix", "nflxvideo", "nflximg"]):
        return AppType.NETFLIX
    if any(k in s for k in ["amazon", "amazonaws", "cloudfront", "aws"]):
        return AppType.AMAZON
    if any(k in s for k in ["microsoft", "msn.com", "office", "azure", "live.com", "outlook", "bing"]):
        return AppType.MICROSOFT
    if any(k in s for k in ["apple", "icloud", "mzstatic", "itunes"]):
        return AppType.APPLE
    if any(k in s for k in ["telegram", "t.me"]):
        return AppType.TELEGRAM
    if any(k in s for k in ["tiktok", "tiktokcdn", "musical.ly", "bytedance"]):
        return AppType.TIKTOK
    if any(k in s for k in ["spotify", "scdn.co"]):
        return AppType.SPOTIFY
    if "zoom" in s:
        return AppType.ZOOM
    if any(k in s for k in ["discord", "discordapp"]):
        return AppType.DISCORD
    if any(k in s for k in ["github", "githubusercontent"]):
        return AppType.GITHUB
    if any(k in s for k in ["cloudflare", "cf-"]):
        return AppType.CLOUDFLARE
    return AppType.HTTPS


class ConnectionState(IntEnum):
    NEW         = 0
    ESTABLISHED = 1
    CLASSIFIED  = 2
    BLOCKED     = 3
    CLOSED      = 4


class PacketAction(IntEnum):
    FORWARD  = 0
    DROP     = 1
    INSPECT  = 2
    LOG_ONLY = 3


class TCPFlags:
    FIN = 0x01
    SYN = 0x02
    RST = 0x04
    PSH = 0x08
    ACK = 0x10
    URG = 0x20


class Protocol:
    ICMP = 1
    TCP  = 6
    UDP  = 17


class EtherType:
    IPv4 = 0x0800
    IPv6 = 0x86DD
    ARP  = 0x0806


def ip_to_str(ip: int) -> str:
    return f"{ip & 0xFF}.{(ip >> 8) & 0xFF}.{(ip >> 16) & 0xFF}.{(ip >> 24) & 0xFF}"


class FiveTuple:
    __slots__ = ("src_ip", "dst_ip", "src_port", "dst_port", "protocol")

    def __init__(self, src_ip: int, dst_ip: int, src_port: int, dst_port: int, protocol: int):
        self.src_ip   = src_ip
        self.dst_ip   = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol

    def reverse(self) -> "FiveTuple":
        return FiveTuple(self.dst_ip, self.src_ip, self.dst_port, self.src_port, self.protocol)

    def __eq__(self, other) -> bool:
        return (self.src_ip == other.src_ip and self.dst_ip == other.dst_ip and
                self.src_port == other.src_port and self.dst_port == other.dst_port and
                self.protocol == other.protocol)

    def __hash__(self) -> int:
        return hash((self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol))

    def __repr__(self) -> str:
        proto = "TCP" if self.protocol == 6 else "UDP" if self.protocol == 17 else "?"
        return (f"{ip_to_str(self.src_ip)}:{self.src_port} -> "
                f"{ip_to_str(self.dst_ip)}:{self.dst_port} ({proto})")


@dataclass
class Connection:
    tuple:        "FiveTuple" = None
    state:        ConnectionState = ConnectionState.NEW
    app_type:     AppType = AppType.UNKNOWN
    sni:          str = ""
    packets_in:   int = 0
    packets_out:  int = 0
    bytes_in:     int = 0
    bytes_out:    int = 0
    first_seen:   float = field(default_factory=time.monotonic)
    last_seen:    float = field(default_factory=time.monotonic)
    action:       PacketAction = PacketAction.FORWARD
    syn_seen:     bool = False
    syn_ack_seen: bool = False
    fin_seen:     bool = False


@dataclass
class PacketJob:
    packet_id:        int = 0
    tuple:            "FiveTuple" = None
    data:             bytes = b""
    eth_offset:       int = 0
    ip_offset:        int = 0
    transport_offset: int = 0
    payload_offset:   int = 0
    payload_length:   int = 0
    tcp_flags:        int = 0
    ts_sec:           int = 0
    ts_usec:          int = 0
