"""
sni_extractor.py - Extract domain names from TLS, HTTP, and DNS payloads
Equivalent to: include/sni_extractor.h + src/sni_extractor.cpp
"""

import struct
from typing import Optional


class SNIExtractor:
    """Extracts Server Name Indication from TLS Client Hello packets."""

    CONTENT_TYPE_HANDSHAKE = 0x16
    HANDSHAKE_CLIENT_HELLO = 0x01
    EXTENSION_SNI          = 0x0000
    SNI_TYPE_HOSTNAME      = 0x00

    @staticmethod
    def is_tls_client_hello(payload: bytes) -> bool:
        if len(payload) < 9:
            return False
        if payload[0] != SNIExtractor.CONTENT_TYPE_HANDSHAKE:
            return False
        version = struct.unpack_from(">H", payload, 1)[0]
        if not (0x0300 <= version <= 0x0304):
            return False
        record_length = struct.unpack_from(">H", payload, 3)[0]
        if record_length > len(payload) - 5:
            return False
        if payload[5] != SNIExtractor.HANDSHAKE_CLIENT_HELLO:
            return False
        return True

    @staticmethod
    def extract(payload: bytes) -> Optional[str]:
        """
        Extract SNI hostname from TLS Client Hello.
        Equivalent to SNIExtractor::extract() in sni_extractor.cpp
        """
        if not SNIExtractor.is_tls_client_hello(payload):
            return None

        try:
            offset = 5  # skip TLS record header
            # Handshake header: type(1) + length(3)
            offset += 4
            # Client Hello: version(2) + random(32)
            offset += 2 + 32

            # Session ID
            if offset >= len(payload):
                return None
            session_id_len = payload[offset]
            offset += 1 + session_id_len

            # Cipher suites
            if offset + 2 > len(payload):
                return None
            cipher_len = struct.unpack_from(">H", payload, offset)[0]
            offset += 2 + cipher_len

            # Compression methods
            if offset >= len(payload):
                return None
            comp_len = payload[offset]
            offset += 1 + comp_len

            # Extensions length
            if offset + 2 > len(payload):
                return None
            ext_total = struct.unpack_from(">H", payload, offset)[0]
            offset += 2
            ext_end = min(offset + ext_total, len(payload))

            # Walk extensions
            while offset + 4 <= ext_end:
                ext_type = struct.unpack_from(">H", payload, offset)[0]
                ext_len  = struct.unpack_from(">H", payload, offset + 2)[0]
                offset += 4
                if offset + ext_len > ext_end:
                    break
                if ext_type == SNIExtractor.EXTENSION_SNI and ext_len >= 5:
                    # sni_list_len(2) + sni_type(1) + sni_len(2) + sni_value
                    sni_type = payload[offset + 2]
                    if sni_type != SNIExtractor.SNI_TYPE_HOSTNAME:
                        break
                    sni_len = struct.unpack_from(">H", payload, offset + 3)[0]
                    if sni_len > ext_len - 5:
                        break
                    return payload[offset + 5: offset + 5 + sni_len].decode("ascii", errors="replace")
                offset += ext_len
        except (struct.error, IndexError):
            pass
        return None


class HTTPHostExtractor:
    """Extracts Host header from HTTP/1.x requests."""

    @staticmethod
    def is_http_request(payload: bytes) -> bool:
        if len(payload) < 4:
            return False
        methods = [b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"PATC", b"OPTI"]
        return any(payload[:4] == m for m in methods)

    @staticmethod
    def extract(payload: bytes) -> Optional[str]:
        """
        Extract the Host: header from an HTTP request.
        Equivalent to HTTPHostExtractor::extract() in sni_extractor.cpp
        """
        if not HTTPHostExtractor.is_http_request(payload):
            return None
        try:
            text = payload.decode("latin-1")
        except Exception:
            return None
        lower = text.lower()
        idx = lower.find("host:")
        if idx == -1:
            return None
        start = idx + 5
        while start < len(text) and text[start] in (" ", "\t"):
            start += 1
        end = start
        while end < len(text) and text[end] not in ("\r", "\n"):
            end += 1
        host = text[start:end].strip()
        # Strip port
        if ":" in host:
            host = host.rsplit(":", 1)[0]
        return host if host else None


class DNSExtractor:
    """Extracts queried domain name from DNS query packets."""

    @staticmethod
    def is_dns_query(payload: bytes) -> bool:
        if len(payload) < 12:
            return False
        flags   = payload[2]
        qdcount = struct.unpack_from(">H", payload, 4)[0]
        return (flags & 0x80) == 0 and qdcount > 0

    @staticmethod
    def extract_query(payload: bytes) -> Optional[str]:
        """
        Extract queried domain from DNS packet.
        Equivalent to DNSExtractor::extractQuery() in sni_extractor.cpp
        """
        if not DNSExtractor.is_dns_query(payload):
            return None
        try:
            offset = 12  # skip DNS header
            labels = []
            while offset < len(payload):
                llen = payload[offset]
                if llen == 0:
                    break
                if llen > 63:
                    break
                offset += 1
                if offset + llen > len(payload):
                    break
                labels.append(payload[offset: offset + llen].decode("ascii", errors="replace"))
                offset += llen
            return ".".join(labels) if labels else None
        except Exception:
            return None
