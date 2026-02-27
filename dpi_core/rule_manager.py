"""
rule_manager.py - Manage blocking rules (IP, app, domain, port)
Equivalent to: include/rule_manager.h + src/rule_manager.cpp
"""

import threading
from typing import Optional, List, Set
from dpi_types import AppType, app_type_to_string


class BlockReason:
    IP     = "IP"
    APP    = "APP"
    DOMAIN = "DOMAIN"
    PORT   = "PORT"

    def __init__(self, kind: str, detail: str):
        self.type   = kind
        self.detail = detail

    def __repr__(self):
        return f"BlockReason({self.type}: {self.detail})"


class RuleManager:
    """
    Thread-safe rule manager for IP/app/domain/port blocking.
    Equivalent to class RuleManager in rule_manager.h.
    """

    def __init__(self):
        self._ip_lock     = threading.RLock()
        self._app_lock    = threading.RLock()
        self._domain_lock = threading.RLock()
        self._port_lock   = threading.RLock()

        self._blocked_ips:     Set[int] = set()
        self._blocked_apps:    Set[AppType] = set()
        self._blocked_domains: Set[str] = set()
        self._domain_patterns: List[str] = []
        self._blocked_ports:   Set[int] = set()

    # ------------------------------------------------------------------ #
    # IP rules
    # ------------------------------------------------------------------ #

    def block_ip(self, ip):
        addr = self._parse_ip(ip) if isinstance(ip, str) else ip
        with self._ip_lock:
            self._blocked_ips.add(addr)
        print(f"[Rules] Blocked IP: {self._ip_to_string(addr)}")

    def unblock_ip(self, ip):
        addr = self._parse_ip(ip) if isinstance(ip, str) else ip
        with self._ip_lock:
            self._blocked_ips.discard(addr)

    def is_ip_blocked(self, ip: int) -> bool:
        with self._ip_lock:
            return ip in self._blocked_ips

    def get_blocked_ips(self) -> List[str]:
        with self._ip_lock:
            return [self._ip_to_string(ip) for ip in self._blocked_ips]

    # ------------------------------------------------------------------ #
    # App rules
    # ------------------------------------------------------------------ #

    def block_app(self, app: AppType):
        with self._app_lock:
            self._blocked_apps.add(app)
        print(f"[Rules] Blocked app: {app_type_to_string(app)}")

    def unblock_app(self, app: AppType):
        with self._app_lock:
            self._blocked_apps.discard(app)

    def is_app_blocked(self, app: AppType) -> bool:
        with self._app_lock:
            return app in self._blocked_apps

    # ------------------------------------------------------------------ #
    # Domain rules
    # ------------------------------------------------------------------ #

    def block_domain(self, domain: str):
        with self._domain_lock:
            if "*" in domain:
                self._domain_patterns.append(domain)
            else:
                self._blocked_domains.add(domain)
        print(f"[Rules] Blocked domain: {domain}")

    def unblock_domain(self, domain: str):
        with self._domain_lock:
            self._blocked_domains.discard(domain)
            if domain in self._domain_patterns:
                self._domain_patterns.remove(domain)

    def is_domain_blocked(self, domain: str) -> bool:
        d = domain.lower()
        with self._domain_lock:
            # Exact match
            if d in self._blocked_domains:
                return True
            # Substring match — mirrors C++ sni.find(dom) != npos
            for blocked in self._blocked_domains:
                if blocked in d:
                    return True
            # Wildcard pattern match
            for pattern in self._domain_patterns:
                if self._domain_matches_pattern(d, pattern.lower()):
                    return True
        return False

    @staticmethod
    def _domain_matches_pattern(domain: str, pattern: str) -> bool:
        if pattern.startswith("*."):
            suffix = pattern[1:]   # ".example.com"
            return domain.endswith(suffix) or domain == pattern[2:]
        return False

    # ------------------------------------------------------------------ #
    # Port rules
    # ------------------------------------------------------------------ #

    def block_port(self, port: int):
        with self._port_lock:
            self._blocked_ports.add(port)
        print(f"[Rules] Blocked port: {port}")

    def unblock_port(self, port: int):
        with self._port_lock:
            self._blocked_ports.discard(port)

    def is_port_blocked(self, port: int) -> bool:
        with self._port_lock:
            return port in self._blocked_ports

    # ------------------------------------------------------------------ #
    # Combined check
    # ------------------------------------------------------------------ #

    def should_block(self, src_ip: int, dst_port: int,
                     app: AppType, domain: str) -> Optional[BlockReason]:
        """
        Check all rules. Returns BlockReason if blocked, else None.
        Equivalent to RuleManager::shouldBlock() in rule_manager.cpp
        """
        if self.is_ip_blocked(src_ip):
            return BlockReason(BlockReason.IP, self._ip_to_string(src_ip))
        if self.is_port_blocked(dst_port):
            return BlockReason(BlockReason.PORT, str(dst_port))
        if self.is_app_blocked(app):
            return BlockReason(BlockReason.APP, app_type_to_string(app))
        if domain and self.is_domain_blocked(domain):
            return BlockReason(BlockReason.DOMAIN, domain)
        return None

    # ------------------------------------------------------------------ #
    # Persistence
    # ------------------------------------------------------------------ #

    def save_rules(self, filename: str) -> bool:
        try:
            with open(filename, "w") as f:
                f.write("[BLOCKED_IPS]\n")
                for ip in self.get_blocked_ips():
                    f.write(ip + "\n")
                f.write("\n[BLOCKED_APPS]\n")
                with self._app_lock:
                    for app in self._blocked_apps:
                        f.write(app_type_to_string(app) + "\n")
                f.write("\n[BLOCKED_DOMAINS]\n")
                with self._domain_lock:
                    for d in list(self._blocked_domains) + self._domain_patterns:
                        f.write(d + "\n")
                f.write("\n[BLOCKED_PORTS]\n")
                with self._port_lock:
                    for p in self._blocked_ports:
                        f.write(str(p) + "\n")
            print(f"[RuleManager] Rules saved to: {filename}")
            return True
        except OSError as e:
            print(f"[RuleManager] Could not save rules: {e}")
            return False

    def load_rules(self, filename: str) -> bool:
        try:
            with open(filename) as f:
                section = ""
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    if line.startswith("["):
                        section = line
                        continue
                    if section == "[BLOCKED_IPS]":
                        self.block_ip(line)
                    elif section == "[BLOCKED_APPS]":
                        for app in AppType:
                            if app_type_to_string(app) == line:
                                self.block_app(app)
                                break
                    elif section == "[BLOCKED_DOMAINS]":
                        self.block_domain(line)
                    elif section == "[BLOCKED_PORTS]":
                        self.block_port(int(line))
            print(f"[RuleManager] Rules loaded from: {filename}")
            return True
        except OSError as e:
            print(f"[RuleManager] Could not load rules: {e}")
            return False

    def clear_all(self):
        with self._ip_lock:     self._blocked_ips.clear()
        with self._app_lock:    self._blocked_apps.clear()
        with self._domain_lock: self._blocked_domains.clear(); self._domain_patterns.clear()
        with self._port_lock:   self._blocked_ports.clear()
        print("[RuleManager] All rules cleared")

    def get_stats(self) -> dict:
        return {
            "blocked_ips":     len(self._blocked_ips),
            "blocked_apps":    len(self._blocked_apps),
            "blocked_domains": len(self._blocked_domains) + len(self._domain_patterns),
            "blocked_ports":   len(self._blocked_ports),
        }

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #

    @staticmethod
    def _parse_ip(ip_str: str) -> int:
        parts  = ip_str.split(".")
        result = 0
        for i, part in enumerate(parts):
            result |= int(part) << (i * 8)
        return result

    @staticmethod
    def _ip_to_string(ip: int) -> str:
        return f"{ip & 0xFF}.{(ip >> 8) & 0xFF}.{(ip >> 16) & 0xFF}.{(ip >> 24) & 0xFF}"

    def block_app_by_name(self, name: str):
        """Block an app by its string name (case-insensitive). Convenience wrapper."""
        for a in AppType:
            if app_type_to_string(a).lower() == name.lower():
                self.block_app(a)
                return
        print(f"[Rules] Warning: unknown app name '{name}'")

    def is_blocked(self, src_ip: int, app: AppType, sni: str) -> bool:
        """Unified blocked check for IP, app, and domain."""
        if self.is_ip_blocked(src_ip):
            return True
        if self.is_app_blocked(app):
            return True
        if sni and self.is_domain_blocked(sni):
            return True
        return False

    def get_stats(self) -> dict:
        return {
            "blocked_ips":     len(self._blocked_ips),
            "blocked_apps":    len(self._blocked_apps),
            "blocked_domains": len(self._domain_patterns),
            "blocked_ports":   len(self._blocked_ports),
        }
