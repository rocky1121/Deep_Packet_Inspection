"""
connection_tracker.py - Per-flow connection state table
Equivalent to: include/connection_tracker.h + src/connection_tracker.cpp
"""

import time
import threading
from typing import Optional, Dict, List, Callable
from dpi_types import FiveTuple, Connection, ConnectionState, AppType, PacketAction, app_type_to_string


class ConnectionTracker:
    """
    Per-FP connection state table (no lock needed — only one FP thread writes).
    Equivalent to class ConnectionTracker in connection_tracker.h.
    """

    def __init__(self, fp_id: int, max_connections: int = 100_000):
        self._fp_id           = fp_id
        self._max_connections = max_connections
        self._connections:     Dict[FiveTuple, Connection] = {}
        self._total_seen      = 0
        self._classified_count = 0
        self._blocked_count   = 0

    def get_or_create(self, tup: FiveTuple) -> Connection:
        conn = self._connections.get(tup)
        if conn:
            return conn
        # Check reverse tuple
        conn = self._connections.get(tup.reverse())
        if conn:
            return conn
        if len(self._connections) >= self._max_connections:
            self._evict_oldest()
        conn = Connection(tuple=tup, first_seen=time.monotonic(), last_seen=time.monotonic())
        self._connections[tup] = conn
        self._total_seen += 1
        return conn

    def get_connection(self, tup: FiveTuple) -> Optional[Connection]:
        return self._connections.get(tup) or self._connections.get(tup.reverse())

    def update_connection(self, conn: Connection, packet_size: int, is_outbound: bool):
        conn.last_seen = time.monotonic()
        if is_outbound:
            conn.packets_out += 1
            conn.bytes_out   += packet_size
        else:
            conn.packets_in  += 1
            conn.bytes_in    += packet_size

    def classify_connection(self, conn: Connection, app: AppType, sni: str):
        if conn.state != ConnectionState.CLASSIFIED:
            conn.app_type = app
            conn.sni      = sni
            conn.state    = ConnectionState.CLASSIFIED
            self._classified_count += 1

    def block_connection(self, conn: Connection):
        conn.state  = ConnectionState.BLOCKED
        conn.action = PacketAction.DROP
        self._blocked_count += 1

    def close_connection(self, tup: FiveTuple):
        conn = self._connections.get(tup)
        if conn:
            conn.state = ConnectionState.CLOSED

    def cleanup_stale(self, timeout_seconds: float = 300.0) -> int:
        now = time.monotonic()
        stale = [k for k, v in self._connections.items()
                 if (now - v.last_seen) > timeout_seconds
                 or v.state == ConnectionState.CLOSED]
        for k in stale:
            del self._connections[k]
        return len(stale)

    def get_all_connections(self) -> List[Connection]:
        return list(self._connections.values())

    def get_active_count(self) -> int:
        return len(self._connections)

    def get_stats(self) -> dict:
        return {
            "active_connections":      len(self._connections),
            "total_connections_seen":  self._total_seen,
            "classified_connections":  self._classified_count,
            "blocked_connections":     self._blocked_count,
        }

    def clear(self):
        self._connections.clear()

    def for_each(self, callback: Callable[[Connection], None]):
        for conn in self._connections.values():
            callback(conn)

    def _evict_oldest(self):
        if not self._connections:
            return
        oldest_key = min(self._connections, key=lambda k: self._connections[k].last_seen)
        del self._connections[oldest_key]


class GlobalConnectionTable:
    """Aggregates stats from all FP trackers. Equivalent to class GlobalConnectionTable."""

    def __init__(self, num_fps: int):
        self._trackers: List[Optional[ConnectionTracker]] = [None] * num_fps
        self._lock = threading.RLock()

    def register_tracker(self, fp_id: int, tracker: ConnectionTracker):
        with self._lock:
            if fp_id < len(self._trackers):
                self._trackers[fp_id] = tracker

    def get_global_stats(self) -> dict:
        total_active = 0
        total_seen   = 0
        app_dist: Dict[AppType, int] = {}
        domain_counts: Dict[str, int] = {}

        with self._lock:
            trackers = list(self._trackers)

        for t in trackers:
            if not t:
                continue
            s = t.get_stats()
            total_active += s["active_connections"]
            total_seen   += s["total_connections_seen"]
            for conn in t.get_all_connections():
                app_dist[conn.app_type] = app_dist.get(conn.app_type, 0) + 1
                if conn.sni:
                    domain_counts[conn.sni] = domain_counts.get(conn.sni, 0) + 1

        top_domains = sorted(domain_counts.items(), key=lambda x: -x[1])[:20]
        return {
            "total_active_connections": total_active,
            "total_connections_seen":   total_seen,
            "app_distribution":         app_dist,
            "top_domains":              top_domains,
        }

    def generate_report(self) -> str:
        stats = self.get_global_stats()
        lines = []
        lines.append("\n╔══════════════════════════════════════════════════════════════╗")
        lines.append("║               CONNECTION STATISTICS REPORT                    ║")
        lines.append("╠══════════════════════════════════════════════════════════════╣")
        lines.append(f"║ Active Connections:     {stats['total_active_connections']:>10}                          ║")
        lines.append(f"║ Total Connections Seen: {stats['total_connections_seen']:>10}                          ║")
        lines.append("╠══════════════════════════════════════════════════════════════╣")
        lines.append("║                    APPLICATION BREAKDOWN                      ║")
        lines.append("╠══════════════════════════════════════════════════════════════╣")

        total = sum(stats["app_distribution"].values()) or 1
        sorted_apps = sorted(stats["app_distribution"].items(), key=lambda x: -x[1])
        for app, count in sorted_apps:
            pct = 100.0 * count / total
            lines.append(f"║ {app_type_to_string(app):<20}{count:>10} ({pct:5.1f}%)           ║")

        if stats["top_domains"]:
            lines.append("╠══════════════════════════════════════════════════════════════╣")
            lines.append("║                      TOP DOMAINS                             ║")
            lines.append("╠══════════════════════════════════════════════════════════════╣")
            for domain, count in stats["top_domains"]:
                d = domain[:35] + "..." if len(domain) > 35 else domain
                lines.append(f"║ {d:<40}{count:>10}           ║")

        lines.append("╚══════════════════════════════════════════════════════════════╝")
        return "\n".join(lines)
