"""
fast_path.py - Per-FP thread: DPI, classification, blocking decisions
Equivalent to: include/fast_path.h + src/fast_path.cpp
"""

import threading
import queue
import time
from typing import Optional, Callable
from dpi_types import (FiveTuple, Connection, ConnectionState, AppType,
                    PacketAction, PacketJob, TCPFlags, app_type_to_string, sni_to_app_type)
from connection_tracker import ConnectionTracker
from rule_manager import RuleManager
from sni_extractor import SNIExtractor, HTTPHostExtractor, DNSExtractor


PacketOutputCallback = Callable[[PacketJob, PacketAction], None]


class FastPathProcessor:
    """
    Single FP worker thread: receives packets, runs DPI, makes drop/forward decisions.
    Equivalent to class FastPathProcessor in fast_path.h.
    """

    def __init__(self, fp_id: int, rule_manager: RuleManager,
                 output_callback: PacketOutputCallback):
        self._fp_id           = fp_id
        self._rule_manager    = rule_manager
        self._output_callback = output_callback

        self._input_queue     = queue.Queue(maxsize=10_000)
        self._conn_tracker    = ConnectionTracker(fp_id)

        self._packets_processed = 0
        self._packets_forwarded = 0
        self._packets_dropped   = 0
        self._sni_extractions   = 0
        self._classification_hits = 0

        self._running = False
        self._thread: Optional[threading.Thread] = None

    # ------------------------------------------------------------------ #
    # Thread control
    # ------------------------------------------------------------------ #

    def start(self):
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._run, name=f"FP{self._fp_id}", daemon=True)
        self._thread.start()

    def stop(self):
        if not self._running:
            return
        self._running = False
        # Unblock the get()
        try:
            self._input_queue.put(None, timeout=0.1)
        except queue.Full:
            pass
        if self._thread:
            self._thread.join(timeout=3)

    # ------------------------------------------------------------------ #
    # Queue access (for LB to push)
    # ------------------------------------------------------------------ #

    @property
    def input_queue(self) -> queue.Queue:
        return self._input_queue

    @property
    def connection_tracker(self) -> ConnectionTracker:
        return self._conn_tracker

    def get_stats(self) -> dict:
        return {
            "packets_processed":   self._packets_processed,
            "packets_forwarded":   self._packets_forwarded,
            "packets_dropped":     self._packets_dropped,
            "connections_tracked": self._conn_tracker.get_active_count(),
            "sni_extractions":     self._sni_extractions,
            "classification_hits": self._classification_hits,
        }

    # ------------------------------------------------------------------ #
    # Main loop
    # ------------------------------------------------------------------ #

    def _run(self):
        last_cleanup = time.monotonic()
        while self._running:
            try:
                job: Optional[PacketJob] = self._input_queue.get(timeout=0.1)
            except queue.Empty:
                # Periodic connection cleanup
                if time.monotonic() - last_cleanup > 60:
                    self._conn_tracker.cleanup_stale(300)
                    last_cleanup = time.monotonic()
                continue

            if job is None:
                break

            self._packets_processed += 1
            action = self._process_packet(job)
            if self._output_callback:
                self._output_callback(job, action)
            if action == PacketAction.DROP:
                self._packets_dropped += 1
            else:
                self._packets_forwarded += 1

    # ------------------------------------------------------------------ #
    # Packet processing
    # ------------------------------------------------------------------ #

    def _process_packet(self, job: PacketJob) -> PacketAction:
        conn = self._conn_tracker.get_or_create(job.tuple)

        self._conn_tracker.update_connection(conn, len(job.data), is_outbound=True)

        if job.tuple.protocol == 6:
            self._update_tcp_state(conn, job.tcp_flags)

        if conn.state == ConnectionState.BLOCKED:
            return PacketAction.DROP

        if conn.state != ConnectionState.CLASSIFIED and job.payload_length > 0:
            self._inspect_payload(job, conn)

        return self._check_rules(job, conn)

    def _inspect_payload(self, job: PacketJob, conn: Connection):
        if job.payload_offset >= len(job.data) or job.payload_length == 0:
            return
        payload = job.data[job.payload_offset:]

        # TLS SNI (HTTPS)
        if self._try_extract_sni(job, conn, payload):
            return

        # HTTP Host
        if self._try_extract_http_host(job, conn, payload):
            return

        # DNS
        if job.tuple.dst_port == 53 or job.tuple.src_port == 53:
            domain = DNSExtractor.extract_query(payload)
            if domain:
                self._conn_tracker.classify_connection(conn, AppType.DNS, domain)
                return

        # Port-based fallback
        if job.tuple.dst_port == 443:
            self._conn_tracker.classify_connection(conn, AppType.HTTPS, "")
        elif job.tuple.dst_port == 80:
            self._conn_tracker.classify_connection(conn, AppType.HTTP, "")

    def _try_extract_sni(self, job: PacketJob, conn: Connection, payload: bytes) -> bool:
        if job.tuple.dst_port != 443 and job.payload_length < 50:
            return False
        sni = SNIExtractor.extract(payload)
        if sni:
            self._sni_extractions += 1
            app = sni_to_app_type(sni)
            self._conn_tracker.classify_connection(conn, app, sni)
            if app not in (AppType.UNKNOWN, AppType.HTTPS):
                self._classification_hits += 1
            return True
        return False

    def _try_extract_http_host(self, job: PacketJob, conn: Connection, payload: bytes) -> bool:
        if job.tuple.dst_port != 80:
            return False
        host = HTTPHostExtractor.extract(payload)
        if host:
            app = sni_to_app_type(host)
            self._conn_tracker.classify_connection(conn, app, host)
            if app not in (AppType.UNKNOWN, AppType.HTTP):
                self._classification_hits += 1
            return True
        return False

    def _check_rules(self, job: PacketJob, conn: Connection) -> PacketAction:
        if not self._rule_manager:
            return PacketAction.FORWARD

        # Use the original outbound src_ip for IP blocking (stored in conn.tuple).
        # For app/domain blocking, always use the connection's classified SNI/app
        # so it applies regardless of which packet direction triggers the check.
        # Using conn.tuple.src_ip ensures we always check the client IP, not the server.
        orig_src_ip = conn.tuple.src_ip

        reason = self._rule_manager.should_block(
            orig_src_ip, job.tuple.dst_port, conn.app_type, conn.sni)

        if reason:
            # Guard: only block and print once per connection.
            # Without this, a second packet in the same flow can reach here before
            # conn.state is observed as BLOCKED (e.g. two packets in the FP queue).
            if conn.state == ConnectionState.BLOCKED:
                return PacketAction.DROP
            print(f"[BLOCKED] {reason.type} {reason.detail}")
            self._conn_tracker.block_connection(conn)
            return PacketAction.DROP
        return PacketAction.FORWARD

    def _update_tcp_state(self, conn: Connection, tcp_flags: int):
        if tcp_flags & TCPFlags.SYN:
            if tcp_flags & TCPFlags.ACK:
                conn.syn_ack_seen = True
            else:
                conn.syn_seen = True
        if conn.syn_seen and conn.syn_ack_seen and (tcp_flags & TCPFlags.ACK):
            if conn.state == ConnectionState.NEW:
                conn.state = ConnectionState.ESTABLISHED
        if tcp_flags & TCPFlags.FIN:
            conn.fin_seen = True
        if tcp_flags & TCPFlags.RST:
            conn.state = ConnectionState.CLOSED
        if conn.fin_seen and (tcp_flags & TCPFlags.ACK):
            conn.state = ConnectionState.CLOSED


# ============================================================================
# FP Manager
# ============================================================================

class FPManager:
    """Creates and manages a pool of FastPathProcessor threads."""

    def __init__(self, num_fps: int, rule_manager: RuleManager,
                 output_callback: PacketOutputCallback):
        self._fps = [FastPathProcessor(i, rule_manager, output_callback)
                     for i in range(num_fps)]

    @property
    def fps(self):
        return self._fps

    def start_all(self):
        for fp in self._fps:
            fp.start()

    def stop_all(self):
        for fp in self._fps:
            fp.stop()

    def get_fp(self, idx: int) -> FastPathProcessor:
        return self._fps[idx]

    def get_fp_queues(self):
        return [fp.input_queue for fp in self._fps]

    def get_aggregated_stats(self) -> dict:
        totals = {"total_processed": 0, "total_forwarded": 0,
                  "total_dropped": 0, "total_connections": 0}
        for fp in self._fps:
            s = fp.get_stats()
            totals["total_processed"]   += s["packets_processed"]
            totals["total_forwarded"]   += s["packets_forwarded"]
            totals["total_dropped"]     += s["packets_dropped"]
            totals["total_connections"] += s["connections_tracked"]
        return totals

    def generate_classification_report(self) -> str:
        app_counts: dict = {}
        domain_counts: dict = {}
        total_classified = total_unknown = 0

        for fp in self._fps:
            for conn in fp.connection_tracker.get_all_connections():
                app_counts[conn.app_type] = app_counts.get(conn.app_type, 0) + 1
                if conn.app_type == AppType.UNKNOWN:
                    total_unknown += 1
                else:
                    total_classified += 1
                if conn.sni:
                    domain_counts[conn.sni] = domain_counts.get(conn.sni, 0) + 1

        total = total_classified + total_unknown or 1
        lines = []
        lines.append("\n╔══════════════════════════════════════════════════════════════╗")
        lines.append("║                 APPLICATION CLASSIFICATION REPORT             ║")
        lines.append("╠══════════════════════════════════════════════════════════════╣")
        lines.append(f"║ Total Connections:    {total:>10}                           ║")
        lines.append(f"║ Classified:           {total_classified:>10} ({100*total_classified/total:5.1f}%)                  ║")
        lines.append(f"║ Unidentified:         {total_unknown:>10} ({100*total_unknown/total:5.1f}%)                  ║")
        lines.append("╠══════════════════════════════════════════════════════════════╣")
        lines.append("║                    APPLICATION DISTRIBUTION                   ║")
        lines.append("╠══════════════════════════════════════════════════════════════╣")

        for app, count in sorted(app_counts.items(), key=lambda x: -x[1]):
            pct = 100.0 * count / total
            bar = "#" * int(pct / 5)
            lines.append(f"║ {app_type_to_string(app):<15}{count:>8} {pct:5.1f}% {bar:<20}   ║")

        lines.append("╚══════════════════════════════════════════════════════════════╝")
        return "\n".join(lines)
