"""
dpi_engine.py - Main DPI orchestrator (multi-threaded version)
Equivalent to: include/dpi_engine.h + src/dpi_engine.cpp  (and dpi_mt.cpp)
"""

import struct
import threading
import queue
import time
from dataclasses import dataclass
from typing import Optional

from pcap_reader import PcapReader, PcapGlobalHeader, PcapPacketHeader
from packet_parser import PacketParser
from dpi_types import (FiveTuple, PacketJob, PacketAction, AppType,
                    Protocol, app_type_to_string, ip_to_str)
from rule_manager import RuleManager
from fast_path import FPManager
from load_balancer import LBManager
from connection_tracker import GlobalConnectionTable


@dataclass
class DPIConfig:
    """Configuration for the DPI engine. Equivalent to DPIEngine::Config."""
    num_load_balancers: int  = 2
    fps_per_lb:         int  = 2
    queue_size:         int  = 10_000
    rules_file:         str  = ""
    verbose:            bool = False


class DPIEngine:
    """
    Full multi-threaded DPI engine.
    Architecture: Reader → LBs → FPs → Output writer
    Equivalent to class DPIEngine in dpi_engine.h / dpi_mt.cpp
    """

    def __init__(self, config: DPIConfig = None):
        self._config = config or DPIConfig()
        cfg = self._config

        total_fps = cfg.num_load_balancers * cfg.fps_per_lb
        print("\n╔══════════════════════════════════════════════════════════════╗")
        print("║              DPI ENGINE v2.0 (Multi-threaded)                 ║")
        print("╠══════════════════════════════════════════════════════════════╣")
        print(f"║ Load Balancers: {cfg.num_load_balancers:<2}   FPs per LB: {cfg.fps_per_lb:<2}   Total FPs: {total_fps:<2}             ║")
        print("╚══════════════════════════════════════════════════════════════╝\n")

        # Stats
        self._total_packets    = 0
        self._total_bytes      = 0
        self._tcp_packets      = 0
        self._udp_packets      = 0
        self._forwarded        = 0
        self._dropped          = 0
        self._stats_lock       = threading.Lock()

        # Shared components
        self._rule_manager     = RuleManager()
        self._output_queue:    queue.Queue = queue.Queue(maxsize=cfg.queue_size)
        self._output_file      = None
        self._output_lock      = threading.Lock()
        self._output_running   = False
        self._output_thread:   Optional[threading.Thread] = None

        # Create FP and LB managers
        def output_cb(job: PacketJob, action: PacketAction):
            self._handle_output(job, action)

        self._fp_manager = FPManager(total_fps, self._rule_manager, output_cb)
        self._lb_manager = LBManager(cfg.num_load_balancers, cfg.fps_per_lb,
                                     self._fp_manager.get_fp_queues())
        self._global_conn_table = GlobalConnectionTable(total_fps)
        for i in range(total_fps):
            self._global_conn_table.register_tracker(i, self._fp_manager.get_fp(i).connection_tracker)

    # ------------------------------------------------------------------ #
    # Rule management API (mirrors C++ public API)
    # ------------------------------------------------------------------ #

    def block_ip(self, ip: str):
        self._rule_manager.block_ip(ip)

    def unblock_ip(self, ip: str):
        self._rule_manager.unblock_ip(ip)

    def block_app(self, app):
        if isinstance(app, str):
            for a in AppType:
                if app_type_to_string(a) == app:
                    self._rule_manager.block_app(a)
                    return
            print(f"[DPIEngine] Unknown app: {app}")
        else:
            self._rule_manager.block_app(app)

    def unblock_app(self, app):
        if isinstance(app, str):
            for a in AppType:
                if app_type_to_string(a) == app:
                    self._rule_manager.unblock_app(a)
                    return
        else:
            self._rule_manager.unblock_app(app)

    def block_domain(self, domain: str):
        self._rule_manager.block_domain(domain)

    def unblock_domain(self, domain: str):
        self._rule_manager.unblock_domain(domain)

    def load_rules(self, filename: str) -> bool:
        return self._rule_manager.load_rules(filename)

    def save_rules(self, filename: str) -> bool:
        return self._rule_manager.save_rules(filename)

    # ------------------------------------------------------------------ #
    # Main processing entry point
    # ------------------------------------------------------------------ #

    def process_file(self, input_file: str, output_file: str) -> bool:
        self._output_path = output_file

        # Open input
        reader = PcapReader()
        if not reader.open(input_file):
            return False

        # Open output in binary mode
        try:
            self._output_file = open(output_file, "wb")
        except OSError as e:
            print(f"[DPIEngine] Error: Cannot open output file: {e}")
            reader.close()
            return False

        # Write PCAP global header to output
        self._write_output_header(reader.global_header)

        # Start output writer thread
        self._output_running = True
        self._output_thread = threading.Thread(target=self._output_thread_func,
                                                name="OutputWriter", daemon=True)
        self._output_thread.start()

        # Start FP and LB threads
        self._fp_manager.start_all()
        self._lb_manager.start_all()

        # Read and dispatch all packets (this blocks until EOF)
        self._reader_thread_func(reader)

        # Drain queues
        time.sleep(0.5)

        # Stop LBs first, then FPs
        self._lb_manager.stop_all()
        self._fp_manager.stop_all()

        # Stop output writer
        self._output_running = False
        try:
            self._output_queue.put(None, timeout=0.5)
        except queue.Full:
            pass
        if self._output_thread:
            self._output_thread.join(timeout=5)

        reader.close()
        if self._output_file:
            self._output_file.close()

        # Final report
        print(self.generate_report())
        return True

    # ------------------------------------------------------------------ #
    # Internal threads
    # ------------------------------------------------------------------ #

    def _reader_thread_func(self, reader: PcapReader):
        packet_id = 0
        print("[Reader] Processing packets...")
        for raw in reader.packets():
            parsed = PacketParser.parse(raw)
            if not parsed:
                continue
            if not parsed.has_ip or (not parsed.has_tcp and not parsed.has_udp):
                continue

            job = self._create_packet_job(raw, parsed, packet_id)
            packet_id += 1

            with self._stats_lock:
                self._total_packets += 1
                self._total_bytes   += len(raw.data)
                if parsed.has_tcp:
                    self._tcp_packets += 1
                elif parsed.has_udp:
                    self._udp_packets += 1

            lb = self._lb_manager.get_lb_for_packet(job.tuple)
            try:
                lb.input_queue.put(job, timeout=0.5)
            except queue.Full:
                pass

        print(f"[Reader] Done reading {packet_id} packets")

    def _output_thread_func(self):
        while self._output_running or not self._output_queue.empty():
            try:
                item = self._output_queue.get(timeout=0.1)
            except queue.Empty:
                continue
            if item is None:
                break
            self._write_output_packet(item)

    def _handle_output(self, job: PacketJob, action: PacketAction):
        if action == PacketAction.DROP:
            with self._stats_lock:
                self._dropped += 1
            return
        with self._stats_lock:
            self._forwarded += 1
        try:
            self._output_queue.put_nowait(job)
        except queue.Full:
            pass

    def _write_output_header(self, header: PcapGlobalHeader):
        with self._output_lock:
            if self._output_file:
                self._output_file.write(header.to_bytes())

    def _write_output_packet(self, job: PacketJob):
        with self._output_lock:
            if not self._output_file:
                return
            pkt_hdr = PcapPacketHeader(ts_sec=job.ts_sec, ts_usec=job.ts_usec,
                                        incl_len=len(job.data), orig_len=len(job.data))
            self._output_file.write(pkt_hdr.to_bytes())
            self._output_file.write(job.data)

    # ------------------------------------------------------------------ #
    # Packet job construction
    # ------------------------------------------------------------------ #

    @staticmethod
    def _create_packet_job(raw, parsed, packet_id: int) -> PacketJob:
        job            = PacketJob()
        job.packet_id  = packet_id
        job.ts_sec     = raw.header.ts_sec
        job.ts_usec    = raw.header.ts_usec
        job.data       = raw.data
        job.tcp_flags  = parsed.tcp_flags
        job.eth_offset = 0
        job.ip_offset  = 14

        # Parse IPs back to uint32
        def parse_ip(s):
            parts  = s.split(".")
            result = 0
            for i, p in enumerate(parts):
                result |= int(p) << (i * 8)
            return result

        job.tuple = FiveTuple(
            src_ip   = parse_ip(parsed.src_ip),
            dst_ip   = parse_ip(parsed.dest_ip),
            src_port = parsed.src_port,
            dst_port = parsed.dest_port,
            protocol = parsed.protocol,
        )

        # Compute transport and payload offsets
        if len(raw.data) > 14:
            ip_ihl               = (raw.data[14] & 0x0F) * 4
            job.transport_offset = 14 + ip_ihl
            if parsed.has_tcp and job.transport_offset + 12 < len(raw.data):
                tcp_off              = (raw.data[job.transport_offset + 12] >> 4) & 0x0F
                job.payload_offset   = job.transport_offset + tcp_off * 4
            elif parsed.has_udp:
                job.payload_offset   = job.transport_offset + 8
            else:
                job.payload_offset   = job.transport_offset
            if job.payload_offset < len(raw.data):
                job.payload_length   = len(raw.data) - job.payload_offset

        return job

    # ------------------------------------------------------------------ #
    # Reporting
    # ------------------------------------------------------------------ #

    def generate_report(self) -> str:
        with self._stats_lock:
            tp  = self._total_packets
            tb  = self._total_bytes
            tcp = self._tcp_packets
            udp = self._udp_packets
            fwd = self._forwarded
            drp = self._dropped

        drop_rate = 100.0 * drp / tp if tp else 0
        lb_stats  = self._lb_manager.get_aggregated_stats()
        fp_stats  = self._fp_manager.get_aggregated_stats()

        # Collect app stats and SNIs from all FP threads
        app_counts:   dict = {}
        domain_snis:  dict = {}
        # Blocked apps = apps explicitly in the rule manager's block list
        blocked_apps: set  = set(self._rule_manager._blocked_apps)
        for fp in self._fp_manager.fps:
            for conn in fp.connection_tracker.get_all_connections():
                app_counts[conn.app_type] = app_counts.get(conn.app_type, 0) + 1
                if conn.sni:
                    domain_snis[conn.sni] = conn.app_type

        total_conns = sum(app_counts.values()) or 1

        lines = []
        lines.append("\n╔══════════════════════════════════════════════════════════════╗")
        lines.append("║                      PROCESSING REPORT                        ║")
        lines.append("╠══════════════════════════════════════════════════════════════╣")
        lines.append(f"║ Total Packets:        {tp:>10}                               ║")
        lines.append(f"║ Total Bytes:          {tb:>10}                               ║")
        lines.append(f"║ TCP Packets:          {tcp:>10}                               ║")
        lines.append(f"║ UDP Packets:          {udp:>10}                               ║")
        lines.append("╠══════════════════════════════════════════════════════════════╣")
        lines.append(f"║ Forwarded:            {fwd:>10}                               ║")
        lines.append(f"║ Dropped:              {drp:>10}                               ║")
        # Per-LB and per-FP breakdown
        lb_per    = [(i, lb.get_stats()["packets_dispatched"]) for i, lb in enumerate(self._lb_manager._lbs)]
        fp_per    = [(i, fp.get_stats()["packets_processed"])  for i, fp in enumerate(self._fp_manager.fps)]

        lines.append("╠══════════════════════════════════════════════════════════════╣")
        lines.append("║ THREAD STATISTICS                                             ║")
        for lb_id, dispatched in lb_per:
            lines.append(f"║   LB{lb_id} dispatched:    {dispatched:>10}                               ║")
        for fp_id, processed in fp_per:
            lines.append(f"║   FP{fp_id} processed:     {processed:>10}                               ║")
        lines.append("╠══════════════════════════════════════════════════════════════╣")
        lines.append("║                   APPLICATION BREAKDOWN                       ║")
        lines.append("╠══════════════════════════════════════════════════════════════╣")

        for app, count in sorted(app_counts.items(), key=lambda x: -x[1]):
            pct     = 100.0 * count / total_conns
            bar     = "#" * int(pct / 5)
            name    = app_type_to_string(app)
            blocked = " (BLOCKED)" if app in blocked_apps else ""
            lines.append(f"║ {name:<15}{count:>8} {pct:>5.1f}% {bar:<15}{blocked:<10} ║")

        lines.append("╚══════════════════════════════════════════════════════════════╝")

        if domain_snis:
            lines.append("\n[Detected Domains/SNIs]")
            for sni, app in sorted(domain_snis.items()):
                lines.append(f"  - {sni} -> {app_type_to_string(app)}")

        lines.append(f"\nOutput written to: {self._output_path}")
        return "\n".join(lines)


