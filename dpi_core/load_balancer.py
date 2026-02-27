"""
load_balancer.py - Hash-based packet distribution from reader to FP threads
Equivalent to: include/load_balancer.h + src/load_balancer.cpp
"""

import threading
import queue
from typing import List, Optional
from dpi_types import FiveTuple, PacketJob


class LoadBalancer:
    """
    Single LB worker thread: distributes packets to FP threads via 5-tuple hash.
    Equivalent to class LoadBalancer in load_balancer.h.
    """

    def __init__(self, lb_id: int, fp_queues: List[queue.Queue], fp_start_id: int = 0):
        self._lb_id       = lb_id
        self._fp_queues   = fp_queues
        self._fp_start_id = fp_start_id
        self._num_fps     = len(fp_queues)

        self._input_queue      = queue.Queue(maxsize=10_000)
        self._packets_received = 0
        self._packets_dispatched = 0
        self._per_fp_counts    = [0] * self._num_fps

        self._running = False
        self._thread: Optional[threading.Thread] = None

    def start(self):
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._run, name=f"LB{self._lb_id}", daemon=True)
        self._thread.start()
        fp_end = self._fp_start_id + self._num_fps - 1

    def stop(self):
        if not self._running:
            return
        self._running = False
        try:
            self._input_queue.put(None, timeout=0.1)
        except queue.Full:
            pass
        if self._thread:
            self._thread.join(timeout=3)

    @property
    def input_queue(self) -> queue.Queue:
        return self._input_queue

    def get_stats(self) -> dict:
        return {
            "packets_received":   self._packets_received,
            "packets_dispatched": self._packets_dispatched,
            "per_fp_packets":     list(self._per_fp_counts),
        }

    def _run(self):
        while self._running:
            try:
                job: Optional[PacketJob] = self._input_queue.get(timeout=0.1)
            except queue.Empty:
                continue
            if job is None:
                break
            self._packets_received += 1
            fp_idx = self._select_fp(job.tuple)
            try:
                self._fp_queues[fp_idx].put(job, timeout=0.5)
                self._packets_dispatched  += 1
                self._per_fp_counts[fp_idx] += 1
            except queue.Full:
                pass  # Drop if FP queue is full

    def _select_fp(self, tup: FiveTuple) -> int:
        # Use a symmetric hash so both directions of a flow (A→B and B→A)
        # always land on the same FP thread. XOR is order-independent.
        sym_hash = (tup.src_ip ^ tup.dst_ip) ^ (tup.src_port ^ tup.dst_port) ^ tup.protocol
        return sym_hash % self._num_fps


# ============================================================================
# LB Manager
# ============================================================================

class LBManager:
    """Creates and manages Load Balancer threads. Equivalent to class LBManager."""

    def __init__(self, num_lbs: int, fps_per_lb: int, fp_queues: List[queue.Queue]):
        self._fps_per_lb = fps_per_lb
        self._lbs: List[LoadBalancer] = []

        for lb_id in range(num_lbs):
            start = lb_id * fps_per_lb
            lb_fp_queues = fp_queues[start: start + fps_per_lb]
            self._lbs.append(LoadBalancer(lb_id, lb_fp_queues, fp_start_id=start))


    def start_all(self):
        for lb in self._lbs:
            lb.start()

    def stop_all(self):
        for lb in self._lbs:
            lb.stop()

    def get_lb_for_packet(self, tup: FiveTuple) -> LoadBalancer:
        # Symmetric hash — same as _select_fp, ensures both directions go to same LB
        sym_hash = (tup.src_ip ^ tup.dst_ip) ^ (tup.src_port ^ tup.dst_port) ^ tup.protocol
        lb_idx = sym_hash % len(self._lbs)
        return self._lbs[lb_idx]

    def get_aggregated_stats(self) -> dict:
        total_received = total_dispatched = 0
        for lb in self._lbs:
            s = lb.get_stats()
            total_received   += s["packets_received"]
            total_dispatched += s["packets_dispatched"]
        return {"total_received": total_received, "total_dispatched": total_dispatched}
