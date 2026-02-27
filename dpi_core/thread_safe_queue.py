"""
thread_safe_queue.py - Bounded blocking queue for producer-consumer threading.
Equivalent to include/thread_safe_queue.h (template TSQueue<T>)
"""

import queue
from typing import TypeVar, Generic, Optional
import threading

T = TypeVar("T")


class TSQueue(Generic[T]):
    """
    A thread-safe, bounded queue.
    Matches the C++ TSQueue<T> template in thread_safe_queue.h:
      - push()            → blocks when full
      - pop()             → blocks when empty
      - pop_with_timeout() → returns None on timeout
      - shutdown()        → unblock all waiters
    """

    def __init__(self, max_size: int = 10_000):
        self._q        = queue.Queue(maxsize=max_size)
        self._shutdown = threading.Event()

    def push(self, item: T, timeout: float = 1.0):
        """
        Put an item, blocking up to `timeout` seconds.
        Raises queue.Full only if already shut down.
        """
        while not self._shutdown.is_set():
            try:
                self._q.put(item, timeout=timeout)
                return
            except queue.Full:
                continue   # retry until shutdown

    def pop(self, timeout: float = 0.1) -> Optional[T]:
        """
        Remove and return an item.
        Returns None on timeout or after shutdown when empty.
        """
        while True:
            try:
                return self._q.get(timeout=timeout)
            except queue.Empty:
                if self._shutdown.is_set():
                    return None

    def pop_with_timeout(self, timeout: float) -> Optional[T]:
        """Non-blocking variant that returns None if nothing is available in time."""
        try:
            return self._q.get(timeout=timeout)
        except queue.Empty:
            return None

    def size(self) -> int:
        return self._q.qsize()

    def empty(self) -> bool:
        return self._q.empty()

    def shutdown(self):
        """Signal all blocked pop() calls to return None."""
        self._shutdown.set()

    def is_shutdown(self) -> bool:
        return self._shutdown.is_set()
