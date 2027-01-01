"""Thread-safe, per-run request budgeting for external providers."""

from __future__ import annotations

from collections import Counter
from threading import Lock


class RequestBudget:
    def __init__(self, maximum: int):
        self.maximum = maximum
        self.used = Counter()
        self._held = 0
        self._lock = Lock()

    @property
    def total_used(self) -> int:
        return sum(self.used.values())

    @property
    def available(self) -> int:
        return max(0, self.maximum - self._held - self.total_used)

    def hold(self, requests: int) -> int:
        """Set requests aside, at most half of the limit, for a source that is asked later."""
        with self._lock:
            self._held = min(requests, self.maximum // 2)
            return self._held

    def release(self, requests: int) -> None:
        with self._lock:
            self._held = max(0, self._held - requests)

    def acquire(self, provider: str) -> bool:
        with self._lock:
            if not self.available:
                return False
            self.used[provider] += 1
            return True
