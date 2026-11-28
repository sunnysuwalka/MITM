"""
Minimal per-device sliding-window rate limiter.

In-memory and per-process: fine for a personal project with one Render
instance and a handful of devices. If you ever scale to multiple
instances, swap this for a Redis-backed limiter -- the call signature
below is deliberately small so that's a localized change.

This exists to protect the SERVER from a runaway client (e.g. a bug that
makes the phone retry in a tight loop). It must never be the reason a
normal client's traffic gets held up -- the client already paces itself
with batching + backoff, so these limits are set generously above that.
"""
from __future__ import annotations

import threading
import time
from collections import deque


class RateLimiter:
    def __init__(self, limit_per_minute: int):
        self.limit_per_minute = limit_per_minute
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, now: float | None = None) -> bool:
        now = now if now is not None else time.time()
        window_start = now - 60.0
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and hits[0] < window_start:
                hits.popleft()
            if len(hits) >= self.limit_per_minute:
                return False
            hits.append(now)
            return True
