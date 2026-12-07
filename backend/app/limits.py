"""In-memory rate limiting, result cache and concurrency cap. Fine for a single instance."""
from __future__ import annotations

import asyncio
import time
from collections import OrderedDict, deque
from typing import Any


class RateLimiter:
    def __init__(self, per_minute: int, per_day: int) -> None:
        self.windows = ((60.0, per_minute), (86400.0, per_day))
        self.hits: dict[str, deque[float]] = {}

    def check(self, key: str) -> int | None:
        """Record a hit. Returns None if allowed, else seconds to wait."""
        now = time.monotonic()
        q = self.hits.setdefault(key, deque())
        while q and now - q[0] > 86400:
            q.popleft()
        for span, limit in self.windows:
            recent = [t for t in q if now - t <= span]
            if len(recent) >= limit:
                return int(span - (now - recent[0])) + 1
        q.append(now)
        if len(self.hits) > 50_000:  # crude memory bound
            for k in list(self.hits)[:10_000]:
                del self.hits[k]
        return None


class TTLCache:
    def __init__(self, ttl: float, max_items: int = 1000) -> None:
        self.ttl, self.max = ttl, max_items
        self.data: OrderedDict[str, tuple[float, Any]] = OrderedDict()

    def get(self, key: str) -> Any | None:
        item = self.data.get(key)
        if not item or time.monotonic() - item[0] > self.ttl:
            self.data.pop(key, None)
            return None
        return item[1]

    def set(self, key: str, value: Any) -> None:
        self.data[key] = (time.monotonic(), value)
        self.data.move_to_end(key)
        while len(self.data) > self.max:
            self.data.popitem(last=False)


class Gate:
    """Caps concurrent scans; refuses instead of queueing without bound."""

    def __init__(self, concurrent: int, queue: int) -> None:
        self.sem = asyncio.Semaphore(concurrent)
        self.waiting = 0
        self.queue = queue

    def full(self) -> bool:
        return self.waiting >= self.queue
