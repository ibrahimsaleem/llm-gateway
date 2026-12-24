import threading
import time


class RateLimiter:
    """Token bucket per key: `rate` requests per minute, burst = rate."""

    def __init__(self, clock=time.monotonic):
        self.clock, self.state, self.lock = clock, {}, threading.Lock()

    def allow(self, key: str, per_minute: int) -> bool:
        now = self.clock()
        with self.lock:
            tokens, last = self.state.get(key, (float(per_minute), now))
            tokens = min(float(per_minute), tokens + (now - last) * per_minute / 60.0)
            if tokens < 1:
                self.state[key] = (tokens, now)
                return False
            self.state[key] = (tokens - 1, now)
            return True


class Budget:
    """Per-key USD spend, reset each UTC day by the `day` string passed in."""

    def __init__(self):
        self.spent, self.lock = {}, threading.Lock()

    def over(self, key: str, day: str, limit_usd: float) -> bool:
        with self.lock:
            return self.spent.get((key, day), 0.0) >= limit_usd

    def add(self, key: str, day: str, usd: float):
        with self.lock:
            self.spent[(key, day)] = self.spent.get((key, day), 0.0) + usd


class Cache:
    """Exact-match LRU with TTL. In-memory only."""

    def __init__(self, size=1024, ttl=300, clock=time.monotonic):
        self.size, self.ttl, self.clock, self.data = size, ttl, clock, {}

    def get(self, k):
        hit = self.data.get(k)
        if not hit:
            return None
        if self.clock() - hit[0] > self.ttl:
            self.data.pop(k, None)
            return None
        self.data[k] = self.data.pop(k)  # refresh recency
        return hit[1]

    def put(self, k, v):
        self.data.pop(k, None)
        self.data[k] = (self.clock(), v)
        while len(self.data) > self.size:
            self.data.pop(next(iter(self.data)))
