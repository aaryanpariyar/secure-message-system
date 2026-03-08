"""
rate_limiter.py
---------------
Token-bucket rate limiter to mitigate Denial-of-Service (DoS) attacks.

Each unique key (e.g. IP address or username) gets its own bucket.
Tokens refill at a constant rate; a request that finds no tokens is
dropped with a 429-style rejection.
"""

import time
import threading


class TokenBucket:
    """
    Single token-bucket for one client.

    Args:
        capacity:    Maximum number of tokens (burst ceiling).
        refill_rate: Tokens added per second.
    """

    def __init__(self, capacity: float = 10.0, refill_rate: float = 2.0):
        self.capacity    = capacity
        self.refill_rate = refill_rate
        self._tokens     = capacity
        self._last_check = time.monotonic()
        self._lock       = threading.Lock()

    def consume(self, tokens: float = 1.0) -> bool:
        """
        Attempt to consume *tokens* from the bucket.
        Returns True if allowed, False if rate-limited.
        """
        with self._lock:
            now     = time.monotonic()
            elapsed = now - self._last_check
            self._last_check = now

            # Refill
            self._tokens = min(
                self.capacity,
                self._tokens + elapsed * self.refill_rate,
            )

            if self._tokens >= tokens:
                self._tokens -= tokens
                return True
            return False


class RateLimiter:
    """
    Registry of per-key token buckets.
    Thread-safe; safe to share across connection threads.
    """

    def __init__(self, capacity: float = 10.0, refill_rate: float = 2.0):
        self._buckets: dict[str, TokenBucket] = {}
        self._lock        = threading.Lock()
        self._capacity    = capacity
        self._refill_rate = refill_rate

    def is_allowed(self, key: str) -> bool:
        """Return True if the request from *key* should be allowed."""
        with self._lock:
            if key not in self._buckets:
                self._buckets[key] = TokenBucket(self._capacity, self._refill_rate)
            bucket = self._buckets[key]
        return bucket.consume()

    def reset(self, key: str) -> None:
        """Remove a key's bucket (useful in tests)."""
        with self._lock:
            self._buckets.pop(key, None)
