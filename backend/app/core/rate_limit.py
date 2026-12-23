import time
from collections import defaultdict, deque
from threading import Lock
from typing import Deque, Dict

from fastapi import HTTPException, Request, status

from app.core.config import get_settings


class InMemoryRateLimiter:
    """Thread-safe sliding-window rate limiter suitable for single-process deployments.

    For horizontally scaled production deployments, replace with a Redis-backed limiter.
    """

    def __init__(self, max_requests: int = 60, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def check(self, key: str) -> None:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            dq = self._hits[key]
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= self.max_requests:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded. Please wait before retrying.",
                )
            dq.append(now)


_limiter: InMemoryRateLimiter | None = None
_strict_limiter: InMemoryRateLimiter | None = None


def get_rate_limiter() -> InMemoryRateLimiter:
    global _limiter
    if _limiter is None:
        settings = get_settings()
        _limiter = InMemoryRateLimiter(
            max_requests=settings.RATE_LIMIT_REQUESTS_PER_MINUTE,
            window_seconds=60,
        )
    return _limiter


def get_strict_rate_limiter() -> InMemoryRateLimiter:
    """Tighter limit for expensive orchestration, batch CSV, LLM & threat-intel routes."""
    global _strict_limiter
    if _strict_limiter is None:
        settings = get_settings()
        strict_limit = max(min(settings.RATE_LIMIT_REQUESTS_PER_MINUTE // 4, 20), 5)
        _strict_limiter = InMemoryRateLimiter(
            max_requests=strict_limit,
            window_seconds=60,
        )
    return _strict_limiter


def rate_limit_dependency(request: Request) -> None:
    client_host = request.client.host if request.client else "unknown"
    key = f"{client_host}:{request.url.path}"
    get_rate_limiter().check(key)


def strict_rate_limit_dependency(request: Request) -> None:
    client_host = request.client.host if request.client else "unknown"
    key = f"strict:{client_host}:{request.url.path}"
    get_strict_rate_limiter().check(key)
