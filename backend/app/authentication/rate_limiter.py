"""Thread-safe sliding-window rate limiter for authentication endpoints."""

import time
from collections import defaultdict, deque
from collections.abc import Callable
from threading import Lock

from fastapi import Request, status

from app.api.errors import AppException
from app.config import get_settings


class AuthRateLimiter:
    """In-memory sliding-window rate limiter keyed by scope and client address."""

    def __init__(self) -> None:
        self._attempts: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def check(self, scope: str, client_key: str) -> None:
        """Record an attempt and raise 429 if the configured window limit is exceeded."""
        settings = get_settings()
        max_attempts = settings.auth_rate_limit_max_attempts
        window_seconds = settings.auth_rate_limit_window_seconds
        now = time.monotonic()
        cutoff = now - window_seconds
        bucket_key = (scope, client_key)

        with self._lock:
            bucket = self._attempts[bucket_key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= max_attempts:
                retry_after = max(1, int(window_seconds - (now - bucket[0])) + 1)
                raise AppException(
                    "Too many authentication requests. Please try again later.",
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    error_code="RATE_LIMIT_EXCEEDED",
                    headers={"Retry-After": str(retry_after)},
                )

            bucket.append(now)

    def reset(self) -> None:
        """Clear all recorded rate-limit buckets (used by automated tests)."""
        with self._lock:
            self._attempts.clear()


auth_rate_limiter = AuthRateLimiter()


def extract_client_key(request: Request) -> str:
    """Resolve the caller identifier from the request without trusting raw auth headers."""
    if request.client and request.client.host:
        return request.client.host
    return "unknown-client"


def rate_limit_auth(scope: str) -> Callable[[Request], None]:
    """Return a FastAPI dependency enforcing rate limits for an auth endpoint scope."""

    def _dependency(request: Request) -> None:
        auth_rate_limiter.check(scope=scope, client_key=extract_client_key(request))

    return _dependency
