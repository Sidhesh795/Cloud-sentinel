import hashlib
import hmac
import ipaddress
import logging
import os
import threading
import time
from collections import deque

from fastapi import HTTPException, Request, status

from backend import config


class RateLimiter:
    """In-process sliding-window limiter. Per-worker; swap for Redis when scaling horizontally."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()
        self._ops = 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()

    def _prune(self, key: str, window: float, now: float) -> deque[float]:
        q = self._hits.setdefault(key, deque())
        while q and q[0] <= now - window:
            q.popleft()
        return q

    def _gc(self, now: float) -> None:
        self._ops += 1
        if self._ops % 1000:
            return
        for k in [k for k, q in self._hits.items() if not q or q[-1] <= now - 3600]:
            del self._hits[k]

    def retry_after(self, key: str, limit: int, window: float) -> int:
        """Seconds until allowed (0 if under the limit). Does not record a hit."""
        if not config.RATE_LIMIT_ENABLED:
            return 0
        now = time.monotonic()
        with self._lock:
            q = self._prune(key, window, now)
            return 0 if len(q) < limit else max(1, int(q[0] + window - now) + 1)

    def hit(self, key: str, window: float) -> None:
        if not config.RATE_LIMIT_ENABLED:
            return
        now = time.monotonic()
        with self._lock:
            self._prune(key, window, now).append(now)
            self._gc(now)

    def check(self, key: str, limit: int, window: float) -> None:
        """Record a hit; raise 429 if over the limit."""
        wait = self.retry_after(key, limit, window)
        if wait:
            raise too_many(wait)
        self.hit(key, window)


def too_many(wait: int) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail="Too many requests. Try again later.",
        headers={"Retry-After": str(wait)},
    )


limiter = RateLimiter()

# Temporary staging observation. Never log addresses or reuse the key across workers.
_diag_key = os.urandom(32)
_diag_until = time.monotonic() + 3600


def _address_tag(address: str) -> str:
    return hmac.new(_diag_key, address.encode(), hashlib.sha256).hexdigest()[:12]


def client_ip(request: Request) -> str:
    """Resolve the limiter key according to the deployment's ingress configuration."""
    # This Free Render service accepts public ingress only. Recheck before a plan change.
    if os.getenv("RENDER_SERVICE_ID") == "srv-dbf1v9qvcj2c73ehu5a0":
        values = request.headers.getlist("cf-connecting-ip")
        if len(values) == 1 and "%" not in values[0]:
            try:
                return str(ipaddress.ip_address(values[0].strip()))
            except ValueError:
                pass
        return "unknown"
    hops = config.TRUSTED_PROXY_HOPS
    if hops > 0:
        parts = [p.strip() for p in request.headers.get("x-forwarded-for", "").split(",") if p.strip()]
        if len(parts) >= hops:
            return parts[-hops]
    return request.client.host if request.client else "unknown"


def ip_limit(scope: str, limit_attr: str, window: int = 60):
    """FastAPI dependency: per-IP limit for a scope; limit read from config at request time."""

    def dep(request: Request) -> None:
        address = client_ip(request)
        key = f"{scope}:ip:{address}"
        limit = getattr(config, limit_attr)
        if (scope == "login" and os.getenv("RENDER_SERVICE_ID") == "srv-dbf1v9qvcj2c73ehu5a0"
                and time.monotonic() < _diag_until):
            with limiter._lock:
                cutoff = time.monotonic() - window
                prior = sum(t > cutoff for t in limiter._hits.get(key, ()))
            chain = request.headers.get("x-forwarded-for", "").split(",")[-4:]
            tags = [_address_tag(part.strip()) for part in chain if part.strip()]
            logging.getLogger("uvicorn.error").info(
                "staging_login_limit pid=%d client=%s peer=%s enabled=%s limit=%d prior=%d hops=%d chain_tail=%s",
                os.getpid(), _address_tag(address), _address_tag(request.client.host if request.client else "unknown"),
                config.RATE_LIMIT_ENABLED, limit, prior, config.TRUSTED_PROXY_HOPS, ",".join(tags),
            )
        limiter.check(key, limit, window)

    return dep


def username_blocked(username: str) -> int:
    """Seconds to wait if too many recent failures for this username, else 0."""
    return limiter.retry_after(f"login:user:{username.strip().lower()}", config.LOGIN_USER_FAILS, config.LOGIN_USER_WINDOW)


def username_failed(username: str) -> None:
    limiter.hit(f"login:user:{username.strip().lower()}", config.LOGIN_USER_WINDOW)
