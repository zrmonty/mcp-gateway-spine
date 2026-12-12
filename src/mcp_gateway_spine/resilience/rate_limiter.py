"""Hierarchical token-bucket rate limiter (global, per-client, per-server)."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from pydantic import BaseModel

from ..config import RateLimitBucketConfig, RateLimitConfig


class RateLimitDecision(BaseModel):
    """Outcome of a hierarchical rate limit check."""

    allowed: bool
    scope: str | None = None
    limit: float | None = None
    remaining: int | None = None
    retry_after_seconds: float = 0.0


@dataclass
class TokenBucket:
    """Continuous-refill token bucket using monotonic time."""

    requests_per_minute: float
    burst: int
    tokens: float = 0.0
    last_refill: float = 0.0

    def __post_init__(self) -> None:
        if self.tokens <= 0.0 and self.last_refill == 0.0:
            self.tokens = float(self.burst)
        if self.last_refill == 0.0:
            self.last_refill = time.monotonic()

    @property
    def refill_per_second(self) -> float:
        return self.requests_per_minute / 60.0

    def update(self, cfg: RateLimitBucketConfig) -> None:
        """Update rate/burst settings cleanly while clamping remaining tokens."""
        self.refill()
        self.requests_per_minute = cfg.requests_per_minute
        self.burst = cfg.burst
        self.tokens = min(self.tokens, float(self.burst))

    def refill(self, now: float | None = None) -> None:
        current = time.monotonic() if now is None else now
        elapsed = max(0.0, current - self.last_refill)
        if elapsed > 0.0:
            self.tokens = min(float(self.burst), self.tokens + elapsed * self.refill_per_second)
            self.last_refill = current

    def inspect(self, cost: float = 1.0, now: float | None = None) -> tuple[bool, float, float]:
        """Return (allowed, remaining_after, retry_after_seconds) without consuming."""
        self.refill(now)
        if self.tokens >= cost:
            return True, self.tokens - cost, 0.0
        deficit = cost - self.tokens
        rate = self.refill_per_second
        retry_after = deficit / rate if rate > 0 else 60.0
        return False, 0.0, retry_after

    def consume(self, cost: float = 1.0) -> None:
        """Deduct tokens after inspect succeeds."""
        self.tokens = max(0.0, self.tokens - cost)


class HierarchicalRateLimiter:
    """Enforces global, per-client, and per-server token buckets atomically."""

    def __init__(self, config: RateLimitConfig) -> None:
        self._lock = threading.Lock()
        self._config = config.model_copy(deep=True)
        self._global_bucket = TokenBucket(
            requests_per_minute=config.global_limit.requests_per_minute,
            burst=config.global_limit.burst,
        )
        self._client_buckets: dict[str, TokenBucket] = {}
        self._server_buckets: dict[str, TokenBucket] = {}

    @property
    def enabled(self) -> bool:
        with self._lock:
            return self._config.enabled

    @property
    def config(self) -> RateLimitConfig:
        with self._lock:
            return self._config.model_copy(deep=True)

    def update_config(self, config: RateLimitConfig) -> None:
        """Apply updated rate limit configuration without resetting active windows."""
        with self._lock:
            self._config = config.model_copy(deep=True)
            self._global_bucket.update(config.global_limit)
            for client_id, bucket in self._client_buckets.items():
                spec = config.client_overrides.get(client_id, config.per_client)
                bucket.update(spec)
            for server_name, bucket in self._server_buckets.items():
                spec = config.server_overrides.get(server_name, config.per_server)
                bucket.update(spec)

    def reset(self) -> None:
        """Reset all active buckets to full burst capacity."""
        with self._lock:
            self._global_bucket = TokenBucket(
                requests_per_minute=self._config.global_limit.requests_per_minute,
                burst=self._config.global_limit.burst,
            )
            self._client_buckets.clear()
            self._server_buckets.clear()

    def _get_client_bucket(self, client_id: str) -> tuple[TokenBucket, RateLimitBucketConfig]:
        spec = self._config.client_overrides.get(client_id, self._config.per_client)
        bucket = self._client_buckets.get(client_id)
        if bucket is None:
            bucket = TokenBucket(requests_per_minute=spec.requests_per_minute, burst=spec.burst)
            self._client_buckets[client_id] = bucket
        return bucket, spec

    def _get_server_bucket(self, server_name: str) -> tuple[TokenBucket, RateLimitBucketConfig]:
        spec = self._config.server_overrides.get(server_name, self._config.per_server)
        bucket = self._server_buckets.get(server_name)
        if bucket is None:
            bucket = TokenBucket(requests_per_minute=spec.requests_per_minute, burst=spec.burst)
            self._server_buckets[server_name] = bucket
        return bucket, spec

    def check(self, client_id: str, server_name: str | None = None) -> RateLimitDecision:
        """Check and consume tokens across global, client, and server scopes."""
        with self._lock:
            if not self._config.enabled:
                return RateLimitDecision(allowed=True)

            now = time.monotonic()
            checks: list[tuple[str, TokenBucket, RateLimitBucketConfig]] = [
                ("global", self._global_bucket, self._config.global_limit)
            ]

            client_key = client_id or "anonymous"
            client_bucket, client_spec = self._get_client_bucket(client_key)
            checks.append(("client", client_bucket, client_spec))

            if server_name:
                server_bucket, server_spec = self._get_server_bucket(server_name)
                checks.append(("server", server_bucket, server_spec))

            min_remaining: float | None = None
            for scope, bucket, spec in checks:
                allowed, remaining_after, retry_after = bucket.inspect(now=now)
                if not allowed:
                    return RateLimitDecision(
                        allowed=False,
                        scope=scope,
                        limit=spec.requests_per_minute,
                        remaining=0,
                        retry_after_seconds=round(retry_after, 3),
                    )
                if min_remaining is None or remaining_after < min_remaining:
                    min_remaining = remaining_after

            for _, bucket, _ in checks:
                bucket.consume()

            return RateLimitDecision(
                allowed=True,
                remaining=int(min_remaining) if min_remaining is not None else None,
            )
