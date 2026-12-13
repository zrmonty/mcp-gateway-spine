"""Sliding-window distinct-resource anti-scraping budget and downstream concurrency bulkheads."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import threading
import time
from collections import deque
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel

from ..config import BulkheadConfig, DistinctResourceBudgetConfig
from ..models import BulkheadSnapshot


def hash_resource_ref(client_id: str, resource_id: str) -> str:
    """Return a non-reversible SHA-256[:16] correlation hash for a client/resource pair."""
    raw = f"{client_id}:{resource_id}".encode()
    return hashlib.sha256(raw).hexdigest()[:16]


def extract_resource_id(arguments: dict[str, Any] | None, resource_keys: list[str]) -> str | None:
    """Find the first non-empty identifier matching resource_keys in arguments."""
    if not arguments or not resource_keys:
        return None
    for key in resource_keys:
        val = arguments.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()

    # Fall back to nested dict lookup
    queue: deque[Any] = deque(arguments.values())
    while queue:
        item = queue.popleft()
        if isinstance(item, dict):
            for key in resource_keys:
                val = item.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip()
            queue.extend(item.values())
        elif isinstance(item, list):
            queue.extend(item)
    return None


class DistinctBudgetDecision(BaseModel):
    """Outcome of a sliding-window distinct-resource anti-scraping check."""

    allowed: bool
    distinct_count: int = 0
    limit: int = 0
    window_seconds: float = 0.0
    retry_after_seconds: float = 0.0
    resource_ref_hash: str | None = None


class DistinctResourceBudget:
    """Limits how many distinct entities (e.g., household IDs) one client can query per window."""

    def __init__(self, config: DistinctResourceBudgetConfig | None = None) -> None:
        self._lock = threading.Lock()
        self._config = (config or DistinctResourceBudgetConfig()).model_copy(deep=True)
        self._windows: dict[str, deque[tuple[float, str]]] = {}

    @property
    def enabled(self) -> bool:
        with self._lock:
            return self._config.enabled

    @property
    def config(self) -> DistinctResourceBudgetConfig:
        with self._lock:
            return self._config.model_copy(deep=True)

    def update_config(self, config: DistinctResourceBudgetConfig) -> None:
        with self._lock:
            self._config = config.model_copy(deep=True)

    def reset(self) -> None:
        with self._lock:
            self._windows.clear()

    def check(
        self,
        client_id: str,
        server: str,
        arguments: dict[str, Any] | None,
        *,
        now: float | None = None,
    ) -> DistinctBudgetDecision:
        """Record distinct resource access for (client, server) and enforce sliding cap."""
        with self._lock:
            cfg = self._config
            raw_resource_id = extract_resource_id(arguments, cfg.resource_keys)
            ref_hash = (
                hash_resource_ref(client_id or "anonymous", raw_resource_id)
                if raw_resource_id is not None
                else None
            )

            if not cfg.enabled or server not in cfg.target_servers or ref_hash is None:
                return DistinctBudgetDecision(
                    allowed=True,
                    limit=cfg.max_distinct_per_window,
                    window_seconds=cfg.window_seconds,
                    resource_ref_hash=ref_hash,
                )

            ts = time.monotonic() if now is None else now
            cutoff = ts - cfg.window_seconds

            # Opportunistic cleanup of stale empty buckets
            if len(self._windows) > 512:
                stale_keys = [
                    k for k, q in self._windows.items() if not q or q[-1][0] <= cutoff
                ]
                for stale_k in stale_keys:
                    del self._windows[stale_k]

            bucket_key = f"{client_id or 'anonymous'}:{server}"
            bucket = self._windows.setdefault(bucket_key, deque())
            while bucket and bucket[0][0] <= cutoff:
                bucket.popleft()

            # Re-querying an entity already inside the active window does not consume quota
            if any(existing_hash == ref_hash for _, existing_hash in bucket):
                return DistinctBudgetDecision(
                    allowed=True,
                    distinct_count=len(bucket),
                    limit=cfg.max_distinct_per_window,
                    window_seconds=cfg.window_seconds,
                    resource_ref_hash=ref_hash,
                )

            if len(bucket) >= cfg.max_distinct_per_window:
                oldest_ts = bucket[0][0]
                retry_after = max(0.1, (oldest_ts + cfg.window_seconds) - ts)
                return DistinctBudgetDecision(
                    allowed=False,
                    distinct_count=len(bucket),
                    limit=cfg.max_distinct_per_window,
                    window_seconds=cfg.window_seconds,
                    retry_after_seconds=round(retry_after, 3),
                    resource_ref_hash=ref_hash,
                )

            bucket.append((ts, ref_hash))
            return DistinctBudgetDecision(
                allowed=True,
                distinct_count=len(bucket),
                limit=cfg.max_distinct_per_window,
                window_seconds=cfg.window_seconds,
                resource_ref_hash=ref_hash,
            )


class BulkheadFullError(RuntimeError):
    """Raised when a downstream server exceeds its concurrent bulkhead capacity."""


@dataclass
class _ServerBulkhead:
    max_concurrent: int
    semaphore: asyncio.Semaphore = field(init=False)
    in_flight: int = 0
    total_acquired: int = 0
    total_rejected: int = 0

    def __post_init__(self) -> None:
        self.semaphore = asyncio.Semaphore(self.max_concurrent)


class DownstreamBulkheadRegistry:
    """Per-server concurrency semaphore isolating downstream saturation."""

    def __init__(self, config: BulkheadConfig | None = None) -> None:
        self._lock = threading.Lock()
        self._config = (config or BulkheadConfig()).model_copy(deep=True)
        self._servers: dict[str, _ServerBulkhead] = {}

    @property
    def enabled(self) -> bool:
        with self._lock:
            return self._config.enabled

    @property
    def config(self) -> BulkheadConfig:
        with self._lock:
            return self._config.model_copy(deep=True)

    def update_config(self, config: BulkheadConfig) -> None:
        with self._lock:
            changed_limit = config.max_concurrent_per_server != self._config.max_concurrent_per_server
            self._config = config.model_copy(deep=True)
            if changed_limit:
                # Reset future acquisitions to new capacity without disturbing in-flight releases
                self._servers.clear()

    def _get_or_create(self, server: str) -> tuple[BulkheadConfig, _ServerBulkhead]:
        with self._lock:
            cfg = self._config
            entry = self._servers.get(server)
            if entry is None or entry.max_concurrent != cfg.max_concurrent_per_server:
                entry = _ServerBulkhead(max_concurrent=cfg.max_concurrent_per_server)
                self._servers[server] = entry
            return cfg, entry

    @contextlib.asynccontextmanager
    async def acquire(self, server: str) -> AsyncIterator[None]:
        """Acquire a concurrency slot for `server`, raising BulkheadFullError on timeout."""
        cfg, entry = self._get_or_create(server)
        if not cfg.enabled:
            yield
            return

        try:
            await asyncio.wait_for(entry.semaphore.acquire(), timeout=cfg.acquire_timeout_seconds)
        except TimeoutError as exc:
            with self._lock:
                entry.total_rejected += 1
            raise BulkheadFullError(
                f"Downstream bulkhead full for '{server}' (max_concurrent={entry.max_concurrent})"
            ) from exc

        with self._lock:
            entry.in_flight += 1
            entry.total_acquired += 1
        try:
            yield
        finally:
            with self._lock:
                entry.in_flight = max(0, entry.in_flight - 1)
            entry.semaphore.release()

    def snapshots(self) -> list[BulkheadSnapshot]:
        with self._lock:
            return [
                BulkheadSnapshot(
                    server=name,
                    max_concurrent=entry.max_concurrent,
                    in_flight=entry.in_flight,
                    total_acquired=entry.total_acquired,
                    total_rejected=entry.total_rejected,
                )
                for name, entry in sorted(self._servers.items())
            ]
