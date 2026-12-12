"""Structured audit log ring buffer, JSONL file sink, and SSE broadcaster."""

from __future__ import annotations

import asyncio
import logging
import threading
from collections import deque
from collections.abc import AsyncIterator
from pathlib import Path

from ..models import AuditEvent, AuditStatus

logger = logging.getLogger(__name__)


class AuditLogger:
    """Stores recent audit events, persists optional JSONL, and broadcasts to SSE clients."""

    def __init__(self, buffer_size: int = 2000, jsonl_path: str | None = None) -> None:
        self._lock = threading.Lock()
        self._events: deque[AuditEvent] = deque(maxlen=buffer_size)
        self._jsonl_path = Path(jsonl_path) if jsonl_path else None
        if self._jsonl_path is not None:
            self._jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        self._subscribers: set[tuple[asyncio.AbstractEventLoop, asyncio.Queue[AuditEvent]]] = set()

    def emit(self, event: AuditEvent) -> None:
        """Record an audit event and notify active SSE subscribers."""
        with self._lock:
            self._events.append(event)
            if self._jsonl_path is not None:
                try:
                    with self._jsonl_path.open("a", encoding="utf-8") as fh:
                        fh.write(event.model_dump_json() + "\n")
                except OSError as exc:
                    logger.warning("Failed writing audit JSONL entry: %s", exc)
            subscribers = list(self._subscribers)

        for loop, queue in subscribers:
            if loop.is_closed():
                continue
            loop.call_soon_threadsafe(self._enqueue_nonblocking, queue, event)

    @staticmethod
    def _enqueue_nonblocking(queue: asyncio.Queue[AuditEvent], event: AuditEvent) -> None:
        if queue.full():
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
        try:
            queue.put_nowait(event)
        except asyncio.QueueFull:
            pass

    def query(
        self,
        *,
        status: AuditStatus | None = None,
        server: str | None = None,
        client_id: str | None = None,
        method: str | None = None,
        search: str | None = None,
        limit: int = 100,
    ) -> list[AuditEvent]:
        """Return matching audit events sorted newest-first."""
        with self._lock:
            snapshot = list(self._events)

        search_lower = search.lower() if search else None
        results: list[AuditEvent] = []
        for event in reversed(snapshot):
            if status is not None and event.status != status:
                continue
            if server and event.server != server:
                continue
            if client_id and event.client_id != client_id:
                continue
            if method and event.method != method:
                continue
            if search_lower:
                haystack = " ".join(
                    filter(
                        None,
                        [
                            event.event_id,
                            event.correlation_id,
                            event.trace_id,
                            event.client_id,
                            event.method,
                            event.server or "",
                            event.target_name or "",
                            event.error_message or "",
                            event.policy_decision.reason,
                        ],
                    )
                ).lower()
                if search_lower not in haystack:
                    continue
            results.append(event)
            if len(results) >= limit:
                break
        return results

    async def subscribe(
        self, backfill: int = 25, keepalive_seconds: float | None = None
    ) -> AsyncIterator[AuditEvent | None]:
        """Yield recent backfill events followed by live audit events (or None on keepalive)."""
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[AuditEvent] = asyncio.Queue(maxsize=256)
        sub = (loop, queue)
        with self._lock:
            self._subscribers.add(sub)
            initial = list(self._events)[-backfill:] if backfill > 0 else []

        try:
            for item in initial:
                yield item
            while True:
                if keepalive_seconds is None:
                    event = await queue.get()
                    yield event
                else:
                    try:
                        event = await asyncio.wait_for(queue.get(), timeout=keepalive_seconds)
                        yield event
                    except TimeoutError:
                        yield None
        finally:
            with self._lock:
                self._subscribers.discard(sub)
