"""Structured audit log ring buffer, JSONL file sink, and SSE broadcaster."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import socket
import threading
import uuid
from collections import deque
from collections.abc import AsyncIterator
from pathlib import Path

from ..models import AuditChainVerification, AuditEvent, AuditStatus

logger = logging.getLogger(__name__)

GENESIS_HASH = "0" * 64


def compute_receipt_hash(event: AuditEvent) -> str:
    """Compute canonical SHA-256 receipt hash linking an audit event to its predecessor."""
    canonical_payload = {
        "chain_seq": event.chain_seq,
        "instance_id": event.instance_id,
        "prev_hash": event.prev_hash,
        "event_id": event.event_id,
        "timestamp": event.timestamp.isoformat(),
        "correlation_id": event.correlation_id,
        "client_id": event.client_id,
        "method": event.method,
        "server": event.server,
        "target_name": event.target_name,
        "original_name": event.original_name,
        "status": event.status.value,
        "latency_ms": event.latency_ms,
        "redaction_count": event.redaction_count,
        "resource_ref_hash": event.resource_ref_hash,
        "manifest_digest": event.manifest_digest,
        "manifest_status": event.manifest_status,
        "ipi_detections": event.ipi_detections,
        "ipi_framed": event.ipi_framed,
        "policy_allowed": event.policy_decision.allowed,
        "policy_blocked_by": event.policy_decision.blocked_by,
        "error_message": event.error_message,
    }
    encoded = json.dumps(
        canonical_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def verify_audit_chain(
    events: list[AuditEvent],
    *,
    instance_id: str = "",
    head_hash: str = GENESIS_HASH,
) -> AuditChainVerification:
    """Verify chronological SHA-256 hash-chain continuity across retained audit receipts."""
    if not events:
        return AuditChainVerification(
            valid=True,
            verified_count=0,
            instance_id=instance_id,
            head_hash=head_hash,
        )

    ordered = sorted(events, key=lambda item: item.chain_seq)
    prev_event: AuditEvent | None = None
    for idx, event in enumerate(ordered):
        if idx == 0:
            if event.chain_seq == 1 and event.prev_hash != GENESIS_HASH:
                return AuditChainVerification(
                    valid=False,
                    verified_count=idx,
                    instance_id=event.instance_id or instance_id,
                    head_hash=ordered[-1].receipt_hash or head_hash,
                    first_broken_seq=event.chain_seq,
                    error=f"Genesis event seq 1 has invalid prev_hash '{event.prev_hash}'",
                )
        else:
            assert prev_event is not None
            if event.chain_seq != prev_event.chain_seq + 1:
                return AuditChainVerification(
                    valid=False,
                    verified_count=idx,
                    instance_id=event.instance_id or instance_id,
                    head_hash=ordered[-1].receipt_hash or head_hash,
                    first_broken_seq=event.chain_seq,
                    error=(
                        f"Non-monotonic chain_seq: expected {prev_event.chain_seq + 1}, "
                        f"got {event.chain_seq}"
                    ),
                )
            if event.prev_hash != prev_event.receipt_hash:
                return AuditChainVerification(
                    valid=False,
                    verified_count=idx,
                    instance_id=event.instance_id or instance_id,
                    head_hash=ordered[-1].receipt_hash or head_hash,
                    first_broken_seq=event.chain_seq,
                    error=f"prev_hash mismatch at chain_seq={event.chain_seq}",
                )

        expected_hash = compute_receipt_hash(event)
        if event.receipt_hash != expected_hash:
            return AuditChainVerification(
                valid=False,
                verified_count=idx,
                instance_id=event.instance_id or instance_id,
                head_hash=ordered[-1].receipt_hash or head_hash,
                first_broken_seq=event.chain_seq,
                error=f"receipt_hash tamper detected at chain_seq={event.chain_seq}",
            )
        prev_event = event

    return AuditChainVerification(
        valid=True,
        verified_count=len(ordered),
        instance_id=ordered[-1].instance_id or instance_id,
        head_hash=ordered[-1].receipt_hash or head_hash,
    )


class AuditLogger:
    """Stores hash-chained audit events, persists optional JSONL, and broadcasts to SSE clients."""

    def __init__(self, buffer_size: int = 2000, jsonl_path: str | None = None) -> None:
        self._lock = threading.Lock()
        self._events: deque[AuditEvent] = deque(maxlen=buffer_size)
        self._jsonl_path = Path(jsonl_path) if jsonl_path else None
        if self._jsonl_path is not None:
            self._jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        self._subscribers: set[tuple[asyncio.AbstractEventLoop, asyncio.Queue[AuditEvent]]] = set()
        self._instance_id = f"{socket.gethostname()}-{uuid.uuid4().hex[:8]}"
        self._chain_seq = 0
        self._last_hash = GENESIS_HASH

    @property
    def instance_id(self) -> str:
        return self._instance_id

    @property
    def head_hash(self) -> str:
        with self._lock:
            return self._last_hash

    def emit(self, event: AuditEvent) -> AuditEvent:
        """Seal an audit event into the SHA-256 hash chain, persist, and notify subscribers."""
        with self._lock:
            self._chain_seq += 1
            sealed = event.model_copy(
                update={
                    "chain_seq": self._chain_seq,
                    "instance_id": self._instance_id,
                    "prev_hash": self._last_hash,
                }
            )
            receipt_hash = compute_receipt_hash(sealed)
            sealed = sealed.model_copy(update={"receipt_hash": receipt_hash})
            self._last_hash = receipt_hash
            self._events.append(sealed)
            if self._jsonl_path is not None:
                try:
                    with self._jsonl_path.open("a", encoding="utf-8") as fh:
                        fh.write(sealed.model_dump_json() + "\n")
                except OSError as exc:
                    logger.warning("Failed writing audit JSONL entry: %s", exc)
            subscribers = list(self._subscribers)

        for loop, queue in subscribers:
            if loop.is_closed():
                continue
            loop.call_soon_threadsafe(self._enqueue_nonblocking, queue, sealed)
        return sealed

    def verify_chain(self) -> AuditChainVerification:
        """Verify SHA-256 hash-chain integrity across all buffered audit events."""
        with self._lock:
            snapshot = list(self._events)
            instance_id = self._instance_id
            head_hash = self._last_hash
        return verify_audit_chain(snapshot, instance_id=instance_id, head_hash=head_hash)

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
