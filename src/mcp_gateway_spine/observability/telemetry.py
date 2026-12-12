"""OpenTelemetry tracing and in-memory span buffer for the gateway spine."""

from __future__ import annotations

import logging
import threading
from collections import deque
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from typing import Any

from opentelemetry.context import Context
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExporter, SpanExportResult
from opentelemetry.trace import Span, SpanKind, Status, StatusCode
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

from ..models import SpanSnapshot

logger = logging.getLogger(__name__)


class InMemorySpanExporter(SpanExporter):
    """Thread-safe bounded span exporter feeding Control Plane trace inspection."""

    def __init__(self, max_spans: int = 500) -> None:
        self._lock = threading.Lock()
        self._spans: deque[SpanSnapshot] = deque(maxlen=max_spans)
        self._shutdown = False

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        if self._shutdown:
            return SpanExportResult.FAILURE
        with self._lock:
            for span in spans:
                ctx = span.context
                if ctx is None:
                    continue
                start_ns = span.start_time or 0
                end_ns = span.end_time or start_ns
                duration_ms = round(max(0.0, (end_ns - start_ns) / 1_000_000.0), 3)
                parent_id = (
                    format(span.parent.span_id, "016x") if span.parent is not None else None
                )
                attrs = {k: _sanitize_attr(v) for k, v in (span.attributes or {}).items()}
                self._spans.append(
                    SpanSnapshot(
                        trace_id=format(ctx.trace_id, "032x"),
                        span_id=format(ctx.span_id, "016x"),
                        parent_span_id=parent_id,
                        name=span.name,
                        start_time_unix_ms=round(start_ns / 1_000_000.0, 3),
                        duration_ms=duration_ms,
                        status_code=span.status.status_code.name if span.status else "UNSET",
                        attributes=attrs,
                    )
                )
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        self._shutdown = True

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return True

    def recent(self, limit: int = 100) -> list[SpanSnapshot]:
        with self._lock:
            items = list(self._spans)
        if limit <= 0:
            return []
        return list(reversed(items[-limit:]))


def _sanitize_attr(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, (list, tuple)):
        return [_sanitize_attr(v) for v in value]
    return str(value)


class TelemetryManager:
    """Manages an isolated OpenTelemetry TracerProvider and span extraction."""

    def __init__(
        self,
        service_name: str = "mcp-gateway-spine",
        span_buffer_size: int = 500,
        otlp_endpoint: str | None = None,
    ) -> None:
        self._exporter = InMemorySpanExporter(max_spans=span_buffer_size)
        resource = Resource.create({"service.name": service_name})
        self._provider = TracerProvider(resource=resource)
        self._provider.add_span_processor(SimpleSpanProcessor(self._exporter))
        self._propagator = TraceContextTextMapPropagator()

        if otlp_endpoint:
            self._attach_otlp_exporter(otlp_endpoint)

        self._tracer = self._provider.get_tracer("mcp_gateway_spine")

    def _attach_otlp_exporter(self, endpoint: str) -> None:
        try:
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
            from opentelemetry.sdk.trace.export import BatchSpanProcessor

            otlp_exporter = OTLPSpanExporter(endpoint=endpoint)
            self._provider.add_span_processor(BatchSpanProcessor(otlp_exporter))
            logger.info("Attached OTLP trace exporter -> %s", endpoint)
        except Exception as exc:
            logger.warning(
                "OTLP endpoint configured (%s) but exporter unavailable: %s", endpoint, exc
            )

    def extract_context(self, traceparent: str | None) -> Context | None:
        if not traceparent:
            return None
        return self._propagator.extract(carrier={"traceparent": traceparent})

    @contextmanager
    def start_span(
        self,
        name: str,
        *,
        traceparent: str | None = None,
        attributes: dict[str, Any] | None = None,
    ) -> Iterator[Span]:
        parent_ctx = self.extract_context(traceparent)
        with self._tracer.start_as_current_span(
            name,
            context=parent_ctx,
            kind=SpanKind.SERVER,
            attributes=attributes or {},
        ) as span:
            yield span

    @staticmethod
    def span_ids(span: Span) -> tuple[str, str]:
        ctx = span.get_span_context()
        if ctx is None or not ctx.is_valid:
            return "", ""
        return format(ctx.trace_id, "032x"), format(ctx.span_id, "016x")

    @staticmethod
    def mark_error(span: Span, message: str) -> None:
        span.set_status(Status(StatusCode.ERROR, message))

    @staticmethod
    def mark_ok(span: Span) -> None:
        span.set_status(Status(StatusCode.OK))

    def recent_spans(self, limit: int = 100) -> list[SpanSnapshot]:
        return self._exporter.recent(limit=limit)

    def shutdown(self) -> None:
        self._provider.shutdown()
