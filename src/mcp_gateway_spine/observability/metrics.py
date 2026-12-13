"""In-memory gateway metrics registry with percentile and Prometheus rendering."""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field

from ..models import (
    AuditStatus,
    CircuitState,
    GatewayMetricsSnapshot,
    ServerLatencyStats,
    ServerStatus,
    ThroughputBucket,
    UpstreamSnapshot,
)


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return round(sorted_values[0], 3)
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    low = int(rank)
    high = min(low + 1, len(sorted_values) - 1)
    frac = rank - low
    val = sorted_values[low] + (sorted_values[high] - sorted_values[low]) * frac
    return round(val, 3)


@dataclass
class _ServerCounters:
    requests: int = 0
    errors: int = 0
    blocked: int = 0
    rate_limited: int = 0
    circuit_open: int = 0
    timeouts: int = 0
    latencies: deque[float] = field(default_factory=lambda: deque(maxlen=1000))


class MetricsRegistry:
    """Thread-safe metrics aggregator for gateway spine telemetry and Prometheus."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._started_at = time.monotonic()
        self._total_requests = 0
        self._ok_requests = 0
        self._error_requests = 0
        self._blocked_requests = 0
        self._opa_denied_requests = 0
        self._rate_limited_requests = 0
        self._circuit_open_requests = 0
        self._timeout_requests = 0
        self._redactions_applied = 0
        self._presidio_redactions_applied = 0
        self._manifest_drift_blocked = 0
        self._ipi_detections_total = 0
        self._ipi_blocked_requests = 0
        self._distinct_budget_blocked = 0
        self._bulkhead_rejected_requests = 0
        self._latencies: deque[float] = deque(maxlen=2000)
        self._per_server: dict[str, _ServerCounters] = {}
        self._buckets: dict[int, dict[str, int]] = {}

    def record(
        self,
        *,
        server: str | None,
        status: AuditStatus,
        latency_ms: float,
        redaction_count: int = 0,
        presidio_redactions: int = 0,
        opa_denied: bool = False,
        manifest_drift: bool = False,
        ipi_detections: int = 0,
        ipi_blocked: bool = False,
        distinct_budget_blocked: bool = False,
    ) -> None:
        """Record a completed MCP operation outcome."""
        with self._lock:
            self._total_requests += 1
            self._redactions_applied += max(0, redaction_count)
            self._presidio_redactions_applied += max(0, presidio_redactions)
            self._ipi_detections_total += max(0, ipi_detections)
            if opa_denied:
                self._opa_denied_requests += 1
            if manifest_drift:
                self._manifest_drift_blocked += 1
            if ipi_blocked:
                self._ipi_blocked_requests += 1
            if distinct_budget_blocked:
                self._distinct_budget_blocked += 1
            self._latencies.append(latency_ms)

            sec = int(time.time())
            bucket = self._buckets.setdefault(
                sec, {"total": 0, "ok": 0, "blocked": 0, "errors": 0}
            )
            bucket["total"] += 1

            srv_stats = None
            if server:
                srv_stats = self._per_server.setdefault(server, _ServerCounters())
                srv_stats.requests += 1
                srv_stats.latencies.append(latency_ms)

            if status == AuditStatus.OK:
                self._ok_requests += 1
                bucket["ok"] += 1
            elif status in (AuditStatus.BLOCKED_POLICY, AuditStatus.BLOCKED_GUARDRAIL):
                self._blocked_requests += 1
                bucket["blocked"] += 1
                if srv_stats:
                    srv_stats.blocked += 1
            elif status == AuditStatus.RATE_LIMITED:
                self._rate_limited_requests += 1
                bucket["blocked"] += 1
                if srv_stats:
                    srv_stats.rate_limited += 1
            elif status == AuditStatus.BULKHEAD_REJECTED:
                self._bulkhead_rejected_requests += 1
                bucket["blocked"] += 1
                if srv_stats:
                    srv_stats.blocked += 1
            elif status == AuditStatus.CIRCUIT_OPEN:
                self._circuit_open_requests += 1
                bucket["errors"] += 1
                if srv_stats:
                    srv_stats.circuit_open += 1
            elif status == AuditStatus.TIMEOUT:
                self._timeout_requests += 1
                self._error_requests += 1
                bucket["errors"] += 1
                if srv_stats:
                    srv_stats.timeouts += 1
                    srv_stats.errors += 1
            else:
                self._error_requests += 1
                bucket["errors"] += 1
                if srv_stats:
                    srv_stats.errors += 1

            cutoff = sec - 180
            stale = [ts for ts in self._buckets if ts < cutoff]
            for ts in stale:
                del self._buckets[ts]

    def snapshot(self, upstreams: list[UpstreamSnapshot] | None = None) -> GatewayMetricsSnapshot:
        """Return a consistent metrics snapshot including latency percentiles."""
        with self._lock:
            uptime = round(max(0.0, time.monotonic() - self._started_at), 2)
            sorted_lat = sorted(self._latencies)
            avg_lat = round(sum(sorted_lat) / len(sorted_lat), 3) if sorted_lat else 0.0

            server_names = set(self._per_server.keys())
            if upstreams:
                server_names.update(u.name for u in upstreams)

            per_server: list[ServerLatencyStats] = []
            for name in sorted(server_names):
                cnt = self._per_server.get(name)
                if cnt is None:
                    per_server.append(ServerLatencyStats(server=name))
                    continue
                s_lat = sorted(cnt.latencies)
                s_avg = round(sum(s_lat) / len(s_lat), 3) if s_lat else 0.0
                per_server.append(
                    ServerLatencyStats(
                        server=name,
                        requests=cnt.requests,
                        errors=cnt.errors,
                        blocked=cnt.blocked,
                        rate_limited=cnt.rate_limited,
                        circuit_open=cnt.circuit_open,
                        timeouts=cnt.timeouts,
                        avg_ms=s_avg,
                        p50_ms=_percentile(s_lat, 50),
                        p95_ms=_percentile(s_lat, 95),
                        p99_ms=_percentile(s_lat, 99),
                        max_ms=round(s_lat[-1], 3) if s_lat else 0.0,
                    )
                )

            now_sec = int(time.time())
            series: list[ThroughputBucket] = []
            for ts in range(now_sec - 59, now_sec + 1):
                raw = self._buckets.get(ts)
                if raw is None:
                    series.append(ThroughputBucket(timestamp=ts))
                else:
                    series.append(
                        ThroughputBucket(
                            timestamp=ts,
                            total=raw["total"],
                            ok=raw["ok"],
                            blocked=raw["blocked"],
                            errors=raw["errors"],
                        )
                    )

            return GatewayMetricsSnapshot(
                uptime_seconds=uptime,
                total_requests=self._total_requests,
                ok_requests=self._ok_requests,
                error_requests=self._error_requests,
                blocked_requests=self._blocked_requests,
                opa_denied_requests=self._opa_denied_requests,
                rate_limited_requests=self._rate_limited_requests,
                circuit_open_requests=self._circuit_open_requests,
                timeout_requests=self._timeout_requests,
                redactions_applied=self._redactions_applied,
                presidio_redactions_applied=self._presidio_redactions_applied,
                manifest_drift_blocked=self._manifest_drift_blocked,
                ipi_detections_total=self._ipi_detections_total,
                ipi_blocked_requests=self._ipi_blocked_requests,
                distinct_budget_blocked=self._distinct_budget_blocked,
                bulkhead_rejected_requests=self._bulkhead_rejected_requests,
                avg_latency_ms=avg_lat,
                p50_latency_ms=_percentile(sorted_lat, 50),
                p95_latency_ms=_percentile(sorted_lat, 95),
                p99_latency_ms=_percentile(sorted_lat, 99),
                throughput_series=series,
                per_server=per_server,
            )

    def render_prometheus(self, upstreams: list[UpstreamSnapshot]) -> str:
        """Render Prometheus text exposition format metrics."""
        snap = self.snapshot(upstreams)
        lines: list[str] = [
            "# HELP mcp_gateway_uptime_seconds Gateway process uptime in seconds",
            "# TYPE mcp_gateway_uptime_seconds gauge",
            f"mcp_gateway_uptime_seconds {snap.uptime_seconds}",
            "# HELP mcp_gateway_requests_total Total MCP requests handled by the gateway spine",
            "# TYPE mcp_gateway_requests_total counter",
            f"mcp_gateway_requests_total {snap.total_requests}",
            "# HELP mcp_gateway_requests_by_status_total Gateway requests partitioned by outcome",
            "# TYPE mcp_gateway_requests_by_status_total counter",
            f'mcp_gateway_requests_by_status_total{{status="ok"}} {snap.ok_requests}',
            f'mcp_gateway_requests_by_status_total{{status="error"}} {snap.error_requests}',
            f'mcp_gateway_requests_by_status_total{{status="blocked"}} {snap.blocked_requests}',
            f'mcp_gateway_requests_by_status_total{{status="rate_limited"}} {snap.rate_limited_requests}',
            f'mcp_gateway_requests_by_status_total{{status="bulkhead_rejected"}} {snap.bulkhead_rejected_requests}',
            f'mcp_gateway_requests_by_status_total{{status="circuit_open"}} {snap.circuit_open_requests}',
            f'mcp_gateway_requests_by_status_total{{status="timeout"}} {snap.timeout_requests}',
            "# HELP mcp_gateway_redactions_total Total sensitive token/PII redactions applied",
            "# TYPE mcp_gateway_redactions_total counter",
            f"mcp_gateway_redactions_total {snap.redactions_applied}",
            "# HELP mcp_gateway_presidio_redactions_total Total PII redactions applied by Microsoft Presidio",
            "# TYPE mcp_gateway_presidio_redactions_total counter",
            f"mcp_gateway_presidio_redactions_total {snap.presidio_redactions_applied}",
            "# HELP mcp_gateway_opa_denied_total Total requests denied by OPA Rego policy",
            "# TYPE mcp_gateway_opa_denied_total counter",
            f"mcp_gateway_opa_denied_total {snap.opa_denied_requests}",
            "# HELP mcp_gateway_manifest_drift_total Total requests blocked due to manifest drift or poisoning",
            "# TYPE mcp_gateway_manifest_drift_total counter",
            f"mcp_gateway_manifest_drift_total {snap.manifest_drift_blocked}",
            "# HELP mcp_gateway_ipi_detections_total Total indirect prompt injection patterns detected",
            "# TYPE mcp_gateway_ipi_detections_total counter",
            f"mcp_gateway_ipi_detections_total {snap.ipi_detections_total}",
            "# HELP mcp_gateway_ipi_blocked_total Total tool responses hard-blocked by IPI guard",
            "# TYPE mcp_gateway_ipi_blocked_total counter",
            f"mcp_gateway_ipi_blocked_total {snap.ipi_blocked_requests}",
            "# HELP mcp_gateway_distinct_budget_blocked_total Total anti-scraping distinct-resource budget denials",
            "# TYPE mcp_gateway_distinct_budget_blocked_total counter",
            f"mcp_gateway_distinct_budget_blocked_total {snap.distinct_budget_blocked}",
            "# HELP mcp_gateway_bulkhead_rejected_total Total downstream concurrency bulkhead rejections",
            "# TYPE mcp_gateway_bulkhead_rejected_total counter",
            f"mcp_gateway_bulkhead_rejected_total {snap.bulkhead_rejected_requests}",
            "# HELP mcp_gateway_latency_ms_avg Average end-to-end latency in milliseconds",
            "# TYPE mcp_gateway_latency_ms_avg gauge",
            f"mcp_gateway_latency_ms_avg {snap.avg_latency_ms}",
            "# HELP mcp_gateway_latency_ms_p95 95th percentile end-to-end latency in milliseconds",
            "# TYPE mcp_gateway_latency_ms_p95 gauge",
            f"mcp_gateway_latency_ms_p95 {snap.p95_latency_ms}",
            "# HELP mcp_gateway_server_requests_total Requests routed per upstream server",
            "# TYPE mcp_gateway_server_requests_total counter",
        ]
        for srv in snap.per_server:
            lines.append(f'mcp_gateway_server_requests_total{{server="{srv.server}"}} {srv.requests}')

        lines.extend(
            [
                "# HELP mcp_gateway_upstream_connected Upstream connection status (1=connected, 0=not)",
                "# TYPE mcp_gateway_upstream_connected gauge",
            ]
        )
        for up in upstreams:
            connected = 1 if up.status == ServerStatus.CONNECTED else 0
            lines.append(
                f'mcp_gateway_upstream_connected{{server="{up.name}",transport="{up.transport.value}"}} {connected}'
            )

        lines.extend(
            [
                "# HELP mcp_gateway_circuit_open Upstream circuit breaker state (1=open, 0=closed/half_open)",
                "# TYPE mcp_gateway_circuit_open gauge",
            ]
        )
        for up in upstreams:
            is_open = 1 if up.circuit.state == CircuitState.OPEN else 0
            lines.append(f'mcp_gateway_circuit_open{{server="{up.name}"}} {is_open}')

        return "\n".join(lines) + "\n"
