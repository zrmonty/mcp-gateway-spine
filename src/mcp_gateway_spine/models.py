"""Domain models and API schemas for the MCP Gateway Spine."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(UTC)


class TransportType(StrEnum):
    """Supported downstream MCP server transports."""

    STDIO = "stdio"
    STREAMABLE_HTTP = "streamable_http"
    SSE = "sse"


class ServerStatus(StrEnum):
    """Runtime connection state for a managed upstream server."""

    STARTING = "starting"
    CONNECTED = "connected"
    DEGRADED = "degraded"
    DISCONNECTED = "disconnected"
    DISABLED = "disabled"


class CircuitState(StrEnum):
    """Circuit breaker FSM state."""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class PolicyMode(StrEnum):
    """Policy enforcement mode."""

    ENFORCE = "enforce"
    AUDIT_ONLY = "audit_only"


class PolicyAction(StrEnum):
    """Policy rule action."""

    ALLOW = "allow"
    DENY = "deny"


class AuditStatus(StrEnum):
    """Outcome classification for audited MCP requests."""

    OK = "ok"
    ERROR = "error"
    BLOCKED_POLICY = "blocked_policy"
    BLOCKED_GUARDRAIL = "blocked_guardrail"
    RATE_LIMITED = "rate_limited"
    CIRCUIT_OPEN = "circuit_open"
    BULKHEAD_REJECTED = "bulkhead_rejected"
    TIMEOUT = "timeout"


class ToolSummary(BaseModel):
    """Federated tool descriptor exposed by the gateway."""

    name: str
    original_name: str
    server: str
    title: str | None = None
    description: str | None = None
    input_schema: dict[str, Any] = Field(default_factory=dict)
    read_only: bool = False
    destructive: bool = False
    idempotent: bool = False
    open_world: bool = False
    manifest_digest: str | None = None
    manifest_status: str | None = None
    is_composite: bool = False


class ResourceSummary(BaseModel):
    """Federated resource or template descriptor exposed by the gateway."""

    uri: str
    original_uri: str
    server: str
    name: str
    title: str | None = None
    description: str | None = None
    mime_type: str | None = None
    is_template: bool = False


class PromptSummary(BaseModel):
    """Federated prompt descriptor exposed by the gateway."""

    name: str
    original_name: str
    server: str
    title: str | None = None
    description: str | None = None
    arguments: list[dict[str, Any]] = Field(default_factory=list)


class CircuitBreakerSnapshot(BaseModel):
    """Current state of an upstream server's circuit breaker."""

    server: str
    state: CircuitState = CircuitState.CLOSED
    failure_count: int = 0
    failure_threshold: int = 3
    recovery_timeout_seconds: float = 15.0
    half_open_max_calls: int = 1
    half_open_in_flight: int = 0
    opened_at: datetime | None = None
    retry_after_seconds: float = 0.0
    last_error: str | None = None
    total_trips: int = 0
    total_rejected: int = 0


class UpstreamSnapshot(BaseModel):
    """Live telemetry and capabilities snapshot of an upstream MCP server."""

    name: str
    namespace: str
    transport: TransportType
    enabled: bool = True
    status: ServerStatus = ServerStatus.STARTING
    description: str = ""
    target: str = ""
    tags: list[str] = Field(default_factory=list)
    tool_count: int = 0
    resource_count: int = 0
    prompt_count: int = 0
    last_ping_ms: float | None = None
    restart_count: int = 0
    consecutive_failures: int = 0
    last_error: str | None = None
    connected_at: datetime | None = None
    stderr_tail: list[str] = Field(default_factory=list)
    circuit: CircuitBreakerSnapshot


class RedactionFinding(BaseModel):
    """Single secret or PII redaction finding."""

    category: str
    direction: str = "output"
    path: str = "$"
    count: int = 1
    sample_mask: str = ""
    engine: str = "regex"
    score: float | None = None


class ToolManifestVerification(BaseModel):
    """Integrity and poison-check outcome for a single MCP tool definition."""

    tool_name: str
    server: str
    digest: str
    expected_digest: str | None = None
    status: Literal["verified", "unpinned", "drifted", "poisoned"]
    validated: bool = True
    findings: list[str] = Field(default_factory=list)


class ManifestSnapshot(BaseModel):
    """Aggregate SHA-256 tool manifest verification snapshot."""

    enabled: bool
    mode: str
    manifest_sha256: str
    lockfile_path: str | None = None
    total_tools: int
    verified_count: int
    unpinned_count: int
    drifted_count: int
    poisoned_count: int
    tools: list[ToolManifestVerification] = Field(default_factory=list)


class IPIScanSummary(BaseModel):
    """Metadata summary from deterministic indirect prompt injection inspection."""

    scanned: bool = False
    detections_total: int = 0
    rule_counts: dict[str, int] = Field(default_factory=dict)
    stripped_unicode_count: int = 0
    action: str = "allow"
    framed: bool = False
    nonce: str | None = None


class AuditChainVerification(BaseModel):
    """Verification outcome for the per-instance SHA-256 audit receipt hash chain."""

    valid: bool
    verified_count: int
    instance_id: str
    head_hash: str
    first_broken_seq: int | None = None
    error: str | None = None


class BulkheadSnapshot(BaseModel):
    """Live concurrency bulkhead telemetry for a single target server."""

    server: str
    max_concurrent: int
    in_flight: int
    total_acquired: int
    total_rejected: int


class PolicyDecision(BaseModel):
    """Outcome from evaluating policy and argument inspection rules."""

    allowed: bool = True
    would_block: bool = False
    reason: str = "allowed"
    matched_rule: str | None = None
    blocked_by: str | None = None
    findings: list[str] = Field(default_factory=list)
    opa_decision: dict[str, Any] | None = None


class AuditEvent(BaseModel):
    """Structured audit log entry for an MCP operation flowing through the spine."""

    event_id: str
    timestamp: datetime = Field(default_factory=utc_now)
    correlation_id: str
    trace_id: str = ""
    span_id: str = ""
    client_id: str = "anonymous"
    method: str
    server: str | None = None
    target_name: str | None = None
    original_name: str | None = None
    status: AuditStatus
    latency_ms: float = 0.0
    policy_decision: PolicyDecision = Field(default_factory=PolicyDecision)
    redaction_findings: list[RedactionFinding] = Field(default_factory=list)
    redaction_count: int = 0
    request_preview: Any = None
    response_preview: Any = None
    error_message: str | None = None
    chain_seq: int = 0
    instance_id: str = ""
    prev_hash: str = ""
    receipt_hash: str = ""
    resource_ref_hash: str | None = None
    manifest_digest: str | None = None
    manifest_status: str | None = None
    ipi_detections: int = 0
    ipi_framed: bool = False


class SpanSnapshot(BaseModel):
    """Serialized OpenTelemetry span snapshot for the Control Plane trace inspector."""

    trace_id: str
    span_id: str
    parent_span_id: str | None = None
    name: str
    start_time_unix_ms: float
    duration_ms: float
    status_code: str = "UNSET"
    attributes: dict[str, Any] = Field(default_factory=dict)


class ServerLatencyStats(BaseModel):
    """Aggregated call metrics for a single upstream server."""

    server: str
    requests: int = 0
    errors: int = 0
    blocked: int = 0
    rate_limited: int = 0
    circuit_open: int = 0
    timeouts: int = 0
    avg_ms: float = 0.0
    p50_ms: float = 0.0
    p95_ms: float = 0.0
    p99_ms: float = 0.0
    max_ms: float = 0.0


class ThroughputBucket(BaseModel):
    """One-second throughput bucket for live sparkline charts."""

    timestamp: int
    total: int = 0
    ok: int = 0
    blocked: int = 0
    errors: int = 0


class GatewayMetricsSnapshot(BaseModel):
    """Aggregate gateway observability counters and percentiles."""

    uptime_seconds: float = 0.0
    total_requests: int = 0
    ok_requests: int = 0
    error_requests: int = 0
    blocked_requests: int = 0
    opa_denied_requests: int = 0
    rate_limited_requests: int = 0
    circuit_open_requests: int = 0
    timeout_requests: int = 0
    redactions_applied: int = 0
    presidio_redactions_applied: int = 0
    manifest_drift_blocked: int = 0
    ipi_detections_total: int = 0
    ipi_blocked_requests: int = 0
    distinct_budget_blocked: int = 0
    bulkhead_rejected_requests: int = 0
    avg_latency_ms: float = 0.0
    p50_latency_ms: float = 0.0
    p95_latency_ms: float = 0.0
    p99_latency_ms: float = 0.0
    throughput_series: list[ThroughputBucket] = Field(default_factory=list)
    per_server: list[ServerLatencyStats] = Field(default_factory=list)


class SpineStageSummary(BaseModel):
    """Counters and modes for each spine pipeline stage."""

    rate_limiter_enabled: bool = True
    rate_limited_total: int = 0
    policy_mode: PolicyMode = PolicyMode.ENFORCE
    block_destructive_tools: bool = True
    policy_blocked_total: int = 0
    opa_enabled: bool = True
    opa_mode: str = "embedded"
    opa_denied_total: int = 0
    guardrails_enabled: bool = True
    redactions_total: int = 0
    presidio_enabled: bool = True
    presidio_mode: str = "embedded"
    presidio_redactions_total: int = 0
    circuit_breaker_enabled: bool = True
    open_circuits_count: int = 0
    manifest_lock_enabled: bool = True
    manifest_lock_mode: str = "warn"
    manifest_sha256: str = ""
    manifest_drift_total: int = 0
    prompt_guard_enabled: bool = True
    ipi_detections_total: int = 0
    distinct_budget_enabled: bool = True
    bulkhead_enabled: bool = True
    audit_chain_valid: bool = True
    audit_chain_head: str = ""


class TopologySnapshot(BaseModel):
    """Complete live gateway spine topology snapshot for Control Plane."""

    gateway_name: str
    version: str
    mcp_endpoint: str
    namespace_separator: str
    uptime_seconds: float
    upstreams: list[UpstreamSnapshot]
    metrics: GatewayMetricsSnapshot
    stages: SpineStageSummary
    config_path: str | None = None
    hot_reload_active: bool = False
    last_reload_error: str | None = None
