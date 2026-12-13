"""Declarative configuration schema, interpolation, and YAML persistence."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, model_validator

from .models import PolicyAction, PolicyMode, TransportType

_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def resolve_string(value: str) -> str:
    """Expand ${PYTHON} and ${ENV_VAR:-default} placeholders in a string."""

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        default = match.group(2)
        if key == "PYTHON":
            return sys.executable
        env_val = os.environ.get(key)
        if env_val is not None:
            return env_val
        if default is not None:
            return default
        return match.group(0)

    return _ENV_PATTERN.sub(_replace, value)


def interpolate_env(data: Any) -> Any:
    """Recursively expand placeholders across loaded YAML structures."""
    if isinstance(data, str):
        return resolve_string(data)
    if isinstance(data, list):
        return [interpolate_env(item) for item in data]
    if isinstance(data, dict):
        return {k: interpolate_env(v) for k, v in data.items()}
    return data


class ServerConfig(BaseModel):
    """Gateway HTTP and MCP endpoint configuration."""

    name: str = "mcp-gateway-spine"
    version: str = "0.1.0"
    host: str = "127.0.0.1"
    port: int = Field(default=8080, ge=1, le=65535)
    mcp_path: str = "/mcp"
    namespace_separator: str = "__"
    dns_rebinding_protection: bool = False
    allowed_hosts: list[str] = Field(
        default_factory=lambda: ["127.0.0.1:*", "localhost:*", "[::1]:*", "testserver"]
    )
    allowed_origins: list[str] = Field(
        default_factory=lambda: [
            "http://127.0.0.1:*",
            "http://localhost:*",
            "http://[::1]:*",
        ]
    )


class UpstreamServerConfig(BaseModel):
    """Configuration for a federated downstream MCP server."""

    name: str = Field(min_length=1, pattern=r"^[a-zA-Z0-9_-]+$")
    namespace: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9_-]+$")
    transport: TransportType = TransportType.STDIO
    enabled: bool = True
    description: str = ""
    # stdio settings
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    cwd: str | None = None
    # remote http/sse settings
    url: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    # reliability settings
    timeout_seconds: float = Field(default=15.0, gt=0.1, le=300.0)
    health_check_interval_seconds: float = Field(default=20.0, ge=1.0, le=600.0)
    restart_backoff_initial_seconds: float = Field(default=1.0, ge=0.1, le=60.0)
    restart_backoff_max_seconds: float = Field(default=20.0, ge=0.5, le=300.0)
    tags: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_transport_fields(self) -> UpstreamServerConfig:
        if not self.namespace:
            self.namespace = self.name
        if self.transport == TransportType.STDIO:
            if not self.command:
                raise ValueError(f"Upstream '{self.name}' with stdio transport requires 'command'")
            self.command = resolve_string(self.command)
            self.args = [resolve_string(a) for a in self.args]
        else:
            if not self.url:
                raise ValueError(
                    f"Upstream '{self.name}' with {self.transport.value} transport requires 'url'"
                )
            self.url = resolve_string(self.url)
        self.headers = {k: resolve_string(v) for k, v in self.headers.items()}
        self.env = {k: resolve_string(v) for k, v in self.env.items()}
        return self

    def effective_namespace(self) -> str:
        """Return resolved namespace prefix."""
        return self.namespace or self.name

    def target_summary(self) -> str:
        """Human-readable target string for UI and logs."""
        if self.transport == TransportType.STDIO:
            args_str = " ".join(self.args)
            return f"{self.command} {args_str}".strip()
        return self.url or ""


class RateLimitBucketConfig(BaseModel):
    """Token bucket configuration for a single rate-limit scope."""

    requests_per_minute: float = Field(default=120.0, gt=0.0)
    burst: int = Field(default=25, ge=1)


class RateLimitConfig(BaseModel):
    """Hierarchical rate limiting configuration."""

    enabled: bool = True
    global_limit: RateLimitBucketConfig = Field(
        default_factory=lambda: RateLimitBucketConfig(requests_per_minute=300.0, burst=60)
    )
    per_client: RateLimitBucketConfig = Field(
        default_factory=lambda: RateLimitBucketConfig(requests_per_minute=120.0, burst=25)
    )
    per_server: RateLimitBucketConfig = Field(
        default_factory=lambda: RateLimitBucketConfig(requests_per_minute=180.0, burst=40)
    )
    client_overrides: dict[str, RateLimitBucketConfig] = Field(default_factory=dict)
    server_overrides: dict[str, RateLimitBucketConfig] = Field(default_factory=dict)


class CircuitBreakerConfig(BaseModel):
    """Circuit breaker policy configuration."""

    enabled: bool = True
    failure_threshold: int = Field(default=3, ge=1, le=100)
    recovery_timeout_seconds: float = Field(default=15.0, ge=0.1, le=600.0)
    half_open_max_calls: int = Field(default=1, ge=1, le=20)
    trip_on_tool_error: bool = True


class DistinctResourceBudgetConfig(BaseModel):
    """Sliding-window distinct-resource anti-scraping budget configuration."""

    enabled: bool = True
    max_distinct_per_window: int = Field(default=50, ge=1, le=10000)
    window_seconds: float = Field(default=3600.0, gt=0.0, le=86400.0)
    resource_keys: list[str] = Field(default_factory=lambda: ["household_id", "account_id"])
    target_servers: list[str] = Field(
        default_factory=lambda: ["salesforce", "orion", "zocks", "composite"]
    )


class BulkheadConfig(BaseModel):
    """Per-server concurrency bulkhead semaphore settings."""

    enabled: bool = True
    max_concurrent_per_server: int = Field(default=16, ge=1, le=1000)
    acquire_timeout_seconds: float = Field(default=5.0, gt=0.0, le=120.0)


class ResilienceConfig(BaseModel):
    """Traffic shaping and resilience settings."""

    rate_limits: RateLimitConfig = Field(default_factory=RateLimitConfig)
    circuit_breaker: CircuitBreakerConfig = Field(default_factory=CircuitBreakerConfig)
    distinct_resource_budget: DistinctResourceBudgetConfig = Field(
        default_factory=DistinctResourceBudgetConfig
    )
    bulkhead: BulkheadConfig = Field(default_factory=BulkheadConfig)


class PolicyRuleConfig(BaseModel):
    """Explicit allow/deny rule matched against client, server, tool, and method."""

    name: str = Field(min_length=1)
    description: str = ""
    action: PolicyAction = PolicyAction.DENY
    client_pattern: str = "*"
    server_pattern: str = "*"
    tool_pattern: str = "*"
    method: str = "*"
    allow_destructive: bool = False
    enabled: bool = True


class ArgumentRuleConfig(BaseModel):
    """Per-tool argument validation constraints."""

    tool_pattern: str = "*"
    required_keys: list[str] = Field(default_factory=list)
    forbidden_keys: list[str] = Field(default_factory=list)
    param_regex: dict[str, str] = Field(default_factory=dict)


class OPAConfig(BaseModel):
    """Open Policy Agent (Rego) policy evaluation configuration."""

    enabled: bool = True
    mode: Literal["embedded", "remote"] = "embedded"
    policy_path: str | None = "policies/mcp_gateway.rego"
    inline_rego: str | None = None
    data: dict[str, Any] = Field(
        default_factory=lambda: {
            "privileged_clients": ["compliance-officer", "sre-admin"],
            "denied_clients": [],
            "denied_tools": [],
            "hard_block_ipi_categories": [],
        }
    )
    query: str = "data.mcp.gateway.decision"
    remote_url: str = "http://127.0.0.1:8181"
    decision_path: str = "mcp/gateway/decision"
    timeout_seconds: float = Field(default=2.0, gt=0.1, le=30.0)
    fail_mode: Literal["fallback_embedded", "closed", "open"] = "fallback_embedded"


class ManifestLockConfig(BaseModel):
    """SHA-256 tool manifest lock & poisoning verification settings."""

    enabled: bool = True
    mode: Literal["warn", "enforce"] = "warn"
    lockfile_path: str | None = None
    pinned_digests: dict[str, str] = Field(default_factory=dict)
    check_description_poisoning: bool = True
    max_description_chars: int = Field(default=2000, ge=100, le=20000)


class PolicyConfig(BaseModel):
    """Access policy and argument inspection configuration."""

    mode: PolicyMode = PolicyMode.ENFORCE
    block_destructive_tools: bool = True
    destructive_name_patterns: list[str] = Field(
        default_factory=lambda: [
            "*delete*",
            "*drop*",
            "*destroy*",
            "*terminate*",
            "*shutdown*",
            "*restart*",
            "*wipe*",
            "*purge*",
            "*rebalance*",
        ]
    )
    max_argument_bytes: int = Field(default=65536, ge=64)
    max_nesting_depth: int = Field(default=10, ge=1, le=50)
    blocked_argument_patterns: list[str] = Field(
        default_factory=lambda: [
            r"(?i)\.\.(?:/|\\)",
            r"(?i)\b(?:DROP|TRUNCATE)\s+(?:TABLE|DATABASE|SCHEMA)\b",
            r"(?i)\brm\s+-rf\b",
            r"(?i)(?:;|&&|\|\|)\s*(?:curl|wget|bash|sh|powershell|cmd)\b",
        ]
    )
    argument_rules: list[ArgumentRuleConfig] = Field(default_factory=list)
    rules: list[PolicyRuleConfig] = Field(default_factory=list)
    opa: OPAConfig = Field(default_factory=OPAConfig)
    manifest_lock: ManifestLockConfig = Field(default_factory=ManifestLockConfig)


class DetectorToggleConfig(BaseModel):
    """Toggles for built-in secret and PII detectors."""

    aws_access_key: bool = True
    openai_api_key: bool = True
    anthropic_api_key: bool = True
    github_token: bool = True
    jwt_token: bool = True
    bearer_token: bool = True
    private_key: bool = True
    generic_secret: bool = True
    ssn: bool = True
    credit_card: bool = True
    email: bool = True
    phone: bool = True


class CustomRedactionPattern(BaseModel):
    """User-defined regex redaction rule."""

    name: str = Field(min_length=1)
    category: str = Field(min_length=1)
    pattern: str = Field(min_length=1)
    enabled: bool = True


class PresidioConfig(BaseModel):
    """Microsoft Presidio NLP/NER PII detection and anonymization settings."""

    enabled: bool = True
    mode: Literal["embedded", "remote"] = "embedded"
    language: str = "en"
    spacy_model: str = "en_core_web_sm"
    score_threshold: float = Field(default=0.6, ge=0.0, le=1.0)
    operator: Literal["replace", "redact", "mask", "hash"] = "replace"
    entities: list[str] = Field(
        default_factory=lambda: [
            "PERSON",
            "LOCATION",
            "EMAIL_ADDRESS",
            "PHONE_NUMBER",
            "US_SSN",
            "CREDIT_CARD",
            "IP_ADDRESS",
            "IBAN_CODE",
            "CRYPTO",
            "US_PASSPORT",
            "US_DRIVER_LICENSE",
            "MEDICAL_LICENSE",
            "NRP",
            "US_ABA_ROUTING",
            "US_EIN_TIN",
            "CUSTODIAN_ACCOUNT",
        ]
    )
    allow_list: list[str] = Field(
        default_factory=lambda: [
            "MCP",
            "FastAPI",
            "Salesforce",
            "Orion",
            "Zocks",
            "FINRA",
            "SEC",
            "RMD",
            "IPS",
            "AUM",
            "TWR",
            "WROS",
            "IRA",
            "Roth",
            "Q4-2026",
        ]
    )
    remote_analyzer_url: str = "http://127.0.0.1:5001"
    remote_anonymizer_url: str = "http://127.0.0.1:5002"
    timeout_seconds: float = Field(default=3.0, gt=0.1, le=30.0)
    fail_mode: Literal["fallback_embedded", "closed", "open"] = "fallback_embedded"


class PromptGuardConfig(BaseModel):
    """Deterministic indirect prompt injection sanitizer and nonce framing config."""

    enabled: bool = True
    untrusted_servers: list[str] = Field(default_factory=lambda: ["zocks", "composite"])
    frame_untrusted_outputs: bool = True
    action_on_detection: Literal["sanitize_and_frame", "block", "audit_only"] = "sanitize_and_frame"
    hard_block_categories: list[str] = Field(default_factory=list)


class GuardrailsConfig(BaseModel):
    """Payload inspection and redaction settings."""

    enabled: bool = True
    redact_inputs: bool = True
    redact_outputs: bool = True
    replacement_format: str = "[REDACTED:{category}]"
    detectors: DetectorToggleConfig = Field(default_factory=DetectorToggleConfig)
    custom_patterns: list[CustomRedactionPattern] = Field(default_factory=list)
    presidio: PresidioConfig = Field(default_factory=PresidioConfig)
    prompt_guard: PromptGuardConfig = Field(default_factory=PromptGuardConfig)


class ObservabilityConfig(BaseModel):
    """Audit logging, metrics, and OpenTelemetry configuration."""

    audit_buffer_size: int = Field(default=2000, ge=50, le=50000)
    span_buffer_size: int = Field(default=500, ge=50, le=10000)
    audit_jsonl_path: str | None = None
    redact_audit_payloads: bool = True
    otel_service_name: str = "mcp-gateway-spine"
    otel_otlp_endpoint: str | None = None


class CompositeToolsConfig(BaseModel):
    """Gateway-level parallel composite tool orchestration settings."""

    enabled: bool = True
    namespace: str = "composite"
    staleness_threshold_days: int = Field(default=7, ge=1, le=365)


class GatewayConfig(BaseModel):
    """Root configuration model for the MCP Gateway Spine."""

    server: ServerConfig = Field(default_factory=ServerConfig)
    upstreams: list[UpstreamServerConfig] = Field(default_factory=list)
    resilience: ResilienceConfig = Field(default_factory=ResilienceConfig)
    policies: PolicyConfig = Field(default_factory=PolicyConfig)
    guardrails: GuardrailsConfig = Field(default_factory=GuardrailsConfig)
    observability: ObservabilityConfig = Field(default_factory=ObservabilityConfig)
    composite_tools: CompositeToolsConfig = Field(default_factory=CompositeToolsConfig)

    @model_validator(mode="after")
    def _validate_unique_upstreams(self) -> GatewayConfig:
        seen_names: set[str] = set()
        seen_ns: set[str] = set()
        for upstream in self.upstreams:
            if upstream.name in seen_names:
                raise ValueError(f"Duplicate upstream server name: '{upstream.name}'")
            seen_names.add(upstream.name)
            ns = upstream.effective_namespace()
            if ns in seen_ns:
                raise ValueError(f"Duplicate upstream namespace: '{ns}'")
            seen_ns.add(ns)
        return self


def load_config(path: str | Path) -> GatewayConfig:
    """Load, interpolate, and validate a GatewayConfig from YAML."""
    config_path = Path(path)
    raw_text = config_path.read_text(encoding="utf-8")
    raw_data = yaml.safe_load(raw_text) or {}
    if not isinstance(raw_data, dict):
        raise ValueError(f"Config root in '{config_path}' must be a YAML mapping")
    interpolated = interpolate_env(raw_data)
    return GatewayConfig.model_validate(interpolated)


def save_config(config: GatewayConfig, path: str | Path) -> None:
    """Persist a GatewayConfig atomically to YAML."""
    config_path = Path(path)
    config_path.parent.mkdir(parents=True, exist_ok=True)
    payload = config.model_dump(mode="json")
    rendered = yaml.safe_dump(payload, sort_keys=False, default_flow_style=False)
    tmp_path = config_path.with_suffix(config_path.suffix + ".tmp")
    tmp_path.write_text(rendered, encoding="utf-8")
    tmp_path.replace(config_path)
