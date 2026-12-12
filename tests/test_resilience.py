"""Unit tests for hierarchical rate limiting and circuit breaker FSM."""

from __future__ import annotations

import time

from mcp_gateway_spine.config import (
    CircuitBreakerConfig,
    RateLimitBucketConfig,
    RateLimitConfig,
)
from mcp_gateway_spine.models import CircuitState
from mcp_gateway_spine.resilience.circuit_breaker import CircuitBreaker, CircuitBreakerRegistry
from mcp_gateway_spine.resilience.rate_limiter import HierarchicalRateLimiter


def test_rate_limiter_enforces_burst_and_isolates_scopes() -> None:
    cfg = RateLimitConfig(
        enabled=True,
        global_limit=RateLimitBucketConfig(requests_per_minute=600.0, burst=10),
        per_client=RateLimitBucketConfig(requests_per_minute=60.0, burst=2),
        per_server=RateLimitBucketConfig(requests_per_minute=600.0, burst=10),
    )
    limiter = HierarchicalRateLimiter(cfg)

    assert limiter.check("agent-a", "ops").allowed is True
    assert limiter.check("agent-a", "ops").allowed is True

    denied = limiter.check("agent-a", "ops")
    assert denied.allowed is False
    assert denied.scope == "client"
    assert denied.retry_after_seconds > 0

    # A different client still has its full burst, and agent-a's denial did not burn global tokens
    assert limiter.check("agent-b", "ops").allowed is True
    assert limiter.check("agent-b", "ops").allowed is True


def test_rate_limiter_refills_over_time_and_supports_live_updates() -> None:
    cfg = RateLimitConfig(
        enabled=True,
        global_limit=RateLimitBucketConfig(requests_per_minute=6000.0, burst=50),
        per_client=RateLimitBucketConfig(requests_per_minute=1200.0, burst=1),  # 20 tokens/sec
        per_server=RateLimitBucketConfig(requests_per_minute=6000.0, burst=50),
    )
    limiter = HierarchicalRateLimiter(cfg)

    assert limiter.check("burst-client", "ops").allowed is True
    assert limiter.check("burst-client", "ops").allowed is False

    time.sleep(0.08)
    assert limiter.check("burst-client", "ops").allowed is True

    limiter.update_config(
        cfg.model_copy(
            update={
                "enabled": False,
            }
        )
    )
    assert limiter.check("burst-client", "ops").allowed is True
    assert limiter.check("burst-client", "ops").allowed is True


def test_circuit_breaker_transitions_closed_open_half_open_closed() -> None:
    cfg = CircuitBreakerConfig(
        enabled=True,
        failure_threshold=2,
        recovery_timeout_seconds=0.12,
        half_open_max_calls=1,
    )
    cb = CircuitBreaker("ops", cfg)

    assert cb.state == CircuitState.CLOSED
    assert cb.allow_request()[0] is True

    cb.record_failure("boom-1")
    assert cb.state == CircuitState.CLOSED

    cb.record_failure("boom-2")
    assert cb.state == CircuitState.OPEN

    allowed, retry = cb.allow_request()
    assert allowed is False
    assert retry > 0

    # Wait past recovery timeout -> transitions to HALF_OPEN for 1 probe
    time.sleep(0.15)
    assert cb.allow_request()[0] is True
    assert cb.state == CircuitState.HALF_OPEN

    # Second concurrent call during HALF_OPEN rejected
    assert cb.allow_request()[0] is False

    # Probe fails -> trips back to OPEN
    cb.record_failure("probe failed")
    assert cb.state == CircuitState.OPEN

    # Wait again and succeed probe -> returns to CLOSED
    time.sleep(0.15)
    assert cb.allow_request()[0] is True
    cb.record_success()
    assert cb.state == CircuitState.CLOSED
    assert cb.snapshot().failure_count == 0


def test_circuit_breaker_registry_manual_trip_and_reset() -> None:
    reg = CircuitBreakerRegistry(CircuitBreakerConfig(failure_threshold=3))
    cb = reg.get("analytics")
    cb.force_open("maintenance")
    assert cb.state == CircuitState.OPEN
    assert reg.open_count() == 1

    cb.reset()
    assert cb.state == CircuitState.CLOSED
    assert reg.open_count() == 0
