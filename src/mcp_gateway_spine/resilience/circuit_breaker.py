"""Per-upstream circuit breaker FSM and registry."""

from __future__ import annotations

import threading
import time
from datetime import datetime

from ..config import CircuitBreakerConfig
from ..models import CircuitBreakerSnapshot, CircuitState, utc_now


class CircuitBreaker:
    """Thread-safe circuit breaker guarding a single upstream MCP server."""

    def __init__(self, server: str, config: CircuitBreakerConfig) -> None:
        self._lock = threading.Lock()
        self.server = server
        self._config = config.model_copy(deep=True)
        self._state = CircuitState.CLOSED
        self._failure_count = 0
        self._half_open_in_flight = 0
        self._opened_at_monotonic: float | None = None
        self._opened_at_utc: datetime | None = None
        self._last_error: str | None = None
        self._total_trips = 0
        self._total_rejected = 0

    @property
    def state(self) -> CircuitState:
        with self._lock:
            return self._state

    def update_config(self, config: CircuitBreakerConfig) -> None:
        with self._lock:
            self._config = config.model_copy(deep=True)
            if not self._config.enabled:
                self._reset_unlocked()

    def allow_request(self) -> tuple[bool, float]:
        """Determine whether a request may proceed through the circuit breaker."""
        with self._lock:
            if not self._config.enabled:
                return True, 0.0

            if self._state == CircuitState.CLOSED:
                return True, 0.0

            if self._state == CircuitState.OPEN:
                now = time.monotonic()
                opened_at = self._opened_at_monotonic or now
                elapsed = max(0.0, now - opened_at)
                if elapsed >= self._config.recovery_timeout_seconds:
                    self._state = CircuitState.HALF_OPEN
                    self._half_open_in_flight = 1
                    return True, 0.0
                self._total_rejected += 1
                retry_after = max(0.0, self._config.recovery_timeout_seconds - elapsed)
                return False, round(retry_after, 3)

            # HALF_OPEN
            if self._half_open_in_flight < self._config.half_open_max_calls:
                self._half_open_in_flight += 1
                return True, 0.0

            self._total_rejected += 1
            return False, 1.0

    def record_success(self) -> None:
        """Record a successful upstream execution."""
        with self._lock:
            if not self._config.enabled:
                return
            self._state = CircuitState.CLOSED
            self._failure_count = 0
            self._half_open_in_flight = 0
            self._opened_at_monotonic = None
            self._opened_at_utc = None

    def record_failure(self, error: str) -> None:
        """Record an upstream failure and trip the breaker if threshold reached."""
        with self._lock:
            if not self._config.enabled:
                return
            self._last_error = error
            if self._state == CircuitState.HALF_OPEN:
                self._trip_unlocked()
                return

            if self._state == CircuitState.CLOSED:
                self._failure_count += 1
                if self._failure_count >= self._config.failure_threshold:
                    self._trip_unlocked()

    def reset(self) -> None:
        """Manually reset the circuit breaker to CLOSED."""
        with self._lock:
            self._reset_unlocked()

    def force_open(self, reason: str = "Manually tripped via control plane") -> None:
        """Manually trip the circuit breaker to OPEN."""
        with self._lock:
            self._last_error = reason
            self._trip_unlocked()

    def snapshot(self) -> CircuitBreakerSnapshot:
        """Return a consistent snapshot of breaker state."""
        with self._lock:
            retry_after = 0.0
            if self._state == CircuitState.OPEN and self._opened_at_monotonic is not None:
                elapsed = max(0.0, time.monotonic() - self._opened_at_monotonic)
                retry_after = round(max(0.0, self._config.recovery_timeout_seconds - elapsed), 3)

            return CircuitBreakerSnapshot(
                server=self.server,
                state=self._state,
                failure_count=self._failure_count,
                failure_threshold=self._config.failure_threshold,
                recovery_timeout_seconds=self._config.recovery_timeout_seconds,
                half_open_max_calls=self._config.half_open_max_calls,
                half_open_in_flight=self._half_open_in_flight,
                opened_at=self._opened_at_utc,
                retry_after_seconds=retry_after,
                last_error=self._last_error,
                total_trips=self._total_trips,
                total_rejected=self._total_rejected,
            )

    def _trip_unlocked(self) -> None:
        self._state = CircuitState.OPEN
        self._opened_at_monotonic = time.monotonic()
        self._opened_at_utc = utc_now()
        self._half_open_in_flight = 0
        self._total_trips += 1

    def _reset_unlocked(self) -> None:
        self._state = CircuitState.CLOSED
        self._failure_count = 0
        self._half_open_in_flight = 0
        self._opened_at_monotonic = None
        self._opened_at_utc = None
        self._last_error = None


class CircuitBreakerRegistry:
    """Registry managing per-upstream CircuitBreaker instances."""

    def __init__(self, config: CircuitBreakerConfig) -> None:
        self._lock = threading.Lock()
        self._config = config.model_copy(deep=True)
        self._breakers: dict[str, CircuitBreaker] = {}

    @property
    def config(self) -> CircuitBreakerConfig:
        with self._lock:
            return self._config.model_copy(deep=True)

    def update_config(self, config: CircuitBreakerConfig) -> None:
        with self._lock:
            self._config = config.model_copy(deep=True)
            for breaker in self._breakers.values():
                breaker.update_config(config)

    def get(self, server: str) -> CircuitBreaker:
        with self._lock:
            breaker = self._breakers.get(server)
            if breaker is None:
                breaker = CircuitBreaker(server=server, config=self._config)
                self._breakers[server] = breaker
            return breaker

    def remove(self, server: str) -> None:
        with self._lock:
            self._breakers.pop(server, None)

    def snapshots(self) -> list[CircuitBreakerSnapshot]:
        with self._lock:
            breakers = list(self._breakers.values())
        return [b.snapshot() for b in breakers]

    def open_count(self) -> int:
        return sum(1 for snap in self.snapshots() if snap.state == CircuitState.OPEN)
