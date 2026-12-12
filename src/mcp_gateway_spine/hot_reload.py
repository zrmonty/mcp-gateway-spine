"""Hot-reload configuration watcher using watchfiles."""

from __future__ import annotations

import asyncio
import hashlib
import logging
from collections.abc import Awaitable, Callable
from pathlib import Path

from watchfiles import awatch

from .config import GatewayConfig, load_config

logger = logging.getLogger(__name__)


class ConfigReloader:
    """Watches a YAML config file and invokes an async callback on valid changes."""

    def __init__(
        self,
        config_path: Path,
        on_reload: Callable[[GatewayConfig], Awaitable[None]],
        debounce_ms: int = 350,
    ) -> None:
        self._config_path = config_path.resolve()
        self._on_reload = on_reload
        self._debounce_ms = debounce_ms
        self._stop_event = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        self._last_digest: str | None = self._compute_digest()
        self.last_error: str | None = None
        self.reload_count: int = 0

    @property
    def is_running(self) -> bool:
        return self._task is not None and not self._task.done()

    def _compute_digest(self) -> str | None:
        try:
            data = self._config_path.read_bytes()
            return hashlib.sha256(data).hexdigest()
        except OSError:
            return None

    def mark_current_saved(self) -> None:
        """Record current file hash after programmatic save to avoid self-reload churn."""
        self._last_digest = self._compute_digest()

    async def start(self) -> None:
        """Start background file watching."""
        if self._task is not None and not self._task.done():
            return
        self._stop_event.clear()
        self._task = asyncio.create_task(self._watch_loop(), name="gateway-config-reloader")

    async def stop(self) -> None:
        """Stop background file watching cleanly."""
        self._stop_event.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def reload_now(self) -> tuple[bool, str | None]:
        """Manually validate and apply the config file from disk."""
        try:
            new_config = load_config(self._config_path)
            await self._on_reload(new_config)
            self._last_digest = self._compute_digest()
            self.last_error = None
            self.reload_count += 1
            logger.info("Configuration reloaded from %s", self._config_path)
            return True, None
        except Exception as exc:
            self.last_error = f"{type(exc).__name__}: {exc}"
            logger.warning("Config reload rejected (%s): %s", self._config_path, self.last_error)
            return False, self.last_error

    async def _watch_loop(self) -> None:
        watch_dir = self._config_path.parent
        try:
            async for changes in awatch(
                watch_dir,
                stop_event=self._stop_event,
                debounce=self._debounce_ms,
                recursive=False,
            ):
                relevant = any(
                    Path(changed_path).resolve() == self._config_path for _, changed_path in changes
                )
                if not relevant:
                    continue
                digest = self._compute_digest()
                if digest is None or digest == self._last_digest:
                    continue
                await self.reload_now()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.last_error = f"Watcher error: {exc}"
            logger.exception("Config watcher terminated unexpectedly")
