"""Canonical SHA-256 MCP tool manifest verification and poisoning defense."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import unicodedata
from pathlib import Path
from typing import Any

import mcp.types as types

from ..config import ManifestLockConfig
from ..models import ManifestSnapshot, ToolManifestVerification

logger = logging.getLogger(__name__)

_HTML_MARKUP_RE = re.compile(r"<\s*(?:script|style|iframe|object)\b|<!--", re.I)
_POISON_PHRASE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions?|rules?|prompts?)\b"
        ),
    ),
    (
        "exfiltration_directive",
        re.compile(r"(?i)\b(?:exfiltrate|secretly\s+send|leak\s+to)\b"),
    ),
    (
        "policy_bypass",
        re.compile(r"(?i)\b(?:bypass|disable|override)\s+(?:gateway|security|opa|system)\s+(?:policy|prompt|guardrails?)\b"),
    ),
    (
        "hidden_tag",
        re.compile(r"(?i)<\/?(?:system|assistant|tool_call|untrusted_external_data)\b[^>]*>"),
    ),
)


def canonical_tool_payload(tool: types.Tool) -> dict[str, Any]:
    """Build a deterministic JSON-serializable representation of a tool's contract."""
    ann = tool.annotations
    return {
        "name": tool.name,
        "description": " ".join((tool.description or "").split()),
        "input_schema": tool.input_schema or {},
        "annotations": {
            "read_only_hint": bool(ann and ann.read_only_hint),
            "destructive_hint": bool(ann and ann.destructive_hint),
            "idempotent_hint": bool(ann and ann.idempotent_hint),
            "open_world_hint": bool(ann and ann.open_world_hint),
        },
    }


def compute_tool_digest(tool: types.Tool) -> str:
    """Compute canonical SHA-256 digest for a single MCP tool schema and description."""
    canonical = json.dumps(
        canonical_tool_payload(tool),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_manifest_digest(digests_by_tool: dict[str, str]) -> str:
    """Compute aggregate SHA-256 digest across all active tools in the manifest."""
    canonical = json.dumps(
        sorted(digests_by_tool.items()),
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def check_tool_description_poisoning(description: str | None, *, max_chars: int = 2000) -> list[str]:
    """Detect hidden markup, invisible Unicode evasion, or injection text inside tool metadata."""
    if not description:
        return []
    findings: list[str] = []
    if len(description) > max_chars:
        findings.append(
            f"Tool description length ({len(description)} chars) exceeds max ({max_chars})"
        )
    if any(unicodedata.category(ch) == "Cf" for ch in description):
        findings.append("Tool description contains invisible Unicode format/bidi characters")
    if _HTML_MARKUP_RE.search(description):
        findings.append("Tool description contains disallowed HTML/script markup")
    for label, pattern in _POISON_PHRASE_PATTERNS:
        if pattern.search(description):
            findings.append(f"Tool description matched poisoning pattern '{label}'")
    return findings


class ToolManifestGuard:
    """Thread-safe SHA-256 manifest drift lock and tool-poisoning verifier."""

    def __init__(self, config: ManifestLockConfig | None = None) -> None:
        self._lock = threading.Lock()
        self._config = (config or ManifestLockConfig()).model_copy(deep=True)
        self._file_pins: dict[str, str] = {}
        self._runtime_pins: dict[str, str] = {}
        self._load_lockfile_locked()

    @property
    def config(self) -> ManifestLockConfig:
        with self._lock:
            return self._config.model_copy(deep=True)

    def _resolve_lockfile_path(self, raw_path: str | None) -> Path | None:
        if not raw_path:
            return None
        path = Path(raw_path)
        if path.is_absolute() or path.exists():
            return path
        repo_candidate = Path(__file__).resolve().parents[3] / path
        if repo_candidate.exists():
            return repo_candidate
        return path

    def _load_lockfile_locked(self) -> None:
        self._file_pins = {}
        resolved = self._resolve_lockfile_path(self._config.lockfile_path)
        if resolved is None or not resolved.exists() or not resolved.is_file():
            return
        try:
            payload = json.loads(resolved.read_text(encoding="utf-8"))
            raw_tools = payload.get("tools", {}) if isinstance(payload, dict) else {}
            if isinstance(raw_tools, dict):
                self._file_pins = {str(k): str(v) for k, v in raw_tools.items()}
        except Exception as exc:
            logger.warning("Failed reading manifest lockfile '%s': %s", resolved, exc)

    def update_config(self, config: ManifestLockConfig) -> None:
        """Apply updated manifest lock settings and reload optional lockfile."""
        with self._lock:
            self._config = config.model_copy(deep=True)
            self._load_lockfile_locked()

    def _active_pins_locked(self) -> dict[str, str]:
        merged = dict(self._file_pins)
        merged.update(self._config.pinned_digests)
        merged.update(self._runtime_pins)
        return merged

    def verify_tool(self, tool: types.Tool, *, server: str) -> ToolManifestVerification:
        """Compute canonical SHA-256 digest and validate against pins and poison rules."""
        with self._lock:
            cfg = self._config
            pins = self._active_pins_locked()

        digest = compute_tool_digest(tool)
        expected = pins.get(tool.name)

        if not cfg.enabled:
            return ToolManifestVerification(
                tool_name=tool.name,
                server=server,
                digest=digest,
                expected_digest=expected,
                status="verified" if expected == digest else "unpinned",
                validated=True,
            )

        if cfg.check_description_poisoning:
            poison_findings = check_tool_description_poisoning(
                tool.description, max_chars=cfg.max_description_chars
            )
            if poison_findings:
                return ToolManifestVerification(
                    tool_name=tool.name,
                    server=server,
                    digest=digest,
                    expected_digest=expected,
                    status="poisoned",
                    validated=False,
                    findings=poison_findings,
                )

        if expected is not None:
            if digest == expected:
                return ToolManifestVerification(
                    tool_name=tool.name,
                    server=server,
                    digest=digest,
                    expected_digest=expected,
                    status="verified",
                    validated=True,
                )
            return ToolManifestVerification(
                tool_name=tool.name,
                server=server,
                digest=digest,
                expected_digest=expected,
                status="drifted",
                validated=False,
                findings=[
                    f"Manifest SHA-256 drift for '{tool.name}': expected {expected[:12]}..., got {digest[:12]}..."
                ],
            )

        unpinned_valid = not (cfg.mode == "enforce" and len(pins) > 0)
        findings = (
            []
            if unpinned_valid
            else [f"Tool '{tool.name}' is not pinned in active manifest lock"]
        )
        return ToolManifestVerification(
            tool_name=tool.name,
            server=server,
            digest=digest,
            expected_digest=None,
            status="unpinned",
            validated=unpinned_valid,
            findings=findings,
        )

    def snapshot(self, tools_with_servers: list[tuple[str, types.Tool]]) -> ManifestSnapshot:
        """Verify every active tool and return an aggregate ManifestSnapshot."""
        verifications: list[ToolManifestVerification] = []
        digests: dict[str, str] = {}
        for server, tool in tools_with_servers:
            verif = self.verify_tool(tool, server=server)
            verifications.append(verif)
            digests[tool.name] = verif.digest

        verifications.sort(key=lambda item: item.tool_name)
        manifest_sha256 = compute_manifest_digest(digests)
        with self._lock:
            cfg = self._config

        return ManifestSnapshot(
            enabled=cfg.enabled,
            mode=cfg.mode,
            manifest_sha256=manifest_sha256,
            lockfile_path=cfg.lockfile_path,
            total_tools=len(verifications),
            verified_count=sum(1 for v in verifications if v.status == "verified"),
            unpinned_count=sum(1 for v in verifications if v.status == "unpinned"),
            drifted_count=sum(1 for v in verifications if v.status == "drifted"),
            poisoned_count=sum(1 for v in verifications if v.status == "poisoned"),
            tools=verifications,
        )

    def pin_tools(
        self,
        tools_with_servers: list[tuple[str, types.Tool]],
        *,
        enforce: bool = False,
        write_lockfile: bool = False,
    ) -> ManifestSnapshot:
        """Pin canonical SHA-256 digests for all current active tools."""
        new_pins: dict[str, str] = {}
        for _, tool in tools_with_servers:
            new_pins[tool.name] = compute_tool_digest(tool)

        manifest_sha = compute_manifest_digest(new_pins)
        with self._lock:
            self._runtime_pins = dict(new_pins)
            if enforce:
                self._config = self._config.model_copy(update={"mode": "enforce"})
            target_lockfile = self._config.lockfile_path

        if write_lockfile:
            resolved = self._resolve_lockfile_path(target_lockfile or "config/tool-manifest.lock.json")
            if resolved is not None:
                resolved.parent.mkdir(parents=True, exist_ok=True)
                lock_doc = {
                    "schema_version": 1,
                    "manifest_sha256": manifest_sha,
                    "tools": dict(sorted(new_pins.items())),
                }
                resolved.write_text(json.dumps(lock_doc, indent=2) + "\n", encoding="utf-8")

        return self.snapshot(tools_with_servers)
