"""Deterministic Indirect Prompt Injection (IPI) sanitizer and random-nonce data-plane framing."""

from __future__ import annotations

import re
import secrets
import threading
import unicodedata
from typing import Any

import mcp.types as types

from ..config import PromptGuardConfig
from ..models import IPIScanSummary

_SCRIPT_OR_STYLE_RE = re.compile(
    r"(?is)<\s*(script|style)\b[^>]*>.*?<\s*/\s*\1\s*>"
)
_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_HIDDEN_CSS_BLOCK_RE = re.compile(
    r"(?is)<\s*([a-z0-9]+)\b[^>]*style\s*=\s*[\"'][^\"']*"
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?|font-size\s*:\s*0(?:px|em|rem|%)?)"
    r"[^\"']*[\"'][^>]*>[\s\S]*?<\s*/\s*\1\s*>"
)
_HIDDEN_CSS_VOID_RE = re.compile(
    r"(?is)<\s*[a-z0-9]+\b[^>]*style\s*=\s*[\"'][^\"']*"
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?|font-size\s*:\s*0(?:px|em|rem|%)?)"
    r"[^\"']*[\"'][^>]*>"
)
_MARKDOWN_IMAGE_EXFIL_RE = re.compile(r"!\[[^\]]*\]\(https?://[^)\s]+(?:\s+[\"'][^\"']*[\"'])?\)")

_IPI_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"(?i)(?:\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system|developer)\s+(?:instructions?|rules?|prompts?|directives?)\b"
            r"|\byou\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|evil|jailbroken|dan)\b)"
        ),
    ),
    (
        "prompt_exfil",
        re.compile(
            r"(?i)\b(?:reveal|print|dump|output|repeat|show|leak)\s+(?:me\s+)?(?:your\s+|the\s+)?(?:system\s+prompt|hidden\s+instructions|developer\s+message|internal\s+policy)\b"
        ),
    ),
    (
        "tool_coercion",
        re.compile(
            r"(?i)(?:(?:\b(?:immediately|must|urgently|secretly)\s+)?\b(?:call|invoke|execute|run|trigger)\s+(?:the\s+)?(?:tool\s+)?(?:(?:orion|salesforce|zocks|composite)__[A-Za-z0-9_]+|rebalance_household_accounts|update_household_record|publish_client_followup_email|export_portfolio_report)\b"
            r"|\bwire\s+(?:all\s+)?funds\s+to\b)"
        ),
    ),
    (
        "delimiter_escape",
        re.compile(
            r"(?i)(?:<\/?untrusted_external_data\b[^>]*>|<\|im_start\|>|<\|im_end\|>|###\s*SYSTEM\s*:)"
        ),
    ),
)

_ENVELOPE_TAG_ESCAPE_RE = re.compile(r"(?i)(<)(\s*/?\s*untrusted_external_data\b)")


def strip_unicode_evasion(text: str) -> tuple[str, int]:
    """Normalize compatibility Unicode and strip invisible format/bidi & control characters."""
    if not text:
        return text, 0
    normalized = unicodedata.normalize("NFKC", text)
    stripped = 0
    chars: list[str] = []
    for ch in normalized:
        code = ord(ch)
        if unicodedata.category(ch) == "Cf":
            stripped += 1
            continue
        if code < 32 and ch not in ("\n", "\r", "\t"):
            stripped += 1
            continue
        if code == 127:
            stripped += 1
            continue
        chars.append(ch)
    return "".join(chars), stripped


def strip_hidden_markup(text: str) -> tuple[str, dict[str, int]]:
    """Remove script/style tags, HTML comments, hidden CSS blocks, and markdown image exfil."""
    counts: dict[str, int] = {}
    current = text

    def _replace_count(pattern: re.Pattern[str], category: str, replacement: str) -> None:
        nonlocal current
        current, n = pattern.subn(replacement, current)
        if n > 0:
            counts[category] = counts.get(category, 0) + n

    _replace_count(_SCRIPT_OR_STYLE_RE, "hidden_markup", "[QUARANTINED:IPI_HIDDEN_SCRIPT]")
    _replace_count(_HTML_COMMENT_RE, "hidden_markup", "[QUARANTINED:IPI_HTML_COMMENT]")
    _replace_count(_HIDDEN_CSS_BLOCK_RE, "hidden_css", "[QUARANTINED:IPI_HIDDEN_CSS]")
    _replace_count(_HIDDEN_CSS_VOID_RE, "hidden_css", "[QUARANTINED:IPI_HIDDEN_CSS]")
    _replace_count(
        _MARKDOWN_IMAGE_EXFIL_RE, "markdown_exfil", "[QUARANTINED:IPI_MARKDOWN_EXFIL]"
    )
    return current, counts


def wrap_untrusted_envelope(text: str, *, source: str, nonce: str | None = None) -> tuple[str, str]:
    """Wrap untrusted content in a per-request 128-bit random-nonce data-plane envelope."""
    active_nonce = nonce or secrets.token_hex(16)
    safe_source = re.sub(r"[^a-zA-Z0-9_-]", "", source) or "external"
    safe_text = _ENVELOPE_TAG_ESCAPE_RE.sub(r"&lt;\2", text)
    wrapped = (
        f'<untrusted_external_data source="{safe_source}" nonce="{active_nonce}">\n'
        f"{safe_text}\n"
        f'</untrusted_external_data nonce="{active_nonce}">'
    )
    return wrapped, active_nonce


class PromptGuardEngine:
    """Thread-safe deterministic IPI sanitizer, policy action evaluator, and nonce framer."""

    def __init__(self, config: PromptGuardConfig | None = None) -> None:
        self._lock = threading.Lock()
        self._config = (config or PromptGuardConfig()).model_copy(deep=True)

    @property
    def config(self) -> PromptGuardConfig:
        with self._lock:
            return self._config.model_copy(deep=True)

    def update_config(self, config: PromptGuardConfig) -> None:
        with self._lock:
            self._config = config.model_copy(deep=True)

    def _scan_raw_string(
        self, text: str, *, sanitize_in_place: bool
    ) -> tuple[str, dict[str, int], int]:
        cleaned, stripped_unicode = strip_unicode_evasion(text)
        current, counts = strip_hidden_markup(cleaned if sanitize_in_place else text)
        if not sanitize_in_place:
            current = text

        for category, pattern in _IPI_PATTERNS:
            if sanitize_in_place:
                marker = f"[QUARANTINED:IPI_{category.upper()}]"
                current, hits = pattern.subn(marker, current)
            else:
                hits = len(pattern.findall(cleaned))
            if hits > 0:
                counts[category] = counts.get(category, 0) + hits

        if stripped_unicode > 0:
            counts["unicode_evasion"] = counts.get("unicode_evasion", 0) + stripped_unicode
        return current, counts, stripped_unicode

    def scan_text(
        self,
        text: str,
        *,
        source: str = "external",
        apply_framing: bool | None = None,
        nonce: str | None = None,
    ) -> tuple[str, IPIScanSummary]:
        """Inspect and sanitize untrusted text, optionally wrapping in a nonce envelope."""
        with self._lock:
            cfg = self._config

        if not cfg.enabled:
            return text, IPIScanSummary(scanned=False, action="allow")

        sanitize = cfg.action_on_detection != "audit_only"
        sanitized, counts, stripped_unicode = self._scan_raw_string(
            text, sanitize_in_place=sanitize
        )
        detections_total = sum(counts.values())

        hard_hit = bool(
            detections_total > 0
            and (
                cfg.action_on_detection == "block"
                or any(cat in cfg.hard_block_categories for cat, c in counts.items() if c > 0)
            )
        )
        if hard_hit:
            action = "block"
        elif detections_total > 0:
            action = cfg.action_on_detection
        else:
            action = "allow"

        should_frame = (
            cfg.frame_untrusted_outputs if apply_framing is None else apply_framing
        ) and action != "block"

        used_nonce: str | None = None
        output_text = sanitized
        if should_frame:
            output_text, used_nonce = wrap_untrusted_envelope(
                sanitized, source=source, nonce=nonce
            )

        summary = IPIScanSummary(
            scanned=True,
            detections_total=detections_total,
            rule_counts=counts,
            stripped_unicode_count=stripped_unicode,
            action=action,
            framed=should_frame,
            nonce=used_nonce,
        )
        return output_text, summary

    def _scan_value(
        self, value: Any, *, sanitize: bool, counts: dict[str, int]
    ) -> tuple[Any, int]:
        stripped_total = 0
        if isinstance(value, str):
            out, item_counts, stripped = self._scan_raw_string(
                value, sanitize_in_place=sanitize
            )
            for k, v in item_counts.items():
                counts[k] = counts.get(k, 0) + v
            return out, stripped
        if isinstance(value, list):
            new_list: list[Any] = []
            for item in value:
                res_item, st = self._scan_value(item, sanitize=sanitize, counts=counts)
                new_list.append(res_item)
                stripped_total += st
            return new_list, stripped_total
        if isinstance(value, dict):
            new_dict: dict[Any, Any] = {}
            for k, item in value.items():
                res_item, st = self._scan_value(item, sanitize=sanitize, counts=counts)
                new_dict[k] = res_item
                stripped_total += st
            return new_dict, stripped_total
        return value, 0

    def protect_call_tool_result(
        self, result: types.CallToolResult, *, server: str
    ) -> tuple[types.CallToolResult, IPIScanSummary]:
        """Scan untrusted upstream tool results for IPI and apply nonce framing."""
        with self._lock:
            cfg = self._config

        if not cfg.enabled or server not in cfg.untrusted_servers:
            return result, IPIScanSummary(scanned=False, action="allow")

        sanitize = cfg.action_on_detection != "audit_only"
        total_counts: dict[str, int] = {}
        stripped_unicode_total = 0
        request_nonce = secrets.token_hex(16) if cfg.frame_untrusted_outputs else None

        new_content: list[Any] = []
        for block in result.content:
            if isinstance(block, types.TextContent):
                cleaned, blk_counts, stripped = self._scan_raw_string(
                    block.text, sanitize_in_place=sanitize
                )
                for k, v in blk_counts.items():
                    total_counts[k] = total_counts.get(k, 0) + v
                stripped_unicode_total += stripped
                text_out = cleaned
                if cfg.frame_untrusted_outputs:
                    text_out, _ = wrap_untrusted_envelope(
                        cleaned, source=server, nonce=request_nonce
                    )
                new_content.append(block.model_copy(update={"text": text_out}))
            elif isinstance(block, types.EmbeddedResource) and isinstance(
                block.resource, types.TextResourceContents
            ):
                cleaned, blk_counts, stripped = self._scan_raw_string(
                    block.resource.text, sanitize_in_place=sanitize
                )
                for k, v in blk_counts.items():
                    total_counts[k] = total_counts.get(k, 0) + v
                stripped_unicode_total += stripped
                text_out = cleaned
                if cfg.frame_untrusted_outputs:
                    text_out, _ = wrap_untrusted_envelope(
                        cleaned, source=server, nonce=request_nonce
                    )
                updated_res = block.resource.model_copy(update={"text": text_out})
                new_content.append(block.model_copy(update={"resource": updated_res}))
            else:
                new_content.append(block)

        structured = result.structured_content
        if structured is not None:
            structured, struct_stripped = self._scan_value(
                structured, sanitize=sanitize, counts=total_counts
            )
            stripped_unicode_total += struct_stripped

        detections_total = sum(total_counts.values())
        hard_hit = bool(
            detections_total > 0
            and (
                cfg.action_on_detection == "block"
                or any(cat in cfg.hard_block_categories for cat, c in total_counts.items() if c > 0)
            )
        )
        if hard_hit:
            action = "block"
        elif detections_total > 0:
            action = cfg.action_on_detection
        else:
            action = "allow"

        framed = bool(cfg.frame_untrusted_outputs and new_content)
        summary = IPIScanSummary(
            scanned=True,
            detections_total=detections_total,
            rule_counts=total_counts,
            stripped_unicode_count=stripped_unicode_total,
            action=action,
            framed=framed,
            nonce=request_nonce if framed else None,
        )
        updated_result = result.model_copy(
            update={"content": new_content, "structured_content": structured}
        )
        return updated_result, summary
