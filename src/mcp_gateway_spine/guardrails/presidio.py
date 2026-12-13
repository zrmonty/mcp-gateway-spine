"""Microsoft Presidio NLP/NER PII detection and anonymization engine."""

from __future__ import annotations

import logging
import re
import threading
from typing import Any

import httpx
from presidio_analyzer import AnalyzerEngine, RecognizerResult
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

from ..config import PresidioConfig
from ..models import RedactionFinding
from .financial_recognizers import (
    CUSTOM_FINANCIAL_ENTITIES,
    normalize_for_pii_scan,
    register_financial_recognizers,
)

logger = logging.getLogger(__name__)

ALL_PRESIDIO_ENTITIES: list[str] = [
    "PERSON",
    "LOCATION",
    "ORGANIZATION",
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
    "DATE_TIME",
    "URL",
]

_REDACTED_SPAN_RE = re.compile(r"\[REDACTED:[A-Z0-9_]+\]")
_ENGINE_LOCK = threading.Lock()
_EMBEDDED_CACHE: dict[str, tuple[AnalyzerEngine, AnonymizerEngine]] = {}


def _get_embedded_engines(spacy_model: str) -> tuple[AnalyzerEngine, AnonymizerEngine]:
    """Lazily load and cache embedded Presidio + spaCy engines per model name."""
    with _ENGINE_LOCK:
        cached = _EMBEDDED_CACHE.get(spacy_model)
        if cached is not None:
            return cached

        provider = NlpEngineProvider(
            nlp_configuration={
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": "en", "model_name": spacy_model}],
            }
        )
        nlp_engine = provider.create_engine()
        analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])
        register_financial_recognizers(analyzer)
        anonymizer = AnonymizerEngine()
        pair = (analyzer, anonymizer)
        _EMBEDDED_CACHE[spacy_model] = pair
        return pair


def _mask_preview(raw: str) -> str:
    stripped = raw.strip()
    if len(stripped) <= 4:
        return "****"
    return f"{stripped[:2]}****{stripped[-2:]}"


def _format_replacement(entity_type: str, replacement_format: str) -> str:
    try:
        return replacement_format.format(category=entity_type)
    except Exception:
        return f"[REDACTED:{entity_type}]"


def _protected_spans(text: str, replacement_format: str) -> list[tuple[int, int]]:
    spans = [(m.start(), m.end()) for m in _REDACTED_SPAN_RE.finditer(text)]
    prefix = replacement_format.split("{category}", 1)[0]
    if prefix and prefix != "[REDACTED:":
        custom_re = re.compile(re.escape(prefix) + r"[A-Z0-9_]+[^\s\"',;}{]*")
        spans.extend((m.start(), m.end()) for m in custom_re.finditer(text))
    return spans


def _overlaps_protected(start: int, end: int, protected: list[tuple[int, int]]) -> bool:
    return any(start < p_end and end > p_start for p_start, p_end in protected)


def _build_operators(
    operator: str,
    entities: set[str],
    replacement_format: str,
) -> dict[str, OperatorConfig]:
    if operator == "redact":
        return {"DEFAULT": OperatorConfig("redact", {})}
    if operator == "mask":
        return {
            "DEFAULT": OperatorConfig(
                "mask", {"masking_char": "*", "chars_to_mask": 6, "from_end": False}
            )
        }
    if operator == "hash":
        return {"DEFAULT": OperatorConfig("hash", {"hash_type": "sha256"})}
    return {
        ent: OperatorConfig("replace", {"new_value": _format_replacement(ent, replacement_format)})
        for ent in entities
    }


def _build_remote_anonymizers(
    operator: str,
    entities: set[str],
    replacement_format: str,
) -> dict[str, dict[str, Any]]:
    if operator == "redact":
        return {"DEFAULT": {"type": "redact"}}
    if operator == "mask":
        return {
            "DEFAULT": {
                "type": "mask",
                "masking_char": "*",
                "chars_to_mask": 6,
                "from_end": False,
            }
        }
    if operator == "hash":
        return {"DEFAULT": {"type": "hash", "hash_type": "sha256"}}
    return {
        ent: {"type": "replace", "new_value": _format_replacement(ent, replacement_format)}
        for ent in entities
    }


class PresidioEngine:
    """Runs Microsoft Presidio NLP/NER PII analysis & anonymization (embedded or remote)."""

    def __init__(self, config: PresidioConfig) -> None:
        self._lock = threading.Lock()
        self._config = config.model_copy(deep=True)
        self._redactions_total = 0
        self._last_error: str | None = None

    @property
    def config(self) -> PresidioConfig:
        with self._lock:
            return self._config.model_copy(deep=True)

    def update_config(self, config: PresidioConfig) -> None:
        with self._lock:
            self._config = config.model_copy(deep=True)
            self._last_error = None

    def redact_text(
        self,
        text: str,
        *,
        direction: str = "output",
        path: str = "$",
        replacement_format: str = "[REDACTED:{category}]",
    ) -> tuple[str, list[RedactionFinding]]:
        """Analyze and anonymize PII using embedded Presidio + spaCy."""
        with self._lock:
            cfg = self._config

        if not cfg.enabled or not text or not text.strip():
            return text, []

        scan_text = normalize_for_pii_scan(text)
        analyzer, anonymizer = _get_embedded_engines(cfg.spacy_model)
        protected = _protected_spans(scan_text, replacement_format)

        raw_results = analyzer.analyze(
            text=scan_text,
            language=cfg.language,
            entities=cfg.entities or None,
            score_threshold=cfg.score_threshold,
            allow_list=cfg.allow_list or None,
        )
        filtered = [
            r
            for r in raw_results
            if not _overlaps_protected(r.start, r.end, protected)
        ]
        if not filtered:
            return scan_text, []

        entity_set = {r.entity_type for r in filtered}
        operators = _build_operators(cfg.operator, entity_set, replacement_format)
        anon_res = anonymizer.anonymize(
            text=scan_text,
            analyzer_results=filtered,
            operators=operators,
        )
        findings = self._summarize_findings(
            text=scan_text,
            items=[
                (r.entity_type, r.start, r.end, r.score)
                for r in filtered
            ],
            direction=direction,
            path=path,
        )
        with self._lock:
            self._redactions_total += sum(f.count for f in findings)
        return anon_res.text, findings

    async def redact_text_async(
        self,
        text: str,
        *,
        direction: str = "output",
        path: str = "$",
        replacement_format: str = "[REDACTED:{category}]",
    ) -> tuple[str, list[RedactionFinding]]:
        """Analyze and anonymize PII via embedded engine or remote Presidio REST microservices."""
        with self._lock:
            cfg = self._config

        if not cfg.enabled or not text or not text.strip():
            return text, []

        if cfg.mode == "embedded":
            return self.redact_text(
                text,
                direction=direction,
                path=path,
                replacement_format=replacement_format,
            )

        scan_text = normalize_for_pii_scan(text)
        protected = _protected_spans(scan_text, replacement_format)
        analyze_url = f"{cfg.remote_analyzer_url.rstrip('/')}/analyze"
        anonymize_url = f"{cfg.remote_anonymizer_url.rstrip('/')}/anonymize"

        try:
            async with httpx.AsyncClient(timeout=cfg.timeout_seconds) as client:
                an_resp = await client.post(
                    analyze_url,
                    json={
                        "text": scan_text,
                        "language": cfg.language,
                        "entities": cfg.entities,
                        "score_threshold": cfg.score_threshold,
                        "allow_list": cfg.allow_list,
                    },
                )
                an_resp.raise_for_status()
                raw_results = an_resp.json()

                filtered = [
                    r
                    for r in raw_results
                    if not _overlaps_protected(int(r["start"]), int(r["end"]), protected)
                ]
                if not filtered:
                    with self._lock:
                        self._last_error = None
                    return scan_text, []

                entity_set = {str(r["entity_type"]) for r in filtered}
                anonymizers = _build_remote_anonymizers(
                    cfg.operator, entity_set, replacement_format
                )
                anon_resp = await client.post(
                    anonymize_url,
                    json={
                        "text": scan_text,
                        "analyzer_results": filtered,
                        "anonymizers": anonymizers,
                    },
                )
                anon_resp.raise_for_status()
                anon_payload = anon_resp.json()

            findings = self._summarize_findings(
                text=scan_text,
                items=[
                    (
                        str(r["entity_type"]),
                        int(r["start"]),
                        int(r["end"]),
                        float(r.get("score", 0.0)),
                    )
                    for r in filtered
                ],
                direction=direction,
                path=path,
            )
            with self._lock:
                self._redactions_total += sum(f.count for f in findings)
                self._last_error = None
            return str(anon_payload.get("text", text)), findings
        except Exception as exc:
            err_msg = f"Remote Presidio error: {exc}"
            with self._lock:
                self._last_error = err_msg
            logger.warning("%s (fail_mode=%s)", err_msg, cfg.fail_mode)
            if cfg.fail_mode == "fallback_embedded":
                return self.redact_text(
                    text,
                    direction=direction,
                    path=path,
                    replacement_format=replacement_format,
                )
            if cfg.fail_mode == "open":
                return text, []
            raise RuntimeError(f"Presidio remote guardrail unavailable (fail_closed): {exc}") from exc

    @staticmethod
    def _summarize_findings(
        *,
        text: str,
        items: list[tuple[str, int, int, float]],
        direction: str,
        path: str,
    ) -> list[RedactionFinding]:
        # Deduplicate exact spans that overlap within Presidio output before counting
        deduped: list[RecognizerResult] = []
        for ent, start, end, score in sorted(items, key=lambda x: (-x[3], -(x[2] - x[1]))):
            if any(start < prev.end and end > prev.start for prev in deduped):
                continue
            deduped.append(RecognizerResult(ent, start, end, score))

        grouped: dict[str, list[tuple[str, float]]] = {}
        for res in deduped:
            snippet = text[res.start : res.end]
            grouped.setdefault(res.entity_type, []).append((_mask_preview(snippet), res.score))

        return [
            RedactionFinding(
                category=category,
                direction=direction,
                path=path,
                count=len(entries),
                sample_mask=entries[0][0],
                engine="presidio",
                score=round(max(score for _, score in entries), 2),
            )
            for category, entries in grouped.items()
        ]

    def status(self) -> dict[str, Any]:
        """Return runtime diagnostics for Control Plane display."""
        with self._lock:
            cfg = self._config
            redactions_total = self._redactions_total
            last_error = self._last_error
        with _ENGINE_LOCK:
            loaded = cfg.spacy_model in _EMBEDDED_CACHE
        return {
            "enabled": cfg.enabled,
            "mode": cfg.mode,
            "spacy_model": cfg.spacy_model,
            "loaded": loaded,
            "score_threshold": cfg.score_threshold,
            "operator": cfg.operator,
            "active_entities_count": len(cfg.entities),
            "remote_analyzer_url": cfg.remote_analyzer_url,
            "remote_anonymizer_url": cfg.remote_anonymizer_url,
            "fail_mode": cfg.fail_mode,
            "custom_recognizers": list(CUSTOM_FINANCIAL_ENTITIES),
            "redactions_total": redactions_total,
            "last_error": last_error,
        }
