"""Unit and integration tests for embedded and remote Microsoft Presidio PII redaction."""

from __future__ import annotations

from conftest import BackgroundUvicornServer, find_free_port
from fastapi import FastAPI

from mcp_gateway_spine.config import GuardrailsConfig, PresidioConfig
from mcp_gateway_spine.guardrails.presidio import PresidioEngine
from mcp_gateway_spine.guardrails.redactor import RedactionEngine


async def test_presidio_embedded_ner_and_operators() -> None:
    text = "Customer Alice Mercer in Seattle, WA logged in from 203.0.113.42."

    replace_engine = PresidioEngine(PresidioConfig(enabled=True, mode="embedded", operator="replace"))
    out_replace, findings = replace_engine.redact_text(text)
    assert "Alice Mercer" not in out_replace
    assert "Seattle" not in out_replace
    assert "203.0.113.42" not in out_replace
    assert "[REDACTED:PERSON]" in out_replace
    assert "[REDACTED:LOCATION]" in out_replace
    assert "[REDACTED:IP_ADDRESS]" in out_replace
    assert all(f.engine == "presidio" for f in findings)
    assert {f.category for f in findings} >= {"PERSON", "LOCATION", "IP_ADDRESS"}

    mask_engine = PresidioEngine(PresidioConfig(enabled=True, mode="embedded", operator="mask"))
    out_mask, _ = mask_engine.redact_text("Contact Alice Mercer today")
    assert "Alice Mercer" not in out_mask
    assert "*" in out_mask

    hash_engine = PresidioEngine(PresidioConfig(enabled=True, mode="embedded", operator="hash"))
    out_hash, _ = hash_engine.redact_text("Contact Alice Mercer today")
    assert "Alice Mercer" not in out_hash
    assert len(out_hash) > len("Contact  today")

    redact_engine = PresidioEngine(PresidioConfig(enabled=True, mode="embedded", operator="redact"))
    out_redact, _ = redact_engine.redact_text("Contact Alice Mercer today")
    assert "Alice Mercer" not in out_redact

    # Allow list prevents redacting approved domain terms
    allow_engine = PresidioEngine(
        PresidioConfig(enabled=True, mode="embedded", allow_list=["Seattle", "Alice Mercer"])
    )
    out_allow, allow_findings = allow_engine.redact_text("Alice Mercer lives in Seattle")
    assert "Alice Mercer" in out_allow
    assert "Seattle" in out_allow
    assert allow_findings == []


async def test_redaction_engine_combines_regex_and_presidio_without_double_redaction() -> None:
    engine = RedactionEngine(GuardrailsConfig())
    text = (
        "Operator Alice Mercer in Seattle, WA (IP 203.0.113.42, email alice.mercer@example.com) "
        "used AKIAIOSFODNN7EXAMPLE and SSN 123-45-6789"
    )
    redacted, findings = await engine.redact_text_async(text, direction="output")

    assert "Alice Mercer" not in redacted
    assert "Seattle" not in redacted
    assert "203.0.113.42" not in redacted
    assert "alice.mercer@example.com" not in redacted
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "123-45-6789" not in redacted

    assert "[REDACTED:AWS_KEY]" in redacted
    assert "[REDACTED:SSN]" in redacted
    assert "[REDACTED:EMAIL]" in redacted
    assert "[REDACTED:PERSON]" in redacted
    assert "[REDACTED:LOCATION]" in redacted
    assert "[REDACTED:IP_ADDRESS]" in redacted

    engines_used = {f.engine for f in findings}
    assert engines_used == {"regex", "presidio"}


async def test_presidio_remote_mode_and_fallback() -> None:
    mock_presidio = FastAPI()

    @mock_presidio.post("/analyze")
    async def analyze(body: dict) -> list[dict]:
        txt = body["text"]
        idx = txt.find("Alice Mercer")
        if idx >= 0:
            return [{"entity_type": "PERSON", "start": idx, "end": idx + len("Alice Mercer"), "score": 0.99}]
        return []

    @mock_presidio.post("/anonymize")
    async def anonymize(body: dict) -> dict:
        txt = body["text"]
        for item in sorted(body["analyzer_results"], key=lambda r: r["start"], reverse=True):
            txt = txt[: item["start"]] + "[REDACTED:PERSON]" + txt[item["end"] :]
        return {"text": txt, "items": []}

    port = find_free_port()
    with BackgroundUvicornServer(mock_presidio, port=port) as srv:
        url = f"http://{srv.host}:{srv.port}"
        engine = PresidioEngine(
            PresidioConfig(
                enabled=True,
                mode="remote",
                remote_analyzer_url=url,
                remote_anonymizer_url=url,
                fail_mode="fallback_embedded",
            )
        )
        out, findings = await engine.redact_text_async("User Alice Mercer signed in")
        assert out == "User [REDACTED:PERSON] signed in"
        assert len(findings) == 1
        assert findings[0].engine == "presidio"
        assert findings[0].score == 0.99

    # When remote Presidio is down, fallback_embedded still masks PII
    dead_url = f"http://127.0.0.1:{find_free_port()}"
    fb_engine = PresidioEngine(
        PresidioConfig(
            enabled=True,
            mode="remote",
            remote_analyzer_url=dead_url,
            remote_anonymizer_url=dead_url,
            fail_mode="fallback_embedded",
            timeout_seconds=0.5,
        )
    )
    fb_out, fb_findings = await fb_engine.redact_text_async("Alice Mercer lives in Seattle, WA")
    assert "Alice Mercer" not in fb_out
    assert "Seattle" not in fb_out
    assert any(f.engine == "presidio" for f in fb_findings)
