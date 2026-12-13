"""Deterministic normalization, checksum validators, and custom Presidio financial recognizers."""

from __future__ import annotations

import unicodedata

from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer

CUSTOM_FINANCIAL_ENTITIES: tuple[str, ...] = (
    "US_ABA_ROUTING",
    "US_EIN_TIN",
    "CUSTODIAN_ACCOUNT",
)

# Valid 2-digit Federal Reserve routing symbol prefixes (first two digits of 9-digit ABA).
_VALID_ABA_PREFIXES: frozenset[int] = frozenset(
    {
        *range(1, 13),   # 01-12 Federal Reserve districts
        *range(21, 33),  # 21-32 thrift institutions
        *range(61, 73),  # 61-72 electronic payment processors
        80,              # Traveler's checks
    }
)

# IRS prefixes that are never issued as valid US Employer Identification Numbers.
_INVALID_EIN_PREFIXES: frozenset[str] = frozenset(
    {"00", "07", "08", "09", "17", "18", "19", "28", "29", "49", "69", "70", "78", "79", "89", "96", "97"}
)


def normalize_for_pii_scan(text: str) -> str:
    """Apply Unicode NFKC normalization and strip invisible Cf format/bidi characters."""
    if not text:
        return text
    normalized = unicodedata.normalize("NFKC", text)
    if not any(unicodedata.category(ch) == "Cf" for ch in normalized):
        return normalized
    return "".join(ch for ch in normalized if unicodedata.category(ch) != "Cf")


def is_valid_luhn(number_str: str) -> bool:
    """Validate candidate card/account digits using Luhn mod-10 checksum."""
    digits = [int(ch) for ch in number_str if ch.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    if len(set(digits)) == 1:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def is_valid_aba_routing(raw: str) -> bool:
    """Validate 9-digit US ABA routing transit number using prefix and weighted mod-10 checksum."""
    digits_only = "".join(ch for ch in raw if ch.isdigit())
    if len(digits_only) != 9 or len(digits_only) != len(raw.strip()):
        return False
    if len(set(digits_only)) == 1:
        return False
    prefix = int(digits_only[:2])
    if prefix not in _VALID_ABA_PREFIXES:
        return False
    d = [int(ch) for ch in digits_only]
    checksum = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8])
    return checksum % 10 == 0


def is_valid_us_ein(raw: str) -> bool:
    """Validate XX-XXXXXXX US EIN/TIN format against reserved/unassigned IRS prefixes."""
    cleaned = raw.strip()
    if len(cleaned) != 10 or cleaned[2] != "-":
        return False
    prefix, suffix = cleaned[:2], cleaned[3:]
    if not (prefix.isdigit() and suffix.isdigit()):
        return False
    if prefix in _INVALID_EIN_PREFIXES:
        return False
    if suffix == "0000000":
        return False
    return True


class USABARoutingRecognizer(PatternRecognizer):
    """Checksum-validated Presidio recognizer for 9-digit US ABA routing numbers."""

    def __init__(self) -> None:
        patterns = [
            Pattern(
                name="us_aba_routing_9digit",
                regex=r"(?<![\d-])(?:0[1-9]|1[0-2]|2[1-9]|3[0-2]|6[1-9]|7[0-2]|80)\d{7}(?![\d-])",
                score=0.75,
            )
        ]
        super().__init__(
            supported_entity="US_ABA_ROUTING",
            name="USABARoutingRecognizer",
            supported_language="en",
            patterns=patterns,
            context=["aba", "routing", "wire", "ach", "transit", "bank", "clearing"],
        )

    def validate_result(self, pattern_text: str) -> bool | None:
        return is_valid_aba_routing(pattern_text)


class USEINRecognizer(PatternRecognizer):
    """Prefix-validated Presidio recognizer for US Employer Identification Numbers (EIN/TIN)."""

    def __init__(self) -> None:
        patterns = [
            Pattern(
                name="us_ein_hyphenated",
                regex=r"(?<![\d-])\d{2}-\d{7}(?![\d-])",
                score=0.75,
            )
        ]
        super().__init__(
            supported_entity="US_EIN_TIN",
            name="USEINRecognizer",
            supported_language="en",
            patterns=patterns,
            context=["ein", "tin", "tax", "employer", "federal", "irs", "fein", "w-9"],
        )

    def validate_result(self, pattern_text: str) -> bool | None:
        return is_valid_us_ein(pattern_text)


class CustodianAccountRecognizer(PatternRecognizer):
    """Presidio recognizer for formatted brokerage/custodian account references."""

    def __init__(self) -> None:
        patterns = [
            Pattern(
                name="custodian_account_prefixed",
                regex=r"\b(?:ACCT|CUST|BROK|TRST|SCHWAB|FIDELITY|PERSHING)[-_]\d{4}[-_]?\d{4,6}\b",
                score=0.85,
            )
        ]
        super().__init__(
            supported_entity="CUSTODIAN_ACCOUNT",
            name="CustodianAccountRecognizer",
            supported_language="en",
            patterns=patterns,
            context=["account", "custodian", "brokerage", "wire", "beneficiary", "settlement"],
        )


def register_financial_recognizers(analyzer: AnalyzerEngine) -> None:
    """Register custom checksum-validated financial recognizers on a Presidio AnalyzerEngine."""
    existing_names = {rec.name for rec in analyzer.registry.recognizers}
    for recognizer_cls in (USABARoutingRecognizer, USEINRecognizer, CustodianAccountRecognizer):
        rec = recognizer_cls()
        if rec.name not in existing_names:
            analyzer.registry.add_recognizer(rec)
            existing_names.add(rec.name)
