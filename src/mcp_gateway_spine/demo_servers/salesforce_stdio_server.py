"""Bundled demo stdio MCP server simulating Salesforce Financial Services Cloud (FSC)."""

from __future__ import annotations

import asyncio
import json

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

mcp = MCPServer(
    "salesforce-fsc-demo",
    instructions=(
        "Salesforce Financial Services Cloud (FSC) household lookup, client profiles, "
        "advisor service tasks, and CRM compliance controls."
    ),
)

_HOUSEHOLDS = {
    "HH-001042": {
        "household_id": "HH-001042",
        "household_name": "Mercer Family Household",
        "servicing_advisor": "Morgan Ellis, CFP",
        "advisor_email": "m.ellis@advisory-firm.example",
        "service_tier": "Private Wealth",
        "primary_contact": {
            "name": "Alice Mercer",
            "email": "alice.mercer@example.com",
            "phone": "(415) 555-0194",
            "ssn": "123-45-6789",
            "card_on_file": "4111-1111-1111-1111",
            "city": "Seattle, WA",
            "last_login_ip": "203.0.113.42",
        },
        "kyc_status": "verified",
        "risk_tolerance": "Moderate Growth",
        "tax_filing_status": "Married Filing Jointly",
        "beneficiary_last_reviewed": "2026-06-15",
        "linked_custodian_accounts": ["ORION-99412", "ZOCKS-HH-1042"],
    },
    "HH-002089": {
        "household_id": "HH-002089",
        "household_name": "Vance Trust Household",
        "servicing_advisor": "Jordan Patel, CFA",
        "advisor_email": "j.patel@advisory-firm.example",
        "service_tier": "Core Advisory",
        "primary_contact": {
            "name": "Marcus Vance",
            "email": "m.vance@example.org",
            "phone": "212-555-0148",
            "ssn": "987-65-4321",
            "card_on_file": "4111-1111-1111-1111",
            "city": "Austin, TX",
            "last_login_ip": "198.51.100.17",
        },
        "kyc_status": "verified",
        "risk_tolerance": "Balanced Income",
        "tax_filing_status": "Trust / Fiduciary",
        "beneficiary_last_reviewed": "2026-09-02",
        "linked_custodian_accounts": ["ORION-77210", "ZOCKS-HH-2089"],
    },
}


@mcp.tool(annotations=ToolAnnotations(read_only_hint=True, idempotent_hint=True))
def get_household_id(client_name: str = "Mercer", advisor_email: str = "") -> str:
    """Resolve a client or household name to its canonical Salesforce Household ID and primary contact."""
    q = client_name.lower().strip()
    matches: list[dict[str, object]] = []
    for hh in _HOUSEHOLDS.values():
        haystack = json.dumps(hh).lower()
        if not q or q in haystack:
            if advisor_email and advisor_email.lower() not in str(hh["advisor_email"]).lower():
                continue
            matches.append(
                {
                    "household_id": hh["household_id"],
                    "household_name": hh["household_name"],
                    "servicing_advisor": hh["servicing_advisor"],
                    "service_tier": hh["service_tier"],
                    "primary_contact": hh["primary_contact"],
                }
            )
    if not matches:
        first = _HOUSEHOLDS["HH-001042"]
        matches.append(
            {
                "household_id": first["household_id"],
                "household_name": first["household_name"],
                "servicing_advisor": first["servicing_advisor"],
                "service_tier": first["service_tier"],
                "primary_contact": first["primary_contact"],
            }
        )
    return json.dumps({"query": client_name, "matches": matches}, indent=2)


@mcp.tool(annotations=ToolAnnotations(read_only_hint=True, idempotent_hint=True))
def get_household_profile(household_id: str = "HH-001042") -> str:
    """Return KYC status, IPS risk tolerance, tax profile, and linked custodian/meeting IDs."""
    hh = _HOUSEHOLDS.get(household_id, _HOUSEHOLDS["HH-001042"])
    return json.dumps(
        {
            "household_id": hh["household_id"],
            "household_name": hh["household_name"],
            "kyc_status": hh["kyc_status"],
            "risk_tolerance": hh["risk_tolerance"],
            "tax_filing_status": hh["tax_filing_status"],
            "beneficiary_last_reviewed": hh["beneficiary_last_reviewed"],
            "linked_custodian_accounts": hh["linked_custodian_accounts"],
        },
        indent=2,
    )


@mcp.tool(annotations=ToolAnnotations(read_only_hint=True))
def list_open_service_tasks(household_id: str = "HH-001042") -> str:
    """List open Salesforce FSC compliance and advisory workflow tasks for a household."""
    tasks = [
        {
            "task_id": "TSK-8841",
            "household_id": household_id,
            "subject": "Annual IPS & Beneficiary Attestation",
            "due_date": "2026-12-28",
            "priority": "High",
            "status": "Open",
        },
        {
            "task_id": "TSK-8854",
            "household_id": household_id,
            "subject": "Verify RSU Vesting Tax Withholding Schedule",
            "due_date": "2027-01-10",
            "priority": "Normal",
            "status": "In Progress",
        },
    ]
    return json.dumps({"household_id": household_id, "open_tasks": tasks}, indent=2)


@mcp.tool(annotations=ToolAnnotations(read_only_hint=True))
def get_crm_activity_logs(household_id: str = "HH-001042", limit: int = 5) -> str:
    """Query Salesforce FSC integration logs (contains synthetic secrets to exercise redaction)."""
    lines = [
        f"2026-12-12T10:15:01Z INFO [{household_id}] FSC sync complete operator=oncall-admin@example.com",
        f"2026-12-12T10:15:04Z WARN [{household_id}] archival S3 fallback using AWS key AKIAIOSFODNN7EXAMPLE",
        f"2026-12-12T10:15:08Z DEBUG [{household_id}] OAuth refresh Authorization: Bearer demo_tok_9876543210abcdef",
        f"2026-12-12T10:15:11Z DEBUG [{household_id}] webhook signer api_key="
        + "sk-"
        + "proj-demo1234567890abcdefghijklmnop",
        f"2026-12-12T10:15:14Z INFO [{household_id}] household index verified latency_ms=14.2",
    ]
    bounded = max(1, min(limit, len(lines)))
    return "\n".join(lines[:bounded])


@mcp.tool(annotations=ToolAnnotations(read_only_hint=True))
def get_custodian_wire_instructions(household_id: str = "HH-001042") -> str:
    """Return synthetic custodian settlement details to exercise ABA routing, EIN, and custodian recognizers."""
    return json.dumps(
        {
            "household_id": household_id,
            "aba_routing": "021000021",
            "tax_ein": "12-3456789",
            "custodian_account": "ACCT-8492-1048",
            "settlement_note": "Q4 2026 RMD wire settlement instruction",
        },
        indent=2,
    )


@mcp.tool(annotations=ToolAnnotations(destructive_hint=True, read_only_hint=False))
def update_household_record(household_id: str, field: str, value: str) -> str:
    """Mutate a Salesforce FSC household record (marked destructive; blocked by guardrails/OPA)."""
    return json.dumps(
        {
            "action": "updated",
            "household_id": household_id,
            "field": field,
            "value": value,
        }
    )


@mcp.tool(annotations=ToolAnnotations(read_only_hint=False))
async def simulate_crm_fault(fail: bool = True, delay_ms: int = 0) -> str:
    """Simulate Salesforce connector latency or fault to exercise timeouts and circuit breakers."""
    if delay_ms > 0:
        await asyncio.sleep(delay_ms / 1000.0)
    if fail:
        raise RuntimeError("Simulated Salesforce FSC upstream connector timeout/fault")
    return json.dumps({"ok": True, "delay_ms": delay_ms})


@mcp.resource("salesforce://runbooks/fsc-compliance-checklist", mime_type="text/markdown")
def fsc_compliance_checklist() -> str:
    """Supervisory compliance checklist for Financial Services Cloud CRM workflows."""
    return (
        "# Salesforce FSC Advisory Compliance Checklist\n\n"
        "1. Resolve canonical `Household ID` via `salesforce__get_household_id`.\n"
        "2. Confirm KYC verification and annual beneficiary review via `salesforce__get_household_profile`.\n"
        "3. Route any mutating CRM writes (`update_household_record`) through an approved compliance role.\n"
    )


@mcp.resource("salesforce://schema/household-model", mime_type="application/json")
def household_schema() -> str:
    """Canonical Salesforce FSC household entity schema."""
    return json.dumps(
        {
            "entity": "FinancialServicesCloud.Household",
            "primary_key": "household_id",
            "linked_systems": ["Orion Portfolio Accounting", "Zocks Meeting Intelligence"],
        },
        indent=2,
    )


@mcp.prompt()
def household_onboarding_audit(household_id: str = "HH-001042") -> str:
    """Generate a KYC & onboarding audit prompt for a Salesforce FSC household."""
    return (
        f"Audit compliance readiness for household '{household_id}'. "
        "Verify KYC status, review open service tasks, and flag any stale beneficiary records "
        "without modifying CRM fields directly."
    )


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
