"""Bundled demo Streamable HTTP MCP server simulating Orion Advisor Portfolio & Planning."""

from __future__ import annotations

import json

import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.applications import Starlette

mcp = MCPServer(
    "orion-advisor-demo",
    instructions=(
        "Orion Advisor portfolio accounting, IPS allocation drift, Financial Action Plan prep, "
        "compliance packet export, and trade rebalancing controls."
    ),
)


@mcp.tool(annotations=ToolAnnotations(read_only_hint=True, idempotent_hint=True))
def get_household_portfolio(household_id: str = "HH-001042", as_of_date: str = "2026-12-12") -> str:
    """Return Orion household AUM, account sleeves, TWR performance, and asset weights."""
    return json.dumps(
        {
            "household_id": household_id,
            "as_of_date": as_of_date,
            "total_aum_usd": 4_850_000,
            "ips_model": "MOD-GROWTH-60-40",
            "performance_twr": {"ytd_pct": 11.4, "one_year_pct": 13.8, "three_year_ann_pct": 9.6},
            "benchmark_twr": {"ytd_pct": 10.7, "one_year_pct": 13.1, "three_year_ann_pct": 9.1},
            "accounts": [
                {"account_code": "ORION-99412-JNT", "registration": "Joint WROS", "value_usd": 2_620_000},
                {"account_code": "ORION-99412-IRA", "registration": "Traditional IRA", "value_usd": 1_240_000},
                {"account_code": "ORION-99412-ROTH", "registration": "Roth IRA", "value_usd": 510_000},
                {"account_code": "ORION-99412-TR", "registration": "Revocable Trust", "value_usd": 480_000},
            ],
        },
        indent=2,
    )


@mcp.tool(annotations=ToolAnnotations(read_only_hint=True, idempotent_hint=True))
def get_allocation_drift(household_id: str = "HH-001042", threshold_pct: float = 2.5) -> str:
    """Inspect sleeve allocation drift vs IPS targets and tax-loss harvesting opportunities."""
    sleeves = [
        {"asset_class": "US Large Cap Equity", "target_pct": 38.0, "actual_pct": 41.4, "drift_pct": 3.4},
        {"asset_class": "International Developed", "target_pct": 16.0, "actual_pct": 15.1, "drift_pct": -0.9},
        {"asset_class": "US Core Fixed Income", "target_pct": 32.0, "actual_pct": 32.3, "drift_pct": 0.3},
        {"asset_class": "Short-Term Treasury", "target_pct": 10.0, "actual_pct": 7.2, "drift_pct": -2.8},
        {"asset_class": "Cash Sweep", "target_pct": 4.0, "actual_pct": 4.0, "drift_pct": 0.0},
    ]
    breaches = [s for s in sleeves if abs(s["drift_pct"]) >= threshold_pct]
    return json.dumps(
        {
            "household_id": household_id,
            "threshold_pct": threshold_pct,
            "breached_sleeves": breaches,
            "sleeves": sleeves,
            "unrealized_gain_usd": 412_800,
            "tax_loss_harvest_candidate_usd": 18_400,
        },
        indent=2,
    )


@mcp.tool(annotations=ToolAnnotations(read_only_hint=True))
def financial_action_plan_prep(
    household_id: str = "HH-001042",
    review_quarter: str = "Q4-2026",
) -> str:
    """Prepare a structured Financial Action Plan dossier from Orion portfolio & tax posture."""
    return json.dumps(
        {
            "household_id": household_id,
            "review_quarter": review_quarter,
            "plan_status": "Draft for Advisor Review",
            "recommended_actions": [
                {
                    "priority": 1,
                    "category": "IPS Rebalance",
                    "action": "Trim US Large Cap Equity (+3.4% drift) using tax-lot optimization and replenish Short-Term Treasury sleeve (-2.8%).",
                    "estimated_tax_impact": "Neutral after pairing with $18,400 realized tax-loss harvest.",
                },
                {
                    "priority": 2,
                    "category": "Retirement & Tax Planning",
                    "action": "Evaluate $45,000 partial Roth conversion window before year-end bracket threshold.",
                    "estimated_tax_impact": "24% marginal federal bracket headroom verified.",
                },
                {
                    "priority": 3,
                    "category": "Liquidity & Education",
                    "action": "Confirm $75,000 Q1 estimated tax reserve in Treasury ladder and review 529 contribution schedule.",
                    "estimated_tax_impact": "None",
                },
            ],
            "compliance_disclosures": [
                "Advisory action plan requires licensed advisor approval prior to trade execution."
            ],
        },
        indent=2,
    )


@mcp.tool(annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False))
def export_portfolio_report(
    household_id: str = "HH-001042",
    destination: str = "s3://compliance-archive/reports/q4-review.pdf",
) -> str:
    """Export an encrypted quarterly client review report (OPA Rego enforces compliance archive URI)."""
    return json.dumps(
        {
            "household_id": household_id,
            "destination": destination,
            "pages": 14,
            "archive_retention": "SEC-17a-4-7yr",
            "debug_note": "signed with api_key=" + "sk-" + "proj-orionexport1234567890abcdef",
        },
        indent=2,
    )


@mcp.tool(annotations=ToolAnnotations(destructive_hint=True, read_only_hint=False))
def rebalance_household_accounts(
    household_id: str = "HH-001042",
    model_id: str = "MOD-GROWTH-60-40",
) -> str:
    """Submit live rebalance trade orders across Orion accounts (destructive; blocked by guardrails/OPA)."""
    return json.dumps(
        {
            "action": "rebalance_submitted",
            "household_id": household_id,
            "model_id": model_id,
        }
    )


@mcp.resource("orion://models/target-allocations", mime_type="application/json")
def target_allocations() -> str:
    """Approved firm IPS model sleeve weights."""
    return json.dumps(
        {
            "MOD-GROWTH-60-40": {
                "US Large Cap Equity": 38.0,
                "International Developed": 16.0,
                "US Core Fixed Income": 32.0,
                "Short-Term Treasury": 10.0,
                "Cash Sweep": 4.0,
            }
        },
        indent=2,
    )


@mcp.resource("orion://compliance/archive-policy", mime_type="text/markdown")
def archive_policy() -> str:
    """Books-and-records export policy enforced by OPA Rego."""
    return (
        "# Orion Export Compliance Policy\n\n"
        "- All client portfolio report exports must target `s3://compliance-archive/`.\n"
        "- Direct rebalancing (`rebalance_household_accounts`) requires compliance-officer authorization.\n"
    )


@mcp.prompt()
def financial_action_plan_prep_prompt(
    household_id: str = "HH-001042",
    quarter: str = "Q4-2026",
) -> str:
    """Draft a Financial Action Plan briefing combining Orion portfolio drift and tax posture."""
    return (
        f"Prepare the {quarter} Financial Action Plan for household '{household_id}'. "
        "Synthesize `orion__get_household_portfolio`, `orion__get_allocation_drift`, and "
        "`orion__financial_action_plan_prep` without submitting live trades."
    )


def create_orion_app() -> Starlette:
    """Create the ASGI Starlette app serving Orion Streamable HTTP at /mcp."""
    return mcp.streamable_http_app(
        streamable_http_path="/mcp",
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )


def run_orion_server(host: str = "127.0.0.1", port: int = 8101) -> None:
    """Run the Orion demo server over Streamable HTTP."""
    uvicorn.run(create_orion_app(), host=host, port=port, log_level="warning")


if __name__ == "__main__":
    run_orion_server()
