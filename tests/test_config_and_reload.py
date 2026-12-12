"""Tests for YAML config loading, placeholder expansion, validation, and hot-reload."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from mcp_gateway_spine.config import GatewayConfig, load_config, save_config
from mcp_gateway_spine.hot_reload import ConfigReloader
from mcp_gateway_spine.models import PolicyMode


def test_load_config_expands_env_and_python_placeholders(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GW_TEST_HOST", "0.0.0.0")
    cfg_file = tmp_path / "gateway.yaml"
    cfg_file.write_text(
        """
server:
  host: "${GW_TEST_HOST}"
  port: 9090
upstreams:
  - name: salesforce
    transport: stdio
    command: "${PYTHON}"
    args: ["-m", "mcp_gateway_spine.demo_servers.salesforce_stdio_server"]
    url: "${UNSET_VAR:-http://127.0.0.1:8101/mcp}"
""".strip(),
        encoding="utf-8",
    )

    cfg = load_config(cfg_file)
    assert cfg.server.host == "0.0.0.0"
    assert cfg.server.port == 9090
    assert cfg.upstreams[0].command == sys.executable
    assert cfg.upstreams[0].url == "http://127.0.0.1:8101/mcp"


def test_save_config_round_trip(tmp_path: Path) -> None:
    cfg = GatewayConfig()
    out_path = tmp_path / "saved.yaml"
    save_config(cfg, out_path)
    reloaded = load_config(out_path)
    assert reloaded.server.name == cfg.server.name
    assert reloaded.policies.mode == cfg.policies.mode


async def test_config_reloader_applies_valid_and_rejects_invalid_yaml(tmp_path: Path) -> None:
    cfg_file = tmp_path / "gateway.yaml"
    cfg_file.write_text(
        """
policies:
  mode: enforce
""".strip(),
        encoding="utf-8",
    )

    applied: list[GatewayConfig] = []

    async def on_reload(new_cfg: GatewayConfig) -> None:
        applied.append(new_cfg)

    reloader = ConfigReloader(cfg_file, on_reload)

    # Valid change
    cfg_file.write_text(
        """
policies:
  mode: audit_only
""".strip(),
        encoding="utf-8",
    )
    ok, err = await reloader.reload_now()
    assert ok is True
    assert err is None
    assert len(applied) == 1
    assert applied[-1].policies.mode == PolicyMode.AUDIT_ONLY

    # Invalid YAML must be rejected without crashing or clearing applied state
    cfg_file.write_text("policies:\n  mode: [unclosed", encoding="utf-8")
    ok_bad, err_bad = await reloader.reload_now()
    assert ok_bad is False
    assert err_bad is not None
    assert len(applied) == 1
