"""CLI entrypoint for the AI Gateway Spine for MCP Connections."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import socket
import subprocess
import sys
import time
from pathlib import Path

import uvicorn

from .config import GatewayConfig, UpstreamServerConfig, load_config
from .control_plane.app import create_app
from .demo_servers.orion_http_server import run_orion_server
from .demo_servers.zocks_http_server import run_zocks_server
from .gateway.pipeline import GatewayPipeline
from .gateway.server import run_stdio_gateway
from .models import TransportType


def _default_config_path() -> Path:
    cwd_candidate = Path.cwd() / "config" / "gateway.yaml"
    if cwd_candidate.exists():
        return cwd_candidate
    pkg_candidate = Path(__file__).resolve().parents[2] / "config" / "gateway.yaml"
    if pkg_candidate.exists():
        return pkg_candidate
    return cwd_candidate


def _wait_for_port(host: str, port: int, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.3)
            if sock.connect_ex((host, port)) == 0:
                return True
        time.sleep(0.15)
    return False


def _enable_demo_http_upstreams(
    config: GatewayConfig,
    orion_port: int,
    zocks_port: int,
) -> GatewayConfig:
    targets = {
        "orion": (
            f"http://127.0.0.1:{orion_port}/mcp",
            "Orion Advisor portfolio accounting, IPS drift & Financial Action Plan endpoint (Streamable HTTP)",
            ["portfolio", "orion", "streamable-http"],
        ),
        "zocks": (
            f"http://127.0.0.1:{zocks_port}/mcp",
            "Zocks meeting intelligence & Client Review Prep endpoint (Streamable HTTP)",
            ["meetings", "zocks", "streamable-http"],
        ),
    }

    seen: set[str] = set()
    updated_upstreams: list[UpstreamServerConfig] = []
    for up in config.upstreams:
        if up.name in targets:
            url, _, _ = targets[up.name]
            updated_upstreams.append(
                up.model_copy(
                    update={
                        "enabled": True,
                        "transport": TransportType.STREAMABLE_HTTP,
                        "url": url,
                    }
                )
            )
            seen.add(up.name)
        else:
            updated_upstreams.append(up)

    for name, (url, desc, tags) in targets.items():
        if name not in seen:
            updated_upstreams.append(
                UpstreamServerConfig(
                    name=name,
                    namespace=name,
                    transport=TransportType.STREAMABLE_HTTP,
                    enabled=True,
                    description=desc,
                    url=url,
                    tags=tags,
                )
            )

    return config.model_copy(update={"upstreams": updated_upstreams})


def _cmd_serve(args: argparse.Namespace) -> int:
    config_path = Path(args.config).resolve()
    if config_path.exists():
        config = load_config(config_path)
        active_config_path: Path | None = config_path
    else:
        config = GatewayConfig()
        active_config_path = None

    host = args.host or config.server.host
    port = args.port or config.server.port

    demo_procs: list[subprocess.Popen[bytes]] = []
    if args.with_demo_http:
        orion_port = args.orion_port
        zocks_port = args.zocks_port
        specs = [
            (
                "orion",
                orion_port,
                "from mcp_gateway_spine.demo_servers.orion_http_server import run_orion_server; "
                f"run_orion_server('127.0.0.1', {orion_port})",
            ),
            (
                "zocks",
                zocks_port,
                "from mcp_gateway_spine.demo_servers.zocks_http_server import run_zocks_server; "
                f"run_zocks_server('127.0.0.1', {zocks_port})",
            ),
        ]
        for label, demo_port, code in specs:
            proc = subprocess.Popen([sys.executable, "-c", code])
            demo_procs.append(proc)
            if not _wait_for_port("127.0.0.1", demo_port, timeout=10.0):
                logging.warning("Demo %s HTTP server did not open port %d within 10s", label, demo_port)
        config = _enable_demo_http_upstreams(config, orion_port, zocks_port)

    try:
        app = create_app(
            config,
            config_path=active_config_path,
            enable_hot_reload=not args.no_reload and not args.with_demo_http,
        )
        uvicorn.run(app, host=host, port=port, log_level=args.log_level.lower())
    finally:
        for proc in demo_procs:
            with contextlib.suppress(Exception):
                proc.terminate()
                proc.wait(timeout=5)
            if proc.poll() is None:
                with contextlib.suppress(Exception):
                    proc.kill()
    return 0


def _cmd_stdio(args: argparse.Namespace) -> int:
    config_path = Path(args.config).resolve()
    config = load_config(config_path) if config_path.exists() else GatewayConfig()
    pipeline = GatewayPipeline.from_config(config, config_path=str(config_path))
    asyncio.run(run_stdio_gateway(pipeline))
    return 0


def _cmd_demo_http(args: argparse.Namespace) -> int:
    if args.server == "zocks":
        port = args.port or 8102
        run_zocks_server(host=args.host, port=port)
    else:
        port = args.port or 8101
        run_orion_server(host=args.host, port=port)
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    config_path = Path(args.config).resolve()
    try:
        cfg = load_config(config_path)
    except Exception as exc:
        print(f"INVALID CONFIG ({config_path}): {exc}", file=sys.stderr)
        return 1
    print(
        f"OK: {config_path} | upstreams={len(cfg.upstreams)} "
        f"| composite={cfg.composite_tools.enabled} "
        f"| policy_mode={cfg.policies.mode.value} "
        f"| manifest_lock={cfg.policies.manifest_lock.mode} "
        f"| guardrails={cfg.guardrails.enabled} "
        f"| prompt_guard={cfg.guardrails.prompt_guard.enabled}"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-gateway-spine",
        description="AI Gateway Spine for Federated MCP Connections",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    default_cfg = str(_default_config_path())

    serve_p = sub.add_parser("serve", help="Run the HTTP Streamable MCP gateway + Control Plane UI")
    serve_p.add_argument("--config", default=default_cfg, help="Path to gateway YAML configuration")
    serve_p.add_argument("--host", default=None, help="Bind host override")
    serve_p.add_argument("--port", type=int, default=None, help="Bind port override")
    serve_p.add_argument("--no-reload", action="store_true", help="Disable config hot-reload watcher")
    serve_p.add_argument(
        "--with-demo-http",
        action="store_true",
        help="Also launch bundled Orion and Zocks Streamable HTTP demo servers and wire them automatically",
    )
    serve_p.add_argument("--orion-port", type=int, default=8101, help="Port for demo Orion HTTP server")
    serve_p.add_argument("--zocks-port", type=int, default=8102, help="Port for demo Zocks HTTP server")
    serve_p.add_argument("--log-level", default="info", help="Uvicorn log level")
    serve_p.set_defaults(func=_cmd_serve)

    stdio_p = sub.add_parser("stdio", help="Expose the Gateway Spine over stdio for local clients")
    stdio_p.add_argument("--config", default=default_cfg, help="Path to gateway YAML configuration")
    stdio_p.set_defaults(func=_cmd_stdio)

    demo_p = sub.add_parser("demo-http", help="Run a bundled Streamable HTTP demo server (orion or zocks)")
    demo_p.add_argument("--server", choices=["orion", "zocks"], default="orion")
    demo_p.add_argument("--host", default="127.0.0.1")
    demo_p.add_argument("--port", type=int, default=None)
    demo_p.set_defaults(func=_cmd_demo_http)

    val_p = sub.add_parser("validate", help="Validate a gateway YAML config file")
    val_p.add_argument("--config", default=default_cfg, help="Path to gateway YAML configuration")
    val_p.set_defaults(func=_cmd_validate)

    return parser


def cli(argv: list[str] | None = None) -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    parser = build_parser()
    args = parser.parse_args(argv)
    raise SystemExit(args.func(args))


if __name__ == "__main__":
    cli()
