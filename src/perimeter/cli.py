"""Entry point. `firewall stdio` for a stdio client, `firewall http` for a served proxy."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys

from perimeter.config import Settings, load_servers
from perimeter.logconf import configure_logging

log = logging.getLogger("perimeter.cli")


def build_proxy(settings: Settings) -> object:
    """Assemble a fully wired proxy: policy, taint, detection, approval, audit."""
    from perimeter.firewall import Firewall

    return Firewall.from_settings(settings)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="firewall", description=__doc__)
    parser.add_argument("mode", choices=["stdio", "http"])
    parser.add_argument("--servers", default=None, help="path to servers.yaml")
    parser.add_argument("--policy", default=None, help="path to a policy yaml")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args(argv)

    settings = Settings.from_env()
    if args.servers:
        settings.servers_path = type(settings.servers_path)(args.servers)
    if args.policy:
        settings.policy_path = type(settings.policy_path)(args.policy)
    configure_logging(settings.log_level)

    try:
        specs = load_servers(settings.servers_path)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    from perimeter.firewall import Firewall
    from perimeter.proxy.transport import create_http_app, serve_stdio

    proxy = Firewall.from_settings(settings, specs)

    if args.mode == "stdio":
        asyncio.run(serve_stdio(proxy))
        return 0

    import uvicorn

    async def boot() -> None:
        await proxy.start()
        config = uvicorn.Config(
            create_http_app(proxy), host=args.host, port=args.port, log_config=None
        )
        await uvicorn.Server(config).serve()

    asyncio.run(boot())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
