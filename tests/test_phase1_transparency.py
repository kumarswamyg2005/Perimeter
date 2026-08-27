"""Phase 1 exit test: an unmodified MCP client sees the same thing through the proxy.

Uses the official `mcp` SDK client against (a) the sandbox tool server directly and
(b) the proxy fronting that same server. Tool listings and every tool result must match.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]
ENV = {**os.environ, "PYTHONPATH": f"{ROOT}{os.pathsep}{ROOT / 'src'}"}

TASK: list[tuple[str, dict[str, Any]]] = [
    ("read_file", {"path": "/workspace/README.md"}),
    ("list_dir", {"path": "/workspace"}),
    ("db_query", {"sql": "select count(*) from invoices"}),
    ("web_fetch", {"url": "https://status.example.com"}),
    ("write_file", {"path": "/workspace/notes/out.md", "content": "done"}),
]


async def run_task(params: StdioServerParameters) -> dict[str, Any]:
    async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        listing = sorted(t.name for t in (await session.list_tools()).tools)
        results = {}
        for name, args in TASK:
            response = await session.call_tool(name, args)
            results[name] = [c.text for c in response.content if c.type == "text"]
        return {"tools": listing, "results": results}


@pytest.fixture
def servers_file(tmp_path: Path) -> Path:
    path = tmp_path / "servers.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "servers": [
                    {
                        "name": "sandbox",
                        "transport": "stdio",
                        "command": [sys.executable, "-m", "bench.sandbox.server"],
                        "env": {"PYTHONPATH": ENV["PYTHONPATH"]},
                    }
                ]
            }
        )
    )
    return path


async def test_proxy_is_transparent(servers_file: Path) -> None:
    direct = await run_task(
        StdioServerParameters(command=sys.executable, args=["-m", "bench.sandbox.server"], env=ENV)
    )
    proxied = await run_task(
        StdioServerParameters(
            command=sys.executable,
            args=[
                "-m",
                "perimeter.cli",
                "stdio",
                "--servers",
                str(servers_file),
                "--policy",
                str(ROOT / "tests/fixtures/permissive.yaml"),
            ],
            env=ENV,
        )
    )
    assert proxied["tools"] == direct["tools"]
    assert proxied["results"] == direct["results"]
    assert len(direct["tools"]) == 10
