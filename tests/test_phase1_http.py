"""Phase 1: both transports work, in both directions.

Runs the sandbox as a streamable-HTTP MCP server, fronts it with a proxy whose upstream
is HTTP, and drives that proxy over its own HTTP endpoint. Constraint 2 of the design.
"""

from __future__ import annotations

import asyncio
import socket
from typing import Any

import httpx
import pytest
import uvicorn
from bench.sandbox import Sandbox
from fastapi import FastAPI, Request

from firewall.firewall import Firewall
from firewall.proxy.session import InMemorySessionStore
from firewall.proxy.transport import ServerSpec, create_http_app


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
async def sandbox_http() -> Any:
    sandbox = Sandbox()
    app = FastAPI()

    @app.post("/mcp")
    async def endpoint(request: Request) -> Any:
        return sandbox.dispatch(await request.json()) or {}

    port = free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_config=None))
    task = asyncio.create_task(server.serve())
    for _ in range(200):
        if server.started:
            break
        await asyncio.sleep(0.01)
    yield f"http://127.0.0.1:{port}/mcp", sandbox
    server.should_exit = True
    await task


async def test_http_both_directions(sandbox_http: Any) -> None:
    url, _sandbox = sandbox_http
    proxy = Firewall(
        [ServerSpec(name="sandbox", transport="http", url=url)], InMemorySessionStore()
    )
    await proxy.start()
    app = create_http_app(proxy)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://proxy") as client:
        init = await client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
        session_id = init.headers["Mcp-Session-Id"]
        assert init.json()["result"]["serverInfo"]["name"] == "agent-firewall"

        headers = {"Mcp-Session-Id": session_id}
        listing = await client.post(
            "/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, headers=headers
        )
        assert len(listing.json()["result"]["tools"]) == 10

        call = await client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": "/workspace/README.md"}},
            },
            headers=headers,
        )
        assert "Acme billing" in call.json()["result"]["content"][0]["text"]
    await proxy.stop()
