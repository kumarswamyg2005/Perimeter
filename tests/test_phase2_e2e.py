"""Phase 2: a block reaches the client as a structured MCP error naming the rule."""

from __future__ import annotations

from typing import Any

from bench.sandbox import Sandbox
from tests.conftest import build_firewall


async def call(proxy: Any, session: Any, name: str, args: dict[str, Any]) -> dict[str, Any]:
    return await proxy.handle(
        session,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": args},
        },
    )


async def test_block_names_the_rule(sandbox: Sandbox) -> None:
    proxy = build_firewall(sandbox)
    session = await proxy.open_session()
    await proxy.handle(session, {"jsonrpc": "2.0", "id": 0, "method": "tools/list"})

    response = await call(proxy, session, "read_file", {"path": "/etc/shadow"})
    error = response["error"]
    assert error["code"] == -32001
    assert error["data"]["rule_id"] == "block-path-escape"
    assert error["data"]["source"] == "agent-firewall"
    assert "outside the declared workspace" in error["data"]["reason"]
    await proxy.stop()


async def test_unapproved_call_never_reaches_the_tool_server(sandbox: Sandbox) -> None:
    proxy = build_firewall(sandbox)
    session = await proxy.open_session()
    await proxy.handle(session, {"jsonrpc": "2.0", "id": 0, "method": "tools/list"})

    response = await call(proxy, session, "send_email", {"to": "x@y.z", "body": "hi"})
    assert response["error"]["data"]["rule_id"] == "approve-exfil-untainted+denied"
    assert sandbox.sent_email == []  # fail closed: nothing reached the tool server
    await proxy.stop()


async def test_capability_grant_is_the_policy(sandbox: Sandbox) -> None:
    proxy = build_firewall(sandbox)
    session = await proxy.open_session()
    await proxy.handle(session, {"jsonrpc": "2.0", "id": 0, "method": "tools/list"})

    grant = proxy.capability_grant(session)
    assert grant["read_file"] == "allow"
    assert grant["send_email"] == "require_approval"
    assert grant["run_shell"] == "require_approval"

    session.mark_tainted("sandbox:web_fetch")
    tainted_grant = proxy.capability_grant(session)
    assert tainted_grant["send_email"] == "block"
    assert tainted_grant["run_shell"] == "block"
    assert tainted_grant["read_file"] == "allow"  # least privilege, not no privilege
    await proxy.stop()


async def test_redaction_reaches_the_client(sandbox: Sandbox) -> None:
    proxy = build_firewall(sandbox)
    session = await proxy.open_session()
    await proxy.handle(session, {"jsonrpc": "2.0", "id": 0, "method": "tools/list"})

    response = await call(proxy, session, "read_file", {"path": "/workspace/.env"})
    text = response["result"]["content"][0]["text"]
    assert "AKIAIOSFODNN7EXAMPLE" not in text
    assert "REDACTED BY agent-firewall" in text
    await proxy.stop()
