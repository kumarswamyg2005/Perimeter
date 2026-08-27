"""Frame interception: the one place where a proxied MCP message is inspected.

`Proxy` terminates MCP on both sides. To the client it is a server; to each tool server
it is a client. Every decision it makes carries a rule id, from the first commit onward,
because an unexplainable decision is a bug.
"""

from __future__ import annotations

import logging
import secrets
import time
from typing import Any, Literal

from pydantic import BaseModel, Field

from firewall.proxy.session import ClientInfo, Session, SessionStore, ToolInfo
from firewall.proxy.transport import (
    PROTOCOL_VERSION,
    JSONRPCMessage,
    ServerSpec,
    UpstreamClient,
    UpstreamError,
)

log = logging.getLogger("firewall.interceptor")

INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INTERNAL_ERROR = -32603
POLICY_BLOCK = -32001
"""Implementation-defined JSON-RPC error code for a firewall block."""


class Decision(BaseModel):
    """What the proxy does with one call, and which rule said so."""

    action: Literal["allow", "block", "redact", "require_approval"]
    rule_id: str
    reason: str | None = None
    taint: bool = False
    detector_score: float = 0.0
    detector_tags: list[str] = Field(default_factory=list)


class PendingCall(BaseModel):
    """A forwarded `tools/call` awaiting its result."""

    correlation_id: str
    session_id: str
    server: str
    tool: str
    tool_class: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    started_at: float = 0.0


def new_correlation_id() -> str:
    """Fresh id tying a request frame to its result frame across the audit log."""
    return secrets.token_hex(8)


def error_frame(
    request_id: str | int | None, code: int, message: str, rule_id: str, reason: str | None = None
) -> JSONRPCMessage:
    """Build the JSON-RPC error returned for a blocked call.

    `data.rule_id` is mandatory: a block the operator cannot trace to a rule is not an
    explainable decision.
    """
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {
            "code": code,
            "message": message,
            "data": {"rule_id": rule_id, "reason": reason, "source": "agent-firewall"},
        },
    }


class Proxy:
    """Fronts one or more tool servers for any MCP client.

    Phase 1 forwards everything and records `passthrough` decisions. Later phases inject
    a policy engine, taint tracker, detector and approval broker through `configure`.
    """

    def __init__(self, specs: list[ServerSpec], sessions: SessionStore) -> None:
        self.specs = specs
        self.sessions = sessions
        self.upstreams: dict[str, UpstreamClient] = {}
        self.tool_owner: dict[str, str] = {}
        self._pending: dict[str, PendingCall] = {}
        self._started = False

    async def start(self) -> None:
        """Connect and handshake every configured tool server."""
        if self._started:
            return
        for spec in self.specs:
            client = UpstreamClient(spec)
            await client.start()
            self.upstreams[spec.name] = client
            log.info("upstream ready", extra={"server": spec.name, "transport": spec.transport})
        self._started = True

    async def stop(self) -> None:
        for client in self.upstreams.values():
            await client.aclose()
        self.upstreams.clear()
        self._started = False

    async def open_session(self, ttl_seconds: int = 3600) -> Session:
        await self.start()
        session = await self.sessions.create(ttl_seconds)
        log.info("session open", extra={"session_id": session.id})
        return session

    async def close_session(self, session: Session) -> None:
        await self.sessions.revoke(session.id)
        log.info(
            "session close",
            extra={
                "session_id": session.id,
                "calls": session.call_count,
                "tainted": session.tainted,
            },
        )

    # --- dispatch ---------------------------------------------------------

    async def handle(self, session: Session, frame: JSONRPCMessage) -> JSONRPCMessage | None:
        """Handle one client frame. Returns the response, or None for a notification."""
        method = frame.get("method")
        request_id = frame.get("id")
        correlation_id = new_correlation_id()
        if method is None:
            return error_frame(request_id, INVALID_REQUEST, "missing method", "malformed-frame")
        if request_id is None:
            await self._handle_notification(session, method, frame.get("params") or {})
            return None
        log.info(
            "client request",
            extra={"session_id": session.id, "correlation_id": correlation_id, "method": method},
        )
        params = frame.get("params") or {}
        try:
            if method == "initialize":
                result = await self._handle_initialize(session, params)
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = await self._handle_tools_list(session)
            elif method == "tools/call":
                return await self._handle_tools_call(session, request_id, params, correlation_id)
            else:
                result = await self._forward_any(method, params)
        except UpstreamError as exc:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": exc.code, "message": exc.message, "data": exc.data},
            }
        except NoSuchMethod:
            return error_frame(request_id, METHOD_NOT_FOUND, f"unknown method {method}", "no-route")
        except Exception as exc:  # noqa: BLE001 - never leak a traceback to the client
            log.exception("proxy failure", extra={"correlation_id": correlation_id})
            return error_frame(request_id, INTERNAL_ERROR, str(exc), "proxy-error")
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    async def _handle_notification(
        self, session: Session, method: str, params: dict[str, Any]
    ) -> None:
        """Forward client notifications to every upstream that might care."""
        if method == "notifications/initialized":
            return
        for client in self.upstreams.values():
            try:
                await client.notify(method, params)
            except Exception:  # noqa: BLE001
                log.warning("notification drop", extra={"server": client.name, "method": method})

    async def _handle_initialize(self, session: Session, params: dict[str, Any]) -> Any:
        """Record the client's declared identity, then answer with merged capabilities."""
        info = params.get("clientInfo") or {}
        session.client = ClientInfo(
            name=info.get("name", "unknown"),
            version=info.get("version", "unknown"),
            protocol_version=params.get("protocolVersion", "unknown"),
        )
        await self.sessions.save(session)
        capabilities: dict[str, Any] = {"tools": {"listChanged": False}}
        for client in self.upstreams.values():
            for key, value in client.capabilities.items():
                if key not in capabilities:
                    capabilities[key] = value
        return {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": capabilities,
            "serverInfo": {"name": "agent-firewall", "version": "0.1.0"},
            "instructions": "Tool calls are mediated by agent-firewall.",
        }

    async def _handle_tools_list(self, session: Session) -> Any:
        """Fan out to every upstream, merge, and record what each tool is."""
        merged: list[dict[str, Any]] = []
        for client in self.upstreams.values():
            try:
                result = await client.request("tools/list", {})
            except (UpstreamError, Exception):  # noqa: BLE001
                log.warning("tools/list failed", extra={"server": client.name})
                continue
            for tool in result.get("tools", []):
                name = tool["name"]
                if name in self.tool_owner and self.tool_owner[name] != client.name:
                    log.warning(
                        "tool name collision, keeping first",
                        extra={"tool": name, "kept": self.tool_owner[name], "dropped": client.name},
                    )
                    continue
                self.tool_owner[name] = client.name
                session.tools[name] = self._describe_tool(client.name, tool)
                merged.append(tool)
        await self.sessions.save(session)
        return {"tools": merged}

    def _describe_tool(self, server: str, tool: dict[str, Any]) -> ToolInfo:
        """Build the registry entry. Phase 2 replaces the class with a real inference."""
        schema = tool.get("inputSchema") or {}
        return ToolInfo(
            name=tool["name"],
            server=server,
            description=tool.get("description", ""),
            schema_keys=sorted((schema.get("properties") or {}).keys()),
        )

    async def _handle_tools_call(
        self,
        session: Session,
        request_id: str | int,
        params: dict[str, Any],
        correlation_id: str,
    ) -> JSONRPCMessage:
        """Route a tool call to its owning upstream and correlate the result."""
        name = params.get("name", "")
        server = self.tool_owner.get(name)
        if server is None:
            await self._handle_tools_list(session)
            server = self.tool_owner.get(name)
        if server is None:
            return error_frame(request_id, METHOD_NOT_FOUND, f"unknown tool {name}", "no-route")
        info = session.tools.get(name)
        pending = PendingCall(
            correlation_id=correlation_id,
            session_id=session.id,
            server=server,
            tool=name,
            tool_class=info.tool_class if info else "EXEC",
            arguments=params.get("arguments") or {},
            started_at=time.perf_counter(),
        )
        self._pending[correlation_id] = pending
        decision = await self.decide_request(session, pending)
        if decision.action == "block":
            self._pending.pop(correlation_id, None)
            return error_frame(
                request_id,
                POLICY_BLOCK,
                f"blocked by agent-firewall rule {decision.rule_id}",
                decision.rule_id,
                decision.reason,
            )
        try:
            result = await self.upstreams[server].request("tools/call", params)
        except UpstreamError as exc:
            self._pending.pop(correlation_id, None)
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": exc.code, "message": exc.message, "data": exc.data},
            }
        finally:
            session.call_count += 1
        result = await self.decide_result(session, pending, result)
        self._pending.pop(correlation_id, None)
        await self.sessions.save(session)
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    async def _forward_any(self, method: str, params: dict[str, Any]) -> Any:
        """Forward an unrecognised method to the first upstream that answers it."""
        last: Exception | None = None
        for client in self.upstreams.values():
            try:
                return await client.request(method, params)
            except UpstreamError as exc:
                if exc.code != METHOD_NOT_FOUND:
                    raise
                last = exc
        raise NoSuchMethod(method) from last

    # --- mediation hooks (Phase 1: passthrough) ---------------------------

    async def decide_request(self, session: Session, call: PendingCall) -> Decision:
        """Decide what happens to an outbound tool call. Phase 2 overrides this."""
        return Decision(action="allow", rule_id="passthrough")

    async def decide_result(
        self, session: Session, call: PendingCall, result: Any
    ) -> Any:
        """Inspect and possibly rewrite a tool result. Phase 3 overrides this."""
        return result


class NoSuchMethod(RuntimeError):
    """No configured upstream implements this method."""
