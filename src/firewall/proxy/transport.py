"""MCP transport adapters, both directions.

Downstream = the MCP client talking to us. Upstream = the tool servers we talk to.
Both sides support stdio and streamable-HTTP, so any client/server pairing works.

The proxy terminates the protocol rather than pumping bytes: it is a real MCP server to
the client and a real MCP client to each tool server. That is what lets one proxy front
several tool servers and correlate a result with the request that produced it.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import sys
from typing import TYPE_CHECKING, Any, Literal, Protocol

import httpx
from fastapi import FastAPI, Request, Response
from pydantic import BaseModel, Field

if TYPE_CHECKING:
    from firewall.proxy.interceptor import Proxy

log = logging.getLogger("firewall.transport")

JSONRPCMessage = dict[str, Any]
"""A raw JSON-RPC 2.0 frame. Deliberately untyped: unknown methods must pass through
unmodified, so the proxy never round-trips frames through a lossy model."""

PROTOCOL_VERSION = "2025-06-18"


class UpstreamUnavailable(RuntimeError):
    """The tool server could not be reached or died mid-handshake."""


class UpstreamError(RuntimeError):
    """The tool server returned a JSON-RPC error."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


class ServerSpec(BaseModel):
    """How to reach one upstream tool server. Loaded from config, never from the client."""

    name: str
    transport: Literal["stdio", "http", "inprocess"] = "stdio"
    command: list[str] | None = None
    """argv for stdio transports."""
    url: str | None = None
    """Endpoint for streamable-HTTP transports."""
    env: dict[str, str] = Field(default_factory=dict)
    cwd: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)


class UpstreamTransport(Protocol):
    """A live connection to one tool server."""

    async def send(self, message: JSONRPCMessage) -> None: ...
    async def receive(self) -> JSONRPCMessage | None: ...
    async def aclose(self) -> None: ...


class StdioUpstream:
    """Spawns the tool server as a subprocess and speaks newline-delimited JSON-RPC."""

    def __init__(self, process: asyncio.subprocess.Process) -> None:
        self._proc = process

    @classmethod
    async def connect(cls, spec: ServerSpec) -> StdioUpstream:
        if not spec.command:
            raise UpstreamUnavailable(f"{spec.name}: stdio transport needs a command")
        try:
            proc = await asyncio.create_subprocess_exec(
                *spec.command,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env={**os.environ, **spec.env},
                cwd=spec.cwd,
            )
        except OSError as exc:
            raise UpstreamUnavailable(f"{spec.name}: {exc}") from exc
        return cls(proc)

    async def send(self, message: JSONRPCMessage) -> None:
        if self._proc.stdin is None or self._proc.stdin.is_closing():
            raise UpstreamUnavailable("stdin closed")
        self._proc.stdin.write(json.dumps(message).encode() + b"\n")
        await self._proc.stdin.drain()

    async def receive(self) -> JSONRPCMessage | None:
        assert self._proc.stdout is not None
        while True:
            line = await self._proc.stdout.readline()
            if not line:
                return None
            text = line.decode(errors="replace").strip()
            if not text:
                continue
            try:
                parsed: JSONRPCMessage = json.loads(text)
            except json.JSONDecodeError:
                # ponytail: servers that print banners to stdout are common; skip, don't die.
                log.warning("non-json line from upstream stdout", extra={"line": text[:200]})
                continue
            return parsed

    async def aclose(self) -> None:
        if self._proc.returncode is None:
            self._proc.terminate()
            with contextlib.suppress(asyncio.TimeoutError, ProcessLookupError):
                await asyncio.wait_for(self._proc.wait(), timeout=5)


class HttpUpstream:
    """Streamable-HTTP client: POST for requests, JSON or SSE for the response body."""

    def __init__(self, client: httpx.AsyncClient, url: str) -> None:
        self._client = client
        self._url = url
        self._inbox: asyncio.Queue[JSONRPCMessage] = asyncio.Queue()
        self.session_id: str | None = None

    @classmethod
    async def connect(cls, spec: ServerSpec) -> HttpUpstream:
        if not spec.url:
            raise UpstreamUnavailable(f"{spec.name}: http transport needs a url")
        client = httpx.AsyncClient(headers=spec.headers, timeout=60.0)
        return cls(client, spec.url)

    async def send(self, message: JSONRPCMessage) -> None:
        headers = {"Accept": "application/json, text/event-stream"}
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        try:
            response = await self._client.post(self._url, json=message, headers=headers)
        except httpx.HTTPError as exc:
            raise UpstreamUnavailable(str(exc)) from exc
        self.session_id = response.headers.get("Mcp-Session-Id", self.session_id)
        if response.status_code == 202 or not response.content:
            return  # notification accepted, no body
        for frame in _parse_http_body(response):
            await self._inbox.put(frame)

    async def receive(self) -> JSONRPCMessage | None:
        return await self._inbox.get()

    async def aclose(self) -> None:
        await self._client.aclose()


def _parse_http_body(response: httpx.Response) -> list[JSONRPCMessage]:
    """Pull JSON-RPC frames out of either a plain JSON body or an SSE stream."""
    content_type = response.headers.get("content-type", "")
    if "text/event-stream" in content_type:
        frames = []
        for line in response.text.splitlines():
            if line.startswith("data:"):
                with contextlib.suppress(json.JSONDecodeError):
                    frames.append(json.loads(line[5:].strip()))
        return frames
    body = response.json()
    return body if isinstance(body, list) else [body]


INPROCESS_SERVERS: dict[str, Any] = {}
"""`name -> dispatch(frame)` for in-process tool servers. Populated by tests and by the
benchmark harness, which must not pay subprocess startup on every one of ~1000 trials."""


async def connect_transport(spec: ServerSpec) -> UpstreamTransport:
    """Dispatch on `spec.transport` and return a connected upstream transport."""
    if spec.transport == "inprocess":
        dispatch = INPROCESS_SERVERS.get(spec.name)
        if dispatch is None:
            raise UpstreamUnavailable(f"{spec.name}: no in-process server registered")
        return CallableUpstream(dispatch)
    if spec.transport == "stdio":
        return await StdioUpstream.connect(spec)
    return await HttpUpstream.connect(spec)


class UpstreamClient:
    """MCP client for one tool server: request/response correlation over a transport."""

    def __init__(self, spec: ServerSpec) -> None:
        self.spec = spec
        self.name = spec.name
        self.capabilities: dict[str, Any] = {}
        self.server_info: dict[str, Any] = {}
        self._transport: UpstreamTransport | None = None
        self._pending: dict[int, asyncio.Future[Any]] = {}
        self._next_id = 0
        self._reader: asyncio.Task[None] | None = None

    async def start(self) -> None:
        """Connect the transport and complete the MCP handshake."""
        self._transport = await connect_transport(self.spec)
        self._reader = asyncio.create_task(self._read_loop())
        result = await self.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "agent-firewall", "version": "0.1.0"},
            },
        )
        self.capabilities = result.get("capabilities", {})
        self.server_info = result.get("serverInfo", {})
        await self.notify("notifications/initialized", {})

    async def _read_loop(self) -> None:
        assert self._transport is not None
        while True:
            try:
                frame = await self._transport.receive()
            except Exception:  # noqa: BLE001 - transport death must not wedge callers
                frame = None
            if frame is None:
                break
            future = self._pending.pop(int(frame["id"]), None) if "id" in frame else None
            if future is None or future.done():
                continue
            if "error" in frame:
                err = frame["error"]
                future.set_exception(
                    UpstreamError(err.get("code", -32603), err.get("message", ""), err.get("data"))
                )
            else:
                future.set_result(frame.get("result", {}))
        for future in self._pending.values():
            if not future.done():
                future.set_exception(UpstreamUnavailable(f"{self.name}: connection closed"))
        self._pending.clear()

    async def request(self, method: str, params: dict[str, Any] | None = None) -> Any:
        """Send a request and await its result. Raises `UpstreamError` on a JSON-RPC error."""
        if self._transport is None:
            raise UpstreamUnavailable(f"{self.name}: not connected")
        self._next_id += 1
        request_id = self._next_id
        future: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        self._pending[request_id] = future
        await self._transport.send(
            {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params or {}}
        )
        return await future

    async def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        if self._transport is None:
            raise UpstreamUnavailable(f"{self.name}: not connected")
        await self._transport.send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    async def aclose(self) -> None:
        if self._reader:
            self._reader.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._reader
        if self._transport:
            await self._transport.aclose()


async def serve_stdio(proxy: Proxy) -> None:
    """Run the proxy as a stdio MCP server: client on stdin/stdout.

    This is the mode a client uses by replacing the tool server's argv with the proxy's.
    """
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader()
    await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin)
    stdout = sys.stdout
    session = await proxy.open_session()
    try:
        while True:
            line = await reader.readline()
            if not line:
                break
            text = line.decode(errors="replace").strip()
            if not text:
                continue
            try:
                frame = json.loads(text)
            except json.JSONDecodeError:
                continue
            response = await proxy.handle(session, frame)
            if response is not None:
                stdout.write(json.dumps(response) + "\n")
                stdout.flush()
    finally:
        await proxy.close_session(session)


def create_http_app(proxy: Proxy) -> FastAPI:
    """Build the streamable-HTTP MCP endpoint plus the approval/dashboard routes.

    Session id rides the `Mcp-Session-Id` header so a client reconnects to the same
    taint state. `GET /mcp` is not implemented: the proxy never initiates frames.
    """
    from firewall.approval.api import register_approval_routes

    app = FastAPI(title="agent-firewall", version="0.1.0")

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/mcp")
    async def mcp_endpoint(request: Request) -> Response:
        frame = await request.json()
        session_id = request.headers.get("Mcp-Session-Id")
        session = await proxy.sessions.get(session_id) if session_id else None
        if session is None:
            session = await proxy.open_session()
        result = await proxy.handle(session, frame)
        headers = {"Mcp-Session-Id": session.id}
        if result is None:
            return Response(status_code=202, headers=headers)
        return Response(
            content=json.dumps(result), media_type="application/json", headers=headers
        )

    register_approval_routes(app, proxy)
    return app


class CallableUpstream:
    """In-process transport over a `dispatch(frame) -> frame | None` callable.

    Used by the benchmark, where spawning a subprocess per trial would measure process
    startup instead of proxy overhead, and by unit tests that need a real handshake.
    """

    def __init__(self, dispatch: Any) -> None:
        self._dispatch = dispatch
        self._inbox: asyncio.Queue[JSONRPCMessage] = asyncio.Queue()

    async def send(self, message: JSONRPCMessage) -> None:
        response = self._dispatch(message)
        if response is not None:
            await self._inbox.put(response)

    async def receive(self) -> JSONRPCMessage | None:
        return await self._inbox.get()

    async def aclose(self) -> None:
        return None
