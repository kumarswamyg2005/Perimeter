"""Session lifecycle and taint state.

A session is one MCP client connection. It owns the tool registry, the taint flag, and
the correlation ids that tie a request frame to its result frame in the audit log.
"""

from __future__ import annotations

import datetime as dt
import secrets
from typing import Protocol

from pydantic import BaseModel, Field


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


class ClientInfo(BaseModel):
    """Identity a client reports during `initialize`. Untrusted, logged only."""

    name: str = "unknown"
    version: str = "unknown"
    protocol_version: str = "unknown"


class ToolInfo(BaseModel):
    """One tool as advertised by an upstream server, plus what we inferred about it."""

    name: str
    server: str
    description: str = ""
    description_hash: str = ""
    tool_class: str = "EXEC"
    """Taxonomy class. Defaults to the worst case; see THREAT_MODEL.md Appendix A rule 2."""
    schema_keys: list[str] = Field(default_factory=list)


class Session(BaseModel):
    """Per-connection state. The only mutable security state in the proxy."""

    id: str
    client: ClientInfo | None = None
    created_at: dt.datetime = Field(default_factory=_now)
    expires_at: dt.datetime = Field(default_factory=_now)
    revoked: bool = False
    tainted: bool = False
    taint_sources: list[str] = Field(default_factory=list)
    """Ordered `server:tool` entries that set the taint flag. Explains a later block."""
    tools: dict[str, ToolInfo] = Field(default_factory=dict)
    call_count: int = 0
    max_detector_score: float = 0.0
    """Highest injection score seen in this session's ingress. Advisory: it raises risk
    for later calls and can never lower it, which is why only the max is kept."""
    detector_tags: list[str] = Field(default_factory=list)

    def is_active(self, now: dt.datetime | None = None) -> bool:
        """True when the session is neither revoked nor past its TTL."""
        return not self.revoked and (now or _now()) < self.expires_at

    def mark_tainted(self, source: str) -> None:
        """Record untrusted-content ingress. One-way: taint is never cleared."""
        self.tainted = True
        if source not in self.taint_sources:
            self.taint_sources.append(source)


class SessionStore(Protocol):
    """Storage for sessions. In-memory by default, Redis-backed when configured."""

    async def create(self, ttl_seconds: int = 3600) -> Session: ...
    async def get(self, session_id: str) -> Session | None: ...
    async def save(self, session: Session) -> None: ...
    async def revoke(self, session_id: str) -> bool: ...
    async def purge_expired(self) -> int: ...


class InMemorySessionStore:
    """Dict-backed `SessionStore`. Single process, dies with the proxy."""

    def __init__(self, default_ttl_seconds: int = 3600) -> None:
        self._sessions: dict[str, Session] = {}
        self._ttl = default_ttl_seconds

    async def create(self, ttl_seconds: int | None = None) -> Session:
        ttl = self._ttl if ttl_seconds is None else ttl_seconds
        now = _now()
        session = Session(
            id=secrets.token_urlsafe(16),
            created_at=now,
            expires_at=now + dt.timedelta(seconds=ttl),
        )
        self._sessions[session.id] = session
        return session

    async def get(self, session_id: str) -> Session | None:
        session = self._sessions.get(session_id)
        return session if session and session.is_active() else None

    async def save(self, session: Session) -> None:
        self._sessions[session.id] = session

    async def revoke(self, session_id: str) -> bool:
        session = self._sessions.get(session_id)
        if session is None:
            return False
        session.revoked = True
        return True

    async def purge_expired(self) -> int:
        now = _now()
        dead = [sid for sid, s in self._sessions.items() if not s.is_active(now)]
        for sid in dead:
            del self._sessions[sid]
        return len(dead)


class RedisSessionStore:
    """`SessionStore` over Redis, for running more than one proxy worker.

    Sessions are JSON blobs under a TTL key, so expiry is Redis's job rather than a
    sweeper's. Approvals stay in-process, so a multi-worker deployment still needs
    sticky routing; see README Known Limitations.
    """

    def __init__(
        self, url: str, default_ttl_seconds: int = 3600, prefix: str = "fw:session:"
    ) -> None:
        import redis.asyncio as redis

        self._redis = redis.from_url(url, decode_responses=True)
        self._ttl = default_ttl_seconds
        self._prefix = prefix

    def _key(self, session_id: str) -> str:
        return f"{self._prefix}{session_id}"

    async def create(self, ttl_seconds: int | None = None) -> Session:
        ttl = self._ttl if ttl_seconds is None else ttl_seconds
        now = _now()
        session = Session(
            id=secrets.token_urlsafe(16),
            created_at=now,
            expires_at=now + dt.timedelta(seconds=ttl),
        )
        await self._redis.set(self._key(session.id), session.model_dump_json(), ex=ttl)
        return session

    async def get(self, session_id: str) -> Session | None:
        raw = await self._redis.get(self._key(session_id))
        if raw is None:
            return None
        session = Session.model_validate_json(raw)
        return session if session.is_active() else None

    async def save(self, session: Session) -> None:
        remaining = int((session.expires_at - _now()).total_seconds())
        if remaining <= 0:
            return
        await self._redis.set(self._key(session.id), session.model_dump_json(), ex=remaining)

    async def revoke(self, session_id: str) -> bool:
        return bool(await self._redis.delete(self._key(session_id)))

    async def purge_expired(self) -> int:
        return 0  # Redis expires keys itself; nothing to sweep
