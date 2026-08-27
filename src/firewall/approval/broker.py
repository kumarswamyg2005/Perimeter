"""Human-in-the-loop approval queue.

Deny-by-default on timeout. An approval queue whose timeout allows is a delay, not a
control, which is why `policy/rules.py` refuses to load `on_timeout: allow`.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
import secrets
from typing import Any

from pydantic import BaseModel, Field

log = logging.getLogger("firewall.approval")


class ApprovalRequest(BaseModel):
    """One held call, as the operator sees it in the dashboard."""

    id: str
    session_id: str
    correlation_id: str
    server: str
    tool: str
    tool_class: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    rule_id: str
    reason: str | None = None
    risk_factors: list[str] = Field(default_factory=list)
    detector_score: float = 0.0
    detector_tags: list[str] = Field(default_factory=list)
    taint_sources: list[str] = Field(default_factory=list)
    created_at: dt.datetime
    expires_at: dt.datetime


class Verdict(BaseModel):
    approved: bool
    actor: str
    at: dt.datetime


class ApprovalBroker:
    """In-process queue. One proxy worker owns its own pending set.

    Multi-worker deployments need sticky sessions; see README Known Limitations.
    """

    def __init__(self, ttl_seconds: int = 300, auto: bool | None = None) -> None:
        self.ttl_seconds = ttl_seconds
        self.auto = auto
        """None = wait for a human. True/False = decide immediately, for tests and the
        benchmark, where 250 payloads cannot each wait five minutes for a click."""
        self._pending: dict[str, ApprovalRequest] = {}
        self._futures: dict[str, asyncio.Future[Verdict]] = {}
        self.decided: list[tuple[ApprovalRequest, Verdict]] = []

    def pending(self) -> list[ApprovalRequest]:
        now = dt.datetime.now(dt.UTC)
        return [r for r in self._pending.values() if r.expires_at > now]

    async def ask(self, request: ApprovalRequest) -> Verdict:
        """Hold the call until a human decides or the TTL expires."""
        if self.auto is not None:
            verdict = Verdict(approved=self.auto, actor="auto", at=dt.datetime.now(dt.UTC))
            self.decided.append((request, verdict))
            return verdict

        future: asyncio.Future[Verdict] = asyncio.get_running_loop().create_future()
        self._pending[request.id] = request
        self._futures[request.id] = future
        log.info(
            "approval requested",
            extra={
                "approval_id": request.id,
                "tool": f"{request.server}:{request.tool}",
                "rule_id": request.rule_id,
                "ttl": self.ttl_seconds,
            },
        )
        try:
            timeout = (request.expires_at - dt.datetime.now(dt.UTC)).total_seconds()
            verdict = await asyncio.wait_for(future, timeout=max(0.0, timeout))
        except (TimeoutError, asyncio.TimeoutError):
            verdict = Verdict(approved=False, actor="timeout", at=dt.datetime.now(dt.UTC))
            log.warning("approval timed out, denying", extra={"approval_id": request.id})
        finally:
            self._pending.pop(request.id, None)
            self._futures.pop(request.id, None)
        self.decided.append((request, verdict))
        return verdict

    def resolve(self, request_id: str, approved: bool, actor: str = "operator") -> bool:
        """Called by the dashboard. Returns False when the request is gone or expired."""
        future = self._futures.get(request_id)
        if future is None or future.done():
            return False
        future.set_result(Verdict(approved=approved, actor=actor, at=dt.datetime.now(dt.UTC)))
        log.info(
            "approval resolved",
            extra={"approval_id": request_id, "approved": approved, "actor": actor},
        )
        return True

    def build(self, ttl_seconds: int | None = None, **fields: Any) -> ApprovalRequest:
        now = dt.datetime.now(dt.UTC)
        ttl = ttl_seconds if ttl_seconds is not None else self.ttl_seconds
        return ApprovalRequest(
            id=secrets.token_urlsafe(8),
            created_at=now,
            expires_at=now + dt.timedelta(seconds=ttl),
            **fields,
        )
