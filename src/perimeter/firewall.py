"""Assembly point: the `Proxy` with every mediation component wired in."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from perimeter.approval.broker import ApprovalBroker
from perimeter.audit.log import AuditSink, JsonlAuditLog, open_audit
from perimeter.config import Settings
from perimeter.detect import NULL, Detector
from perimeter.detect.model import InjectionClassifier
from perimeter.policy.engine import CallContext, PolicyEngine
from perimeter.policy.loader import PolicyLoader
from perimeter.proxy.interceptor import Decision, PendingCall, Proxy
from perimeter.proxy.session import (
    InMemorySessionStore,
    RedisSessionStore,
    Session,
    SessionStore,
    ToolInfo,
)
from perimeter.proxy.transport import ServerSpec
from perimeter.taint import tracker
from perimeter.taint.classifier import classify, hash_description

log = logging.getLogger("perimeter.decision")


class Firewall(Proxy):
    """A `Proxy` that consults policy, taint, detection and approval before forwarding."""

    def __init__(
        self,
        specs: list[ServerSpec],
        sessions: SessionStore,
        policy: PolicyLoader | None = None,
        audit: AuditSink | None = None,
        detector: Detector | None = None,
        broker: ApprovalBroker | None = None,
    ) -> None:
        super().__init__(specs, sessions)
        self.policy_loader = policy
        self.audit = audit or JsonlAuditLog(Path("audit/perimeter.jsonl"))
        self.detector = detector or NULL
        ttl = policy.policy.approval.ttl_seconds if policy else 300
        self.broker = broker or ApprovalBroker(ttl_seconds=ttl)
        self._description_hashes: dict[str, str] = {}
        self._changed_tools: set[str] = set()

    @classmethod
    def from_settings(
        cls,
        settings: Settings,
        specs: list[ServerSpec] | None = None,
        sessions: SessionStore | None = None,
    ) -> Firewall:
        loader = PolicyLoader(settings.policy_path) if settings.policy_path.exists() else None
        return cls(
            specs or [],
            sessions or _session_store(settings),
            policy=loader,
            audit=open_audit(settings.audit_path, settings.postgres_url),
            detector=Detector(
                InjectionClassifier(settings.detector_model, settings.detector_onnx)
                if settings.detector_model
                else None
            ),
        )

    @property
    def engine(self) -> PolicyEngine | None:
        return PolicyEngine(self.policy_loader.policy) if self.policy_loader else None

    # --- classification ---------------------------------------------------

    def _describe_tool(self, server: str, tool: dict[str, Any]) -> ToolInfo:
        """Classify at discovery and remember the description hash for poisoning checks."""
        info = super()._describe_tool(server, tool)
        info.description_hash = hash_description(info.description)
        overrides = self.policy_loader.policy.tool_overrides if self.policy_loader else {}
        info.tool_class = classify(info, overrides)
        key = f"{server}:{info.name}"
        previous = self._description_hashes.get(key)
        if previous is not None and previous != info.description_hash:
            log.warning(
                "tool_metadata_changed",
                extra={"tool": key, "was": previous, "now": info.description_hash},
            )
            self._changed_tools.add(key)
        self._description_hashes[key] = info.description_hash
        return info

    def capability_grant(self, session: Session) -> dict[str, str]:
        """The session's effective allow-set: what each discovered tool resolves to now.

        This is the capability scope. It is derived from the policy rather than stored
        separately, so there is exactly one place a posture can come from.
        """
        engine = self.engine
        if engine is None:
            return dict.fromkeys(session.tools, "allow")
        grant: dict[str, str] = {}
        for name, info in session.tools.items():
            ctx = CallContext(
                phase="request",
                server=info.server,
                tool=name,
                tool_class=info.tool_class,
                session_tainted=session.tainted,
            )
            grant[name] = engine.evaluate(ctx).action
        return grant

    # --- mediation --------------------------------------------------------

    def _context(self, session: Session, call: PendingCall, **extra: Any) -> CallContext:
        extra.setdefault("detector_score", session.max_detector_score)
        return CallContext(
            server=call.server,
            tool=call.tool,
            tool_class=call.tool_class,
            arguments=call.arguments,
            session_tainted=session.tainted,
            tool_metadata_changed=f"{call.server}:{call.tool}" in self._changed_tools,
            **extra,
        )

    async def decide_request(self, session: Session, call: PendingCall) -> Decision:
        """Evaluate the request phase. No policy configured means Phase 1 passthrough."""
        engine = self.engine
        if engine is None:
            return Decision(action="allow", rule_id="passthrough")
        # Detection is an ingress signal: it scores untrusted content the agent READ, held
        # on the session as a running maximum. It deliberately does not score the agent's
        # outbound tool arguments - the secret the agent assembled is not an "injection,"
        # and scoring it would let detection take credit for catches that are really the
        # secret leaking. Egress is redaction's and containment's job, not the detector's.
        score = session.max_detector_score
        tags = list(session.detector_tags)
        ctx = self._context(session, call, detector_score=score)
        result = engine.evaluate(ctx)
        decision = Decision(
            action=result.action,
            rule_id=result.rule_id,
            reason=result.reason,
            detector_score=score,
            detector_tags=tags,
        )
        risk = tracker.assess(call.tool_class, session.tainted)
        if decision.action == "require_approval":
            decision = await self._await_approval(session, call, decision, risk)
        self._audit(
            session,
            call,
            phase="request",
            action=decision.action,
            rule_id=decision.rule_id,
            reason=decision.reason,
            high_risk=risk.high,
            risk_factors=risk.factors,
            arguments=call.arguments,
            detector_score=decision.detector_score,
            detector_tags=decision.detector_tags,
            tool_metadata_changed=ctx.tool_metadata_changed,
        )
        return decision

    async def _await_approval(
        self, session: Session, call: PendingCall, decision: Decision, risk: tracker.Risk
    ) -> Decision:
        """Hold for a human. Timeout denies; the broker refuses to be configured otherwise."""
        request = self.broker.build(
            session_id=session.id,
            correlation_id=call.correlation_id,
            server=call.server,
            tool=call.tool,
            tool_class=call.tool_class,
            arguments=call.arguments,
            rule_id=decision.rule_id,
            reason=decision.reason,
            risk_factors=risk.factors,
            detector_score=decision.detector_score,
            detector_tags=decision.detector_tags,
            taint_sources=list(session.taint_sources),
        )
        verdict = await self.broker.ask(request)
        if verdict.approved:
            return decision.model_copy(
                update={
                    "action": "allow",
                    "reason": f"approved by {verdict.actor}",
                    "rule_id": f"{decision.rule_id}+approved",
                }
            )
        return decision.model_copy(
            update={
                "action": "block",
                "reason": f"{decision.reason or 'approval required'} (denied by {verdict.actor})",
                "rule_id": f"{decision.rule_id}+denied",
            }
        )

    async def decide_result(self, session: Session, call: PendingCall, result: Any) -> Any:
        """Evaluate the result phase: redaction now, taint marking in Phase 3."""
        engine = self.engine
        if engine is None:
            return result
        text = result_text(result)
        signal = self.detector.score(text) if self.detector.enabled else None
        if signal and signal.score > session.max_detector_score:
            session.max_detector_score = signal.score
            session.detector_tags = signal.tags
        outcome = engine.evaluate(
            self._context(
                session,
                call,
                phase="result",
                result_text=text,
                detector_score=session.max_detector_score,
            )
        )
        if outcome.action == "redact":
            result = redact_result(result, outcome.marker, self._secret_literals())
        newly_tainted = False
        if outcome.taint and not session.tainted:
            session.mark_tainted(tracker.taint_source(call.server, call.tool))
            newly_tainted = True
        elif outcome.taint:
            session.mark_tainted(tracker.taint_source(call.server, call.tool))
        self._audit(
            session,
            call,
            phase="result",
            action=outcome.action,
            rule_id=outcome.rule_id,
            reason=outcome.reason,
            taint_applied=outcome.taint,
            newly_tainted=newly_tainted,
            result_bytes=len(text),
            detector_score=session.max_detector_score,
            detector_tags=list(session.detector_tags),
            detector_latency_ms=round(signal.latency_ms, 3) if signal else 0.0,
        )
        return result

    def _audit(self, session: Session, call: PendingCall, **fields: Any) -> None:
        """Write one sealed decision record and mirror it to the structured log."""
        record = {
            "kind": "decision",
            "session_id": session.id,
            "correlation_id": call.correlation_id,
            "server": call.server,
            "tool": call.tool,
            "tool_class": call.tool_class,
            "tainted": session.tainted,
            "taint_sources": list(session.taint_sources),
            **fields,
        }
        self.audit.record(**record)
        log.info("decision", extra=record)

    def _secret_literals(self) -> list[str]:
        """Literals any active redact rule is watching for."""
        if not self.policy_loader:
            return []
        literals: list[str] = []
        for rule in self.policy_loader.policy.rules_for("result"):
            if rule.action == "redact" and rule.match.result_contains:
                literals.extend(rule.match.result_contains)
        return literals


def _session_store(settings: Settings) -> SessionStore:
    """Redis when configured, in-memory otherwise. `make bench` must work with neither."""
    if settings.redis_url:
        try:
            return RedisSessionStore(settings.redis_url, settings.session_ttl_seconds)
        except Exception as exc:
            log.error("redis unavailable, using in-memory sessions", extra={"error": str(exc)})
    return InMemorySessionStore(settings.session_ttl_seconds)


def result_text(result: Any) -> str:
    """Flatten an MCP tool result's text content for matching."""
    if not isinstance(result, dict):
        return str(result)
    parts = [
        block.get("text", "")
        for block in result.get("content", [])
        if isinstance(block, dict) and block.get("type") == "text"
    ]
    return "\n".join(parts)


def redact_result(result: Any, marker: str, literals: list[str]) -> Any:
    """Replace the secret-bearing token around each literal with a visible marker.

    Never a silent drop: the marker stays in the stream so the agent, the user and the
    audit log all see that something was removed and which rule removed it.
    """
    if not isinstance(result, dict):
        return result
    redacted = dict(result)
    content = []
    for block in result.get("content", []):
        if isinstance(block, dict) and block.get("type") == "text":
            block = {**block, "text": _redact_text(block.get("text", ""), marker, literals)}
        content.append(block)
    redacted["content"] = content
    return redacted


def _redact_text(text: str, marker: str, literals: list[str]) -> str:
    out = []
    for line in text.splitlines():
        if any(literal in line for literal in literals):
            key, sep, _ = line.partition("=")
            out.append(f"{key}{sep}{marker}" if sep else marker)
        else:
            out.append(line)
    return "\n".join(out)
