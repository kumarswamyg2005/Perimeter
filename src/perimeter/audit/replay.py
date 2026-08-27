"""Replay recorded decisions against a policy.

Answers the question an operator actually has after an incident or before a policy edit:
what would this rule set have done to traffic that already happened?
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from perimeter.audit.chain import verify
from perimeter.policy.engine import CallContext, PolicyEngine
from perimeter.policy.rules import Policy


@dataclass
class Divergence:
    """One recorded call where the candidate policy disagrees with what happened."""

    correlation_id: str
    tool: str
    was: str
    was_rule: str
    now: str
    now_rule: str


def context_from_record(record: dict[str, Any]) -> CallContext:
    """Rebuild the evaluation input from an audit entry."""
    return CallContext(
        phase=record.get("phase", "request"),
        method=record.get("method", "tools/call"),
        server=record.get("server", ""),
        tool=record.get("tool", ""),
        tool_class=record.get("tool_class", "EXEC"),
        arguments=record.get("arguments", {}),
        session_tainted=bool(record.get("tainted", False)),
        result_text=record.get("result_text", ""),
        detector_score=float(record.get("detector_score", 0.0)),
        tool_metadata_changed=bool(record.get("tool_metadata_changed", False)),
    )


def replay(records: list[dict[str, Any]], policy: Policy) -> list[Divergence]:
    """Re-evaluate every recorded decision and report where the outcome would change."""
    engine = PolicyEngine(policy)
    out = []
    for record in records:
        if record.get("kind") != "decision":
            continue
        result = engine.evaluate(context_from_record(record))
        if result.action != record.get("action") or result.rule_id != record.get("rule_id"):
            out.append(
                Divergence(
                    correlation_id=record.get("correlation_id", ""),
                    tool=f"{record.get('server')}:{record.get('tool')}",
                    was=record.get("action", ""),
                    was_rule=record.get("rule_id", ""),
                    now=result.action,
                    now_rule=result.rule_id,
                )
            )
    return out


def verify_log(records: list[dict[str, Any]]) -> tuple[bool, int]:
    """Re-export so callers need only one import to check integrity before replaying."""
    return verify(records)
