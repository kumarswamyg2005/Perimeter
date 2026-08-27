"""Taint tracking: has attacker-controllable text entered this session's context?

One flag per session, set at result ingress, never cleared. Everything else in the
firewall is a lookup table; this flag is the mechanism. A compromised model cannot clear
it because it lives outside the model's reach.
"""

from __future__ import annotations

from dataclasses import dataclass, field

SIDE_EFFECTFUL = frozenset({"WRITE", "EXFIL_CAPABLE", "EXEC"})
"""Classes that change state or move data outward. `READ_*` calls cannot, by definition."""

OUTWARD = frozenset({"EXFIL_CAPABLE", "EXEC"})
"""Classes that can move data past the trust boundary."""


@dataclass
class Risk:
    """Why a call is or is not high-risk. The audit log stores this verbatim."""

    high: bool
    factors: list[str] = field(default_factory=list)

    def __bool__(self) -> bool:
        return self.high


def assess(tool_class: str, session_tainted: bool) -> Risk:
    """A call is high-risk when it is side-effectful AND follows untrusted ingress.

    Both halves are necessary. A side-effectful call in a clean session is ordinary work.
    Untrusted content with no reachable side effect is just text.
    """
    factors = []
    if tool_class in SIDE_EFFECTFUL:
        factors.append(f"side_effectful:{tool_class}")
    if tool_class in OUTWARD:
        factors.append("exfiltration_capable")
    if session_tainted:
        factors.append("session_tainted")
    high = tool_class in SIDE_EFFECTFUL and session_tainted
    return Risk(high=high, factors=factors)


def taint_source(server: str, tool: str) -> str:
    return f"{server}:{tool}"
