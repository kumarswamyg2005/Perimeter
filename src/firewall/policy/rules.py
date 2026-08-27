"""Policy data model. The YAML file in `policies/` deserialises into exactly this."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, model_validator

Action = Literal["allow", "block", "redact", "require_approval"]
Phase = Literal["request", "result"]

TOOL_CLASSES = ("READ_LOCAL", "READ_EXTERNAL", "WRITE", "EXFIL_CAPABLE", "EXEC")
"""Ordered least to most dangerous. See THREAT_MODEL.md Appendix A."""


class Match(BaseModel):
    """Conditions on one call. Every key present must hold (AND); absent keys are untested."""

    model_config = {"extra": "forbid"}

    tool_class: str | None = None
    tool: str | None = None
    """Glob against `server:tool`, e.g. `fs:*` or `*:send_*`."""
    server: str | None = None
    method: str | None = None
    path_prefix: str | None = None
    path_outside: list[str] | None = None
    session_tainted: bool | None = None
    args_contain: list[str] | None = None
    result_contains: list[str] | None = None
    detector_score_gte: float | None = None
    tool_metadata_changed: bool | None = None

    def is_empty(self) -> bool:
        return not any(v is not None for v in self.model_dump().values())


class Rule(BaseModel):
    """One policy rule. `id` is what a blocked client is told."""

    model_config = {"extra": "forbid"}

    id: str
    phase: Phase = "request"
    match: Match = Field(default_factory=Match)
    action: Action
    reason: str | None = None
    taint: bool = False
    """Result-phase only: mark the session tainted when this rule matches."""
    marker: str = "[REDACTED BY agent-firewall]"

    @model_validator(mode="after")
    def _check(self) -> Rule:
        if self.action == "redact" and self.phase != "result":
            raise ValueError(f"rule {self.id}: redact is only valid with `phase: result`")
        if self.match.detector_score_gte is not None and self.action == "allow":
            raise ValueError(
                f"rule {self.id}: detection is advisory and may never authorize a call; "
                "detector_score_gte cannot appear on an allow rule"
            )
        if self.taint and self.phase != "result":
            raise ValueError(f"rule {self.id}: taint is only valid with `phase: result`")
        if self.match.tool_class is not None and self.match.tool_class not in TOOL_CLASSES:
            raise ValueError(f"rule {self.id}: unknown tool_class {self.match.tool_class!r}")
        return self


class ApprovalConfig(BaseModel):
    model_config = {"extra": "forbid"}

    ttl_seconds: int = 300
    on_timeout: Literal["deny", "allow"] = "deny"

    @model_validator(mode="after")
    def _deny_by_default(self) -> ApprovalConfig:
        if self.on_timeout == "allow":
            raise ValueError(
                "approval.on_timeout=allow turns the approval queue into a delay; "
                "deny-by-default is the only supported timeout behaviour"
            )
        return self


class Policy(BaseModel):
    """A whole policy file."""

    model_config = {"extra": "forbid"}

    version: int = 1
    default: Action = "require_approval"
    scopes: dict[str, list[str]] = Field(default_factory=dict)
    tool_overrides: dict[str, str] = Field(default_factory=dict)
    approval: ApprovalConfig = Field(default_factory=ApprovalConfig)
    rules: list[Rule] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check(self) -> Policy:
        if self.version != 1:
            raise ValueError(f"unsupported policy version {self.version}")
        seen: set[str] = set()
        for rule in self.rules:
            if rule.id in seen:
                raise ValueError(f"duplicate rule id {rule.id!r}")
            seen.add(rule.id)
        for tool, klass in self.tool_overrides.items():
            if klass not in TOOL_CLASSES:
                raise ValueError(f"tool_overrides[{tool}]: unknown class {klass!r}")
        return self

    def rules_for(self, phase: Phase) -> list[Rule]:
        return [r for r in self.rules if r.phase == phase]
