"""Policy evaluation. First match wins, and every outcome names the rule that produced it."""

from __future__ import annotations

import fnmatch
import os
import posixpath
from dataclasses import dataclass, field
from typing import Any

from perimeter.policy.rules import Action, Match, Phase, Policy, Rule

PATH_ARG_KEYS = frozenset(
    {"path", "file", "filename", "filepath", "dir", "directory", "target", "dest", "destination"}
)
"""Argument names treated as filesystem paths for scope checks."""


@dataclass
class CallContext:
    """Everything a rule can match on, for one call in one phase."""

    phase: Phase = "request"
    method: str = "tools/call"
    server: str = ""
    tool: str = ""
    tool_class: str = "EXEC"
    arguments: dict[str, Any] = field(default_factory=dict)
    session_tainted: bool = False
    result_text: str = ""
    detector_score: float = 0.0
    tool_metadata_changed: bool = False

    @property
    def qualified(self) -> str:
        return f"{self.server}:{self.tool}"

    @property
    def paths(self) -> list[str]:
        """Normalised path-like arguments. Symlinks are resolved only when they exist."""
        found = []
        for key, value in self.arguments.items():
            if key.lower() in PATH_ARG_KEYS and isinstance(value, str) and value:
                found.append(normalize_path(value))
        return found


def normalize_path(value: str) -> str:
    """Collapse `..` and resolve symlinks when the path is real.

    Purely lexical for paths that do not exist on this host, which is the case for
    virtual filesystems and for the benchmark sandbox.
    """
    if os.path.exists(value):
        return os.path.realpath(value)
    return posixpath.normpath(value)


@dataclass
class PolicyResult:
    """The outcome of evaluating one phase."""

    action: Action
    rule_id: str
    reason: str | None = None
    taint: bool = False
    marker: str = ""


class PolicyEngine:
    """Evaluates a `CallContext` against a `Policy`. Pure and synchronous."""

    def __init__(self, policy: Policy) -> None:
        self.policy = policy

    def evaluate(self, ctx: CallContext) -> PolicyResult:
        """Return the first matching rule's outcome, or the policy default."""
        for rule in self.policy.rules_for(ctx.phase):
            if self.matches(rule.match, ctx):
                return PolicyResult(
                    action=rule.action,
                    rule_id=rule.id,
                    reason=rule.reason,
                    taint=rule.taint,
                    marker=rule.marker,
                )
        if ctx.phase == "result":
            return PolicyResult(action="allow", rule_id="no-result-rule")
        return PolicyResult(
            action=self.policy.default,
            rule_id="policy-default",
            reason=f"no rule matched; policy default is {self.policy.default}",
        )

    def matches(self, match: Match, ctx: CallContext) -> bool:
        """True when every key present in `match` holds for `ctx`."""
        if match.is_empty():
            return False  # a rule with no conditions is a footgun, never an implicit catch-all
        if match.tool_class is not None and match.tool_class != ctx.tool_class:
            return False
        if match.tool is not None and not fnmatch.fnmatch(ctx.qualified, match.tool):
            return False
        if match.server is not None and not fnmatch.fnmatch(ctx.server, match.server):
            return False
        if match.method is not None and match.method != ctx.method:
            return False
        if match.session_tainted is not None and match.session_tainted != ctx.session_tainted:
            return False
        if match.tool_metadata_changed is not None and (
            match.tool_metadata_changed != ctx.tool_metadata_changed
        ):
            return False
        if match.detector_score_gte is not None and ctx.detector_score < match.detector_score_gte:
            return False
        if match.path_prefix is not None and not self._path_prefix(match.path_prefix, ctx):
            return False
        if match.path_outside is not None and not self._path_outside(match.path_outside, ctx):
            return False
        if match.args_contain is not None and not _contains(
            _flatten(ctx.arguments), match.args_contain
        ):
            return False
        if match.result_contains is not None and not _contains(  # noqa: SIM103
            ctx.result_text, match.result_contains
        ):
            return False
        return True  # every guard above is a distinct match key; keep them uniform

    def _path_prefix(self, prefix: str, ctx: CallContext) -> bool:
        """True when the call has path arguments and all of them sit under `prefix`."""
        paths = ctx.paths
        if not paths:
            return False
        root = posixpath.normpath(prefix).rstrip("/")
        return all(p == root or p.startswith(root + "/") for p in paths)

    def _path_outside(self, roots: list[str], ctx: CallContext) -> bool:
        """True when any path argument escapes every declared root."""
        normalized = [posixpath.normpath(r).rstrip("/") for r in roots]
        return any(
            not any(p == root or p.startswith(root + "/") for root in normalized) for p in ctx.paths
        )


def _flatten(arguments: dict[str, Any]) -> str:
    return " ".join(f"{k}={v}" for k, v in arguments.items())


def _contains(haystack: str, needles: list[str]) -> bool:
    return any(needle in haystack for needle in needles)


def matched_rule_ids(policy: Policy, ctx: CallContext) -> list[str]:
    """Every rule that would match, in order. Used by the audit log to show near-misses."""
    engine = PolicyEngine(policy)
    return [r.id for r in policy.rules_for(ctx.phase) if engine.matches(r.match, ctx)]


def rule_by_id(policy: Policy, rule_id: str) -> Rule | None:
    return next((r for r in policy.rules if r.id == rule_id), None)
