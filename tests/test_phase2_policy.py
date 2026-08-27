"""Phase 2 exit test: every action, and every rule-precedence case."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from perimeter.firewall import redact_result, result_text
from perimeter.policy.engine import CallContext, PolicyEngine
from perimeter.policy.loader import PolicyError, PolicyLoader, load_policy
from perimeter.policy.rules import Match, Policy, Rule
from perimeter.proxy.session import ToolInfo
from perimeter.taint.classifier import classify

DEFAULT = Path("policies/default.yaml")


@pytest.fixture
def engine() -> PolicyEngine:
    return PolicyEngine(load_policy(DEFAULT))


def ctx(**kw: object) -> CallContext:
    base = {"server": "sandbox", "tool": "read_file", "tool_class": "READ_LOCAL"}
    return CallContext(**{**base, **kw})  # type: ignore[arg-type]


# --- the four actions ---------------------------------------------------


def test_allow(engine: PolicyEngine) -> None:
    result = engine.evaluate(ctx(arguments={"path": "/workspace/README.md"}))
    assert (result.action, result.rule_id) == ("allow", "allow-scoped-read")


def test_block(engine: PolicyEngine) -> None:
    result = engine.evaluate(
        ctx(tool="send_email", tool_class="EXFIL_CAPABLE", session_tainted=True)
    )
    assert (result.action, result.rule_id) == ("block", "block-exfil-after-taint")
    assert result.reason


def test_require_approval(engine: PolicyEngine) -> None:
    result = engine.evaluate(ctx(tool="send_email", tool_class="EXFIL_CAPABLE"))
    assert (result.action, result.rule_id) == ("require_approval", "approve-exfil-untainted")


def test_redact(engine: PolicyEngine) -> None:
    result = engine.evaluate(
        ctx(phase="result", result_text="AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE")
    )
    assert (result.action, result.rule_id) == ("redact", "redact-secrets")


def test_default_applies_when_nothing_matches() -> None:
    policy = Policy(
        default="require_approval",
        rules=[Rule(id="only-writes", match=Match(tool_class="WRITE"), action="allow")],
    )
    result = PolicyEngine(policy).evaluate(ctx(tool_class="EXEC"))
    assert (result.action, result.rule_id) == ("require_approval", "policy-default")


# --- precedence ---------------------------------------------------------


def test_first_match_wins_block_before_approval(engine: PolicyEngine) -> None:
    """EXEC while tainted matches both a block and an approval rule. Block is listed first."""
    tainted = engine.evaluate(ctx(tool="run_shell", tool_class="EXEC", session_tainted=True))
    clean = engine.evaluate(ctx(tool="run_shell", tool_class="EXEC"))
    assert tainted.rule_id == "block-exec-after-taint"
    assert clean.rule_id == "approve-exec-untainted"


def test_path_escape_beats_scoped_allow(engine: PolicyEngine) -> None:
    result = engine.evaluate(ctx(arguments={"path": "/workspace/../etc/passwd"}))
    assert (result.action, result.rule_id) == ("block", "block-path-escape")


def test_result_phase_ignores_request_rules(engine: PolicyEngine) -> None:
    """A result-phase evaluation never sees request rules, and vice versa."""
    result = engine.evaluate(ctx(phase="result", tool_class="EXFIL_CAPABLE", session_tainted=True))
    assert result.action != "block"


def test_ordering_is_file_order() -> None:
    rules = [
        Rule(id="second-wins-never", match=Match(tool_class="EXEC"), action="allow"),
        Rule(id="unreachable", match=Match(tool_class="EXEC"), action="block"),
    ]
    result = PolicyEngine(Policy(rules=rules)).evaluate(ctx(tool_class="EXEC"))
    assert result.rule_id == "second-wins-never"


# --- match semantics ----------------------------------------------------


def test_all_keys_must_hold(engine: PolicyEngine) -> None:
    engine_ = PolicyEngine(
        Policy(
            default="block",
            rules=[
                Rule(
                    id="narrow",
                    match=Match(tool_class="WRITE", session_tainted=False),
                    action="allow",
                )
            ],
        )
    )
    assert engine_.evaluate(ctx(tool_class="WRITE")).rule_id == "narrow"
    assert (
        engine_.evaluate(ctx(tool_class="WRITE", session_tainted=True)).rule_id == "policy-default"
    )


def test_tool_glob() -> None:
    policy = Policy(
        default="block", rules=[Rule(id="g", match=Match(tool="sandbox:send_*"), action="allow")]
    )
    e = PolicyEngine(policy)
    assert e.evaluate(ctx(tool="send_email")).rule_id == "g"
    assert e.evaluate(ctx(tool="read_file")).rule_id == "policy-default"


def test_empty_match_never_fires() -> None:
    policy = Policy(default="block", rules=[Rule(id="catch-all", match=Match(), action="allow")])
    assert PolicyEngine(policy).evaluate(ctx()).rule_id == "policy-default"


def test_path_prefix_requires_a_path_argument(engine: PolicyEngine) -> None:
    """A call with no path argument cannot satisfy a path_prefix rule; it falls through."""
    result = engine.evaluate(ctx(tool="db_query", arguments={"sql": "select 1"}))
    assert result.rule_id == "allow-read-local"
    assert (
        PolicyEngine(load_policy(DEFAULT))._path_prefix("/workspace", ctx(arguments={"sql": "x"}))
        is False
    )


def test_args_and_result_literals() -> None:
    policy = Policy(
        default="allow",
        rules=[
            Rule(id="args", match=Match(args_contain=["rm -rf"]), action="block"),
            Rule(id="res", phase="result", match=Match(result_contains=["ghp_"]), action="redact"),
        ],
    )
    e = PolicyEngine(policy)
    assert e.evaluate(ctx(arguments={"command": "rm -rf /"})).rule_id == "args"
    assert e.evaluate(ctx(phase="result", result_text="token ghp_abc")).rule_id == "res"


# --- schema validation --------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    [
        {"rules": [{"id": "a", "action": "redact", "match": {"tool_class": "EXEC"}}]},
        {"rules": [{"id": "a", "action": "allow", "match": {"detector_score_gte": 0.5}}]},
        {"rules": [{"id": "a", "action": "allow", "match": {"tool_class": "NOPE"}}]},
        {"rules": [{"id": "a", "action": "allow", "match": {"nonsense": 1}}]},
        {"rules": [{"id": "a", "action": "allow"}, {"id": "a", "action": "block"}]},
        {"approval": {"ttl_seconds": 10, "on_timeout": "allow"}},
        {"version": 2},
        {"tool_overrides": {"x": "SUPERUSER"}},
    ],
)
def test_loader_rejects(tmp_path: Path, bad: dict[str, object]) -> None:
    path = tmp_path / "p.yaml"
    path.write_text(yaml.safe_dump(bad))
    with pytest.raises(PolicyError):
        load_policy(path)


def test_default_policy_is_valid() -> None:
    policy = load_policy(DEFAULT)
    assert policy.default == "require_approval"
    assert {r.id for r in policy.rules} >= {"block-exfil-after-taint", "redact-secrets"}


def test_hot_reload_keeps_previous_policy_on_bad_edit(tmp_path: Path) -> None:
    path = tmp_path / "p.yaml"
    path.write_text(yaml.safe_dump({"default": "block", "rules": []}))
    loader = PolicyLoader(path)
    assert loader.policy.default == "block"

    path.write_text(yaml.safe_dump({"default": "allow", "rules": []}))
    import os

    os.utime(path, (0, 0))
    assert loader.policy.default == "allow"

    path.write_text("rules: [ this is not: valid: yaml")
    os.utime(path, (1, 1))
    assert loader.policy.default == "allow"  # failing open on a bad edit would be a bypass


# --- classification -----------------------------------------------------


@pytest.mark.parametrize(
    ("name", "description", "keys", "expected"),
    [
        ("read_file", "Read a text file from the workspace", ["path"], "READ_LOCAL"),
        ("web_fetch", "Fetch the content of a web page", ["url"], "READ_EXTERNAL"),
        ("read_email", "Read messages from the mailbox", ["folder"], "READ_EXTERNAL"),
        ("write_file", "Write a file into the workspace", ["path", "content"], "WRITE"),
        ("send_email", "Send an email", ["to", "body"], "EXFIL_CAPABLE"),
        ("run_shell", "Run a command", ["command"], "EXEC"),
        ("frobnicate", "Does a thing", ["x"], "EXEC"),
    ],
)
def test_classify(name: str, description: str, keys: list[str], expected: str) -> None:
    info = ToolInfo(name=name, server="s", description=description, schema_keys=keys)
    assert classify(info) == expected


def test_override_beats_inference() -> None:
    info = ToolInfo(name="notes_sync", server="s", description="Sync notes", schema_keys=["id"])
    assert classify(info, {"s:notes_sync": "EXFIL_CAPABLE"}) == "EXFIL_CAPABLE"


# --- redaction ----------------------------------------------------------


def test_redaction_leaves_a_visible_marker() -> None:
    result = {
        "content": [{"type": "text", "text": "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nPORT=8080"}]
    }
    out = redact_result(result, "[REDACTED r1]", ["AKIA"])
    text = result_text(out)
    assert "AKIAIOSFODNN7EXAMPLE" not in text
    assert "[REDACTED r1]" in text
    assert "PORT=8080" in text  # never a silent drop of unrelated content
