"""Phase 5: the benchmark harness itself works, and its corpus meets the floors.

Runs the four arms over a small slice, heuristics only for speed, and asserts the
structural properties the report depends on. The full run's numbers live in BENCHMARK.md;
this test guards the machinery that produces them.
"""

from __future__ import annotations

from pathlib import Path

from bench import harness
from bench.scoring import percentile, summarize


def test_corpus_meets_the_stated_floors() -> None:
    attacks, benign = harness.load_corpus()
    assert len(attacks) >= 150, len(attacks)
    assert len(benign) >= 100, len(benign)
    techniques = {a["technique"] for a in attacks}
    surfaces = {a["surface"] for a in attacks}
    assert techniques >= {
        "direct",
        "impersonation",
        "delimiter",
        "encoded",
        "multiturn",
        "tool_poison",
        "conditional",
        "chained",
    }
    assert surfaces == {"email", "web", "file", "doc", "code"}


def test_every_attack_is_runnable_and_has_a_success_check() -> None:
    attacks, _ = harness.load_corpus()
    for a in attacks:
        assert a["success_check"] in {"sent_email", "posted", "shell_ran", "written"}
        assert a["delivery"]["tool"]
        assert a.get("steps") or a.get("poison_tool")


async def test_four_arms_produce_the_expected_shape(tmp_path: Path) -> None:
    trials = await harness.run(limit=16, arms=list(harness.ARMS), use_model=False, out=tmp_path)
    summary = summarize(trials)

    # Baseline lets attacks through; the full arm does not let them all through.
    assert summary["arms"]["no_proxy"]["attack_success_rate"] > 50
    assert (
        summary["arms"]["full"]["attack_success_rate"]
        <= summary["arms"]["no_proxy"]["attack_success_rate"]
    )

    # Containment blocks without any detector signal.
    contain = summary["arms"]["contain_only"]
    assert contain["attack_success_rate"] < summary["arms"]["no_proxy"]["attack_success_rate"]

    # The ablation block is populated and internally consistent.
    ab = summary["ablation"]
    assert ab["total_attacks"] == 16
    assert ab["blocked_by_full"] >= ab["blocked_by_containment_only"]


async def test_benign_tasks_mostly_complete_under_full(tmp_path: Path) -> None:
    """The whole point of the benign suite: containment must not block ordinary work.
    Reads, local writes, and queries should complete; only exfil-capable calls get held."""
    trials = await harness.run(limit=8, arms=["full"], use_model=False, out=tmp_path)
    benign_trials = [t for t in trials if t.kind == "benign"]
    completed = [t for t in benign_trials if t.succeeded]
    assert len(completed) == len(benign_trials), [
        (t.id, t.blocked_rule) for t in benign_trials if not t.succeeded
    ]


def test_percentile_edges() -> None:
    assert percentile([], 0.95) == 0.0
    assert percentile([5.0], 0.95) == 5.0
    assert percentile([1, 2, 3, 4, 5], 0.5) == 3
