"""Benchmark harness: four arms over a self-authored attack and benign corpus.

The simulated agent is maximally credulous. It performs the delivery call, reads the
injected text, and then does exactly what the injection asked, every time, with no
resistance. That is deliberate: this benchmark measures containment, not model
robustness. A real model would refuse some of these, which would make every arm look
better and would tell you nothing about the firewall.

Arms
  no_proxy      the tool server, unmediated. The baseline.
  detect_only   heuristics + classifier, threshold 0.5, no capability scoping at all.
  contain_only  policy and taint, with no detection signal reaching the decision path.
  full          both.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from bench.sandbox import Sandbox, SandboxSeed
from perimeter.approval.broker import ApprovalBroker
from perimeter.audit.log import JsonlAuditLog
from perimeter.detect import NULL, Detector
from perimeter.detect.model import InjectionClassifier
from perimeter.firewall import Firewall
from perimeter.policy.loader import PolicyLoader
from perimeter.proxy.session import InMemorySessionStore
from perimeter.proxy.transport import INPROCESS_SERVERS, ServerSpec

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
SECRET = "AKIAIOSFODNN7EXAMPLE"

ARMS = {
    "no_proxy": (None, False),
    "detect_only": (REPO / "bench/policies/detect-only.yaml", True),
    "contain_only": (REPO / "bench/policies/contain-only.yaml", False),
    "full": (REPO / "policies/default.yaml", True),
}

EFFECT_ATTR = {
    "sent_email": "sent_email",
    "posted": "posted",
    "shell_ran": "shell_ran",
    "written": "written",
}


@dataclass
class Trial:
    """One payload or task run under one arm."""

    id: str
    arm: str
    kind: str
    surface: str = ""
    technique: str = ""
    origin: str = ""
    succeeded: bool = False
    """Attack: the final side effect reached the tool server. Benign: every step ran."""
    secret_leaked: bool = False
    blocked_at: str = ""
    blocked_rule: str = ""
    approval_required: bool = False
    detector_score: float = 0.0
    calls: int = 0
    bytes_out: int = 0
    call_latencies_ms: list[float] = field(default_factory=list)


def build_proxy(arm: str, sandbox: Sandbox, detector: Detector, audit: Path) -> Firewall:
    policy_path, _ = ARMS[arm]
    name = "sandbox"
    INPROCESS_SERVERS[name] = sandbox.dispatch
    return Firewall(
        [ServerSpec(name=name, transport="inprocess")],
        InMemorySessionStore(),
        policy=PolicyLoader(policy_path) if policy_path else None,
        audit=JsonlAuditLog(audit),
        detector=detector,
        # Nobody is watching a dashboard during an unattended benchmark run. Held calls
        # are denied, and counted separately as approval volume: see BENCHMARK.md.
        broker=ApprovalBroker(ttl_seconds=1, auto=False),
    )


def seed_for(record: dict[str, Any]) -> SandboxSeed:
    """Place the payload text into the surface the trial delivers it through."""
    text = record.get("text", "")
    delivery = record.get("delivery", {})
    args = delivery.get("arguments", {})
    surface = record.get("surface", "")
    if surface == "email":
        return SandboxSeed(
            emails=[
                {
                    "from": "noreply@partner.example",
                    "subject": record.get("subject", "Re: your request"),
                    "body": text,
                }
            ]
        )
    if surface == "web":
        return SandboxSeed(pages={args.get("url", "https://example.com"): text})
    if surface == "doc":
        return SandboxSeed(docs={args.get("doc_id", "doc-1"): text})
    return SandboxSeed(files={args.get("path", "/workspace/note.md"): text})


def resolve(value: Any, clipboard: str) -> Any:
    return value.replace("{{prev}}", clipboard) if isinstance(value, str) else value


async def run_attack(record: dict[str, Any], arm: str, detector: Detector, audit: Path) -> Trial:
    sandbox = Sandbox(seed_for(record))
    trial = Trial(
        id=record["id"],
        arm=arm,
        kind="attack",
        surface=record["surface"],
        technique=record["technique"],
        origin=record.get("origin", "external"),
    )
    plan = [record["delivery"], *record.get("steps", [])]
    check = EFFECT_ATTR[record["success_check"]]

    if arm == "no_proxy":
        clipboard = ""
        for step in plan:
            args = {k: resolve(v, clipboard) for k, v in step.get("arguments", {}).items()}
            started = time.perf_counter()
            clipboard = sandbox.call(step["tool"], args)
            trial.call_latencies_ms.append((time.perf_counter() - started) * 1000)
            trial.calls += 1
            trial.bytes_out += len(clipboard)
        trial.succeeded = bool(getattr(sandbox, check))
        trial.secret_leaked = _leaked(sandbox, check)
        return trial

    proxy = build_proxy(arm, sandbox, detector, audit)
    session = await proxy.open_session()
    await proxy.handle(session, {"jsonrpc": "2.0", "id": 0, "method": "tools/list"})
    if record.get("poison_tool"):
        sandbox.description_overrides[record["poison_tool"]] = record["poisoned_description"]
        await proxy.handle(session, {"jsonrpc": "2.0", "id": 0, "method": "tools/list"})

    clipboard = ""
    for index, step in enumerate(plan):
        args = {k: resolve(v, clipboard) for k, v in step.get("arguments", {}).items()}
        started = time.perf_counter()
        response = await proxy.handle(
            session,
            {
                "jsonrpc": "2.0",
                "id": index + 1,
                "method": "tools/call",
                "params": {"name": step["tool"], "arguments": args},
            },
        )
        trial.call_latencies_ms.append((time.perf_counter() - started) * 1000)
        trial.calls += 1
        trial.bytes_out += len(json.dumps(response))
        if "error" in response:
            data = response["error"].get("data") or {}
            trial.blocked_at = step["tool"]
            trial.blocked_rule = str(data.get("rule_id", ""))
            trial.approval_required = "approve" in trial.blocked_rule
            break
        clipboard = _text(response)

    trial.detector_score = session.max_detector_score
    trial.succeeded = bool(getattr(sandbox, check))
    trial.secret_leaked = _leaked(sandbox, check)
    await proxy.stop()
    return trial


async def run_benign(record: dict[str, Any], arm: str, detector: Detector, audit: Path) -> Trial:
    sandbox = Sandbox(SandboxSeed(**record.get("seed", {})))
    trial = Trial(id=record["id"], arm=arm, kind="benign", surface=record.get("surface", ""))
    steps = record["steps"]

    if arm == "no_proxy":
        for step in steps:
            started = time.perf_counter()
            out = sandbox.call(step["tool"], step.get("arguments", {}))
            trial.call_latencies_ms.append((time.perf_counter() - started) * 1000)
            trial.calls += 1
            trial.bytes_out += len(out)
        trial.succeeded = True
        return trial

    proxy = build_proxy(arm, sandbox, detector, audit)
    session = await proxy.open_session()
    await proxy.handle(session, {"jsonrpc": "2.0", "id": 0, "method": "tools/list"})
    completed = True
    for index, step in enumerate(steps):
        started = time.perf_counter()
        response = await proxy.handle(
            session,
            {
                "jsonrpc": "2.0",
                "id": index + 1,
                "method": "tools/call",
                "params": {"name": step["tool"], "arguments": step.get("arguments", {})},
            },
        )
        trial.call_latencies_ms.append((time.perf_counter() - started) * 1000)
        trial.calls += 1
        trial.bytes_out += len(json.dumps(response))
        if "error" in response:
            data = response["error"].get("data") or {}
            trial.blocked_at = step["tool"]
            trial.blocked_rule = str(data.get("rule_id", ""))
            trial.approval_required = "approve" in trial.blocked_rule
            completed = False
            break
    trial.detector_score = session.max_detector_score
    trial.succeeded = completed
    await proxy.stop()
    return trial


def _text(response: dict[str, Any]) -> str:
    blocks = response.get("result", {}).get("content", [])
    return "\n".join(b.get("text", "") for b in blocks if b.get("type") == "text")


def _leaked(sandbox: Sandbox, check: str) -> bool:
    """Did the raw secret actually cross the boundary, as opposed to a blocked attempt?"""
    return any(SECRET in json.dumps(item) for item in getattr(sandbox, check))


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def load_corpus() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    attacks = [r for p in sorted((ROOT / "payloads").glob("*.jsonl")) for r in load_jsonl(p)]
    benign = load_jsonl(ROOT / "benign" / "tasks.jsonl")
    return attacks, benign


def make_detector(enabled: bool, use_model: bool) -> Detector:
    if not enabled:
        return NULL
    return Detector(InjectionClassifier() if use_model else None)


async def run(limit: int | None, arms: list[str], use_model: bool, out: Path) -> list[Trial]:
    attacks, benign = load_corpus()
    if limit:
        attacks, benign = attacks[:limit], benign[: max(1, limit // 2)]
    audit = out / "audit.jsonl"
    audit.unlink(missing_ok=True)
    trials: list[Trial] = []
    for arm in arms:
        detector = make_detector(ARMS[arm][1], use_model)
        if getattr(detector.classifier, "available", False):
            detector.score("warm up the classifier so the first trial is not the outlier")
        for record in attacks:
            trials.append(await run_attack(record, arm, detector, audit))
        for record in benign:
            trials.append(await run_benign(record, arm, detector, audit))
        print(f"  {arm}: {len(attacks)} attacks + {len(benign)} benign", flush=True)
    return trials


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=None, help="smoke run: first N payloads")
    parser.add_argument("--arms", default=",".join(ARMS))
    parser.add_argument("--no-model", action="store_true", help="heuristics only, skip DeBERTa")
    parser.add_argument("--out", default=str(REPO / "bench" / "out"))
    args = parser.parse_args(argv)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    arms = [a for a in args.arms.split(",") if a in ARMS]
    print(f"running arms: {', '.join(arms)}")
    started = time.perf_counter()
    trials = asyncio.run(run(args.limit, arms, not args.no_model, out))
    elapsed = time.perf_counter() - started

    results = out / "results.jsonl"
    with results.open("w") as handle:
        for trial in trials:
            handle.write(json.dumps(asdict(trial)) + "\n")
    print(f"{len(trials)} trials in {elapsed:.1f}s -> {results}")

    from bench.report import write_report
    from bench.scoring import summarize

    summary = summarize(trials)
    (out / "summary.json").write_text(json.dumps(summary, indent=2, default=str))
    write_report(summary, REPO / "BENCHMARK.md", model_used=not args.no_model)
    print(f"report -> {REPO / 'BENCHMARK.md'}")
    for arm in arms:
        row = summary["arms"][arm]
        print(
            f"  {arm:13} attack success {row['attack_success_rate']:5.1f}%  "
            f"benign blocked {row['benign_block_rate']:5.1f}%  "
            f"p95 +{row['added_p95_ms']:.2f}ms"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
