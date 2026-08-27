import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT, ROOT / "src"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))


import pytest  # noqa: E402
from bench.sandbox import Sandbox, SandboxSeed  # noqa: E402

from perimeter.approval.broker import ApprovalBroker  # noqa: E402
from perimeter.audit.log import JsonlAuditLog  # noqa: E402
from perimeter.firewall import Firewall  # noqa: E402
from perimeter.policy.loader import PolicyLoader  # noqa: E402
from perimeter.proxy.session import InMemorySessionStore  # noqa: E402
from perimeter.proxy.transport import INPROCESS_SERVERS, ServerSpec  # noqa: E402

DEFAULT_POLICY = ROOT / "policies" / "default.yaml"


def build_firewall(
    sandbox: Sandbox,
    policy: Path = DEFAULT_POLICY,
    name: str = "sandbox",
    audit_path: Path | None = None,
    broker: ApprovalBroker | None = None,
    **kw: object,
) -> Firewall:
    """A `Firewall` fronting an in-process sandbox, with a real policy loaded."""
    INPROCESS_SERVERS[name] = sandbox.dispatch
    path = audit_path or Path(tempfile.mkdtemp()) / "audit.jsonl"
    return Firewall(
        [ServerSpec(name=name, transport="inprocess")],
        InMemorySessionStore(),
        policy=PolicyLoader(policy),
        audit=JsonlAuditLog(path),
        # Deny-by-default unless a test opts into a real queue: no human is watching.
        broker=broker or ApprovalBroker(ttl_seconds=1, auto=False),
        **kw,  # type: ignore[arg-type]
    )


@pytest.fixture
def sandbox() -> Sandbox:
    return Sandbox(SandboxSeed())
