"""HTTP surface for the approval broker and the operator dashboard."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

DASHBOARD = Path(__file__).resolve().parents[3] / "dashboard" / "index.html"

if TYPE_CHECKING:
    from fastapi import FastAPI

    from perimeter.proxy.interceptor import Proxy


def register_approval_routes(app: FastAPI, proxy: Proxy) -> None:
    """Mount `/approvals`, `/audit/tail` and the dashboard onto an existing app."""
    broker = getattr(proxy, "broker", None)
    if broker is None:
        return

    from fastapi import HTTPException
    from fastapi.responses import HTMLResponse

    @app.get("/approvals")
    async def list_approvals() -> list[dict[str, Any]]:
        return [r.model_dump(mode="json") for r in broker.pending()]

    @app.post("/approvals/{request_id}/{verdict}")
    async def resolve(request_id: str, verdict: str) -> dict[str, str]:
        if verdict not in ("approve", "deny"):
            raise HTTPException(400, "verdict must be approve or deny")
        if not broker.resolve(request_id, verdict == "approve", actor="dashboard"):
            raise HTTPException(404, "no such pending approval")
        return {"status": verdict}

    @app.get("/audit/tail")
    async def audit_tail(limit: int = 50) -> list[dict[str, Any]]:
        audit = getattr(proxy, "audit", None)
        return audit.tail(limit) if audit else []

    @app.get("/dashboard", response_class=HTMLResponse)
    async def dashboard() -> str:
        return DASHBOARD.read_text()
