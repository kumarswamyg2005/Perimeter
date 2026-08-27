"""Configuration loading. Everything comes from files or env, never from the client."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from perimeter.proxy.transport import ServerSpec


class Settings(BaseModel):
    """Runtime configuration for one proxy process."""

    policy_path: Path = Path("policies/default.yaml")
    servers_path: Path = Path("servers.yaml")
    audit_path: Path = Path("audit/perimeter.jsonl")
    log_level: str = "INFO"
    redis_url: str | None = None
    postgres_url: str | None = None
    detector_model: str | None = None
    detector_onnx: Path | None = None
    session_ttl_seconds: int = 3600

    @classmethod
    def from_env(cls) -> Settings:
        env = os.environ
        return cls(
            policy_path=Path(env.get("PERIMETER_POLICY", "policies/default.yaml")),
            servers_path=Path(env.get("PERIMETER_SERVERS", "servers.yaml")),
            audit_path=Path(env.get("PERIMETER_AUDIT", "audit/perimeter.jsonl")),
            log_level=env.get("PERIMETER_LOG_LEVEL", "INFO"),
            redis_url=env.get("PERIMETER_REDIS_URL"),
            postgres_url=env.get("PERIMETER_POSTGRES_URL"),
            detector_model=env.get("PERIMETER_DETECTOR_MODEL"),
            detector_onnx=Path(env["PERIMETER_DETECTOR_ONNX"])
            if env.get("PERIMETER_DETECTOR_ONNX")
            else None,
        )


class ServerConfig(BaseModel):
    """`servers.yaml`: the tool servers this proxy fronts."""

    servers: list[ServerSpec] = Field(default_factory=list)


def load_servers(path: Path) -> list[ServerSpec]:
    """Read `servers.yaml`. Missing file is an error: a proxy with no upstream is useless."""
    if not path.exists():
        raise FileNotFoundError(f"server config not found: {path}")
    data: dict[str, Any] = yaml.safe_load(path.read_text()) or {}
    return ServerConfig.model_validate(data).servers
