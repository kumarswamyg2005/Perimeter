"""Policy file loading, schema validation, and hot reload."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from perimeter.policy.rules import Policy

log = logging.getLogger("perimeter.policy")


class PolicyError(ValueError):
    """The policy file is malformed. The proxy refuses to start rather than guess."""


def load_policy(path: Path) -> Policy:
    """Parse and validate a policy file. Raises `PolicyError` with the field path."""
    try:
        data: dict[str, Any] = yaml.safe_load(path.read_text()) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise PolicyError(f"{path}: {exc}") from exc
    try:
        return Policy.model_validate(data)
    except ValidationError as exc:
        raise PolicyError(f"{path}: {exc}") from exc


class PolicyLoader:
    """Holds the active policy and reloads it when the file changes on disk.

    Reload is checked, not watched: a bad edit keeps the previous policy in force and
    logs loudly. Failing open on a syntax error would be a policy bypass.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self._mtime = 0.0
        self._policy = load_policy(path)
        self._mtime = path.stat().st_mtime

    @property
    def policy(self) -> Policy:
        self.maybe_reload()
        return self._policy

    def maybe_reload(self) -> bool:
        """Reload if the file's mtime moved. Returns True when the policy changed."""
        try:
            mtime = self.path.stat().st_mtime
        except OSError:
            return False
        if mtime == self._mtime:
            return False
        self._mtime = mtime
        try:
            self._policy = load_policy(self.path)
        except PolicyError as exc:
            log.error("policy reload rejected, keeping previous", extra={"error": str(exc)})
            return False
        log.info(
            "policy reloaded", extra={"path": str(self.path), "rules": len(self._policy.rules)}
        )
        return True
