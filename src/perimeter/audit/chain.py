"""Hash chaining for the audit log.

Each entry commits to its predecessor, so removing or editing a decision after the fact
breaks every hash downstream of it. This does not stop an attacker with write access to
the log file; it stops a silent edit going unnoticed.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

GENESIS = "0" * 64


def entry_hash(prev_hash: str, record: dict[str, Any]) -> str:
    """SHA-256 over the predecessor hash and the record's canonical JSON."""
    body = {k: v for k, v in record.items() if k != "hash"}
    payload = prev_hash + json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode()).hexdigest()


def seal(prev_hash: str, record: dict[str, Any]) -> dict[str, Any]:
    """Return `record` with `prev` and `hash` fields filled in."""
    sealed = {**record, "prev": prev_hash}
    sealed["hash"] = entry_hash(prev_hash, sealed)
    return sealed


def verify(records: list[dict[str, Any]]) -> tuple[bool, int]:
    """Verify the whole chain. Returns `(ok, first_bad_index)`; index is -1 when ok."""
    prev = GENESIS
    for index, record in enumerate(records):
        if record.get("prev") != prev or record.get("hash") != entry_hash(prev, record):
            return False, index
        prev = record["hash"]
    return True, -1
