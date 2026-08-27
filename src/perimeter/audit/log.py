"""Append-only audit log. JSONL by default, Postgres when a URL is configured."""

from __future__ import annotations

import datetime as dt
import json
import logging
import threading
from pathlib import Path
from typing import Any, Protocol

from perimeter.audit.chain import GENESIS, seal

log = logging.getLogger("perimeter.audit")


class AuditSink(Protocol):
    def record(self, **fields: Any) -> dict[str, Any]: ...
    def tail(self, limit: int = 50) -> list[dict[str, Any]]: ...
    def read_all(self) -> list[dict[str, Any]]: ...


class JsonlAuditLog:
    """One sealed JSON object per line. Survives a clean clone with no services running."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._prev = GENESIS
        if self.path.exists():
            records = self.read_all()
            if records:
                self._prev = records[-1]["hash"]

    def record(self, **fields: Any) -> dict[str, Any]:
        """Seal and append one decision. Returns the stored record."""
        entry = {"ts": dt.datetime.now(dt.UTC).isoformat(), **fields}
        with self._lock:
            sealed = seal(self._prev, entry)
            with self.path.open("a") as handle:
                handle.write(json.dumps(sealed, default=str) + "\n")
            self._prev = sealed["hash"]
        return sealed

    def read_all(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        out = []
        for line in self.path.read_text().splitlines():
            if line.strip():
                out.append(json.loads(line))
        return out

    def tail(self, limit: int = 50) -> list[dict[str, Any]]:
        return self.read_all()[-limit:]


class PostgresAuditLog:
    """Same contract over a Postgres table. Used when FIREWALL_POSTGRES_URL is set."""

    DDL = """
    CREATE TABLE IF NOT EXISTS audit (
        id BIGSERIAL PRIMARY KEY,
        ts TIMESTAMPTZ NOT NULL,
        prev TEXT NOT NULL,
        hash TEXT NOT NULL UNIQUE,
        record JSONB NOT NULL
    )
    """

    def __init__(self, dsn: str) -> None:
        import psycopg

        self._conn = psycopg.connect(dsn, autocommit=True)
        self._lock = threading.Lock()
        with self._conn.cursor() as cur:
            cur.execute(self.DDL)
            cur.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1")
            row = cur.fetchone()
        self._prev = row[0] if row else GENESIS

    def record(self, **fields: Any) -> dict[str, Any]:
        entry = {"ts": dt.datetime.now(dt.UTC).isoformat(), **fields}
        with self._lock:
            sealed = seal(self._prev, entry)
            with self._conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO audit (ts, prev, hash, record) VALUES (%s, %s, %s, %s)",
                    (sealed["ts"], sealed["prev"], sealed["hash"], json.dumps(sealed, default=str)),
                )
            self._prev = sealed["hash"]
        return sealed

    def read_all(self) -> list[dict[str, Any]]:
        with self._conn.cursor() as cur:
            cur.execute("SELECT record FROM audit ORDER BY id")
            return [row[0] for row in cur.fetchall()]

    def tail(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._conn.cursor() as cur:
            cur.execute("SELECT record FROM audit ORDER BY id DESC LIMIT %s", (limit,))
            return [row[0] for row in reversed(cur.fetchall())]


def open_audit(path: Path, dsn: str | None = None) -> AuditSink:
    """Postgres when configured, JSONL otherwise. `make bench` must work with neither."""
    if dsn:
        try:
            return PostgresAuditLog(dsn)
        except Exception as exc:
            log.error(
                "postgres audit unavailable, falling back to jsonl", extra={"error": str(exc)}
            )
    return JsonlAuditLog(path)
