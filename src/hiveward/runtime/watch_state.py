"""SQLite-backed state store for ``hiveward watch`` cooldown deduplication and LLM budgets."""

from __future__ import annotations

import hashlib
import sqlite3
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path
    from types import TracebackType

_BUDGET_WINDOW_SECONDS = 3600.0


def compute_fingerprint(
    target_id: str,
    category: str,
    rule_refs: list[str],
    cve_ids: list[str],
) -> str:
    """Compute a deterministic SHA-256 hex digest identifying a recurring incident cluster."""
    normalized_rules = ",".join(sorted({r.strip() for r in rule_refs if r.strip()}))
    normalized_cves = ",".join(sorted({c.strip().upper() for c in cve_ids if c.strip()}))
    canonical = f"{target_id.strip()}|{category.strip()}|{normalized_rules}|{normalized_cves}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class WatchStateStore:
    """Parameterized SQLite WAL store tracking alert cooldowns and hourly LLM budget usage."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path), timeout=15.0)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA busy_timeout=5000;")
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cooldowns (
                    fingerprint TEXT PRIMARY KEY,
                    target_id TEXT NOT NULL,
                    last_triggered_at REAL NOT NULL,
                    last_alert_id TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS llm_budget (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    called_at REAL NOT NULL,
                    run_id TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_llm_budget_called_at
                ON llm_budget (called_at)
                """
            )

    @property
    def db_path(self) -> Path:
        """Return the SQLite database file path."""
        return self._db_path

    @staticmethod
    def compute_fingerprint(
        target_id: str,
        category: str,
        rule_refs: list[str],
        cve_ids: list[str],
    ) -> str:
        """Compute a deterministic SHA-256 hex digest identifying a recurring incident cluster."""
        return compute_fingerprint(target_id, category, rule_refs, cve_ids)

    def is_on_cooldown(
        self,
        fingerprint: str,
        cooldown_seconds: int,
        *,
        now: float | None = None,
    ) -> bool:
        """Return True when ``fingerprint`` was triggered within the last ``cooldown_seconds``."""
        if cooldown_seconds <= 0:
            return False
        current = time.time() if now is None else now
        row = self._conn.execute(
            "SELECT last_triggered_at FROM cooldowns WHERE fingerprint = ?",
            (fingerprint,),
        ).fetchone()
        if row is None:
            return False
        last_triggered_at = float(row[0])
        return (current - last_triggered_at) < float(cooldown_seconds)

    def record_trigger(
        self,
        fingerprint: str,
        target_id: str,
        alert_id: str,
        *,
        now: float | None = None,
    ) -> None:
        """Insert or update the last trigger timestamp for ``fingerprint``."""
        current = time.time() if now is None else now
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO cooldowns (fingerprint, target_id, last_triggered_at, last_alert_id)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    target_id = excluded.target_id,
                    last_triggered_at = excluded.last_triggered_at,
                    last_alert_id = excluded.last_alert_id
                """,
                (fingerprint, target_id, current, alert_id),
            )

    def _prune_old_budget_entries(self, current: float) -> None:
        cutoff = current - _BUDGET_WINDOW_SECONDS
        with self._conn:
            self._conn.execute("DELETE FROM llm_budget WHERE called_at < ?", (cutoff,))

    def can_consume_budget(
        self,
        max_per_hour: int,
        *,
        now: float | None = None,
    ) -> bool:
        """Return True if fewer than ``max_per_hour`` calls occurred in the trailing 3600s."""
        if max_per_hour <= 0:
            return False
        current = time.time() if now is None else now
        self._prune_old_budget_entries(current)
        cutoff = current - _BUDGET_WINDOW_SECONDS
        row = self._conn.execute(
            "SELECT COUNT(*) FROM llm_budget WHERE called_at >= ?",
            (cutoff,),
        ).fetchone()
        used = int(row[0]) if row is not None else 0
        return used < max_per_hour

    def record_budget_use(
        self,
        run_id: str,
        count: int = 1,
        *,
        now: float | None = None,
    ) -> None:
        """Record ``count`` LLM budget call(s) at ``now`` for ``run_id``."""
        if count <= 0:
            return
        current = time.time() if now is None else now
        rows = [(current, run_id) for _ in range(count)]
        with self._conn:
            self._conn.executemany(
                "INSERT INTO llm_budget (called_at, run_id) VALUES (?, ?)",
                rows,
            )

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    def __enter__(self) -> WatchStateStore:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()
