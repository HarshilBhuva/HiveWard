"""Append-only JSONL audit logger and SHA-256 artifact manifest helpers."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, ConfigDict, Field

if TYPE_CHECKING:
    from pathlib import Path


def compute_sha256(path: Path) -> str:
    """Compute the hex-encoded SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65_536), b""):
            digest.update(chunk)
    return digest.hexdigest()


class ArtifactEntry(BaseModel):
    """Single hashed file entry within an artifact manifest."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    path: str
    sha256: str = Field(..., pattern=r"^[a-fA-F0-9]{64}$")
    size_bytes: int = Field(..., ge=0)


class ArtifactManifest(BaseModel):
    """Immutable manifest pinning SHA-256 digests for run artifacts."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str = Field(..., min_length=1, max_length=128)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    artifacts: list[ArtifactEntry] = Field(default_factory=list)

    @classmethod
    def from_paths(cls, run_id: str, paths: list[Path]) -> ArtifactManifest:
        """Build a manifest by hashing each provided file path."""
        entries = [
            ArtifactEntry(
                path=str(path),
                sha256=compute_sha256(path),
                size_bytes=path.stat().st_size,
            )
            for path in paths
        ]
        return cls(run_id=run_id, artifacts=entries)


class AuditLogger:
    """Append-only JSONL audit log writer."""

    def __init__(self, log_path: Path) -> None:
        self._log_path = log_path
        self._log_path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def log_path(self) -> Path:
        """Return the path to the append-only JSONL log file."""
        return self._log_path

    def append(self, event_type: str, payload: dict[str, Any], *, run_id: str) -> None:
        """Append a single structured JSON record with UTC timestamp."""
        record = {
            "timestamp": datetime.now(UTC).isoformat(),
            "run_id": run_id,
            "event_type": event_type,
            "payload": payload,
        }
        line = json.dumps(record, sort_keys=True, separators=(",", ":"))
        with self._log_path.open("a", encoding="utf-8") as handle:
            handle.write(f"{line}\n")
