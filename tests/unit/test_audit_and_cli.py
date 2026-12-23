"""Unit tests for audit logger, artifact manifest, SOC dispatcher, and CLI."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from typer.testing import CliRunner

from hiveward import __version__
from hiveward.cli import app
from hiveward.contracts import ActionTier, Finding, Severity, SocAlertCard
from hiveward.runtime.audit import ArtifactManifest, AuditLogger, compute_sha256
from hiveward.soc.dispatcher import StructuredJsonDispatcher

if TYPE_CHECKING:
    from pathlib import Path


def test_audit_logger_and_artifact_manifest(tmp_path: Path) -> None:
    log_path = tmp_path / "audit" / "events.jsonl"
    logger = AuditLogger(log_path)
    logger.append("finding_created", {"finding_id": "f-1"}, run_id="run-1")
    logger.append("alert_sent", {"alert_id": "a-1"}, run_id="run-1")

    lines = log_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    first = json.loads(lines[0])
    assert first["run_id"] == "run-1"
    assert first["event_type"] == "finding_created"

    manifest = ArtifactManifest.from_paths("run-1", [log_path])
    assert len(manifest.artifacts) == 1
    assert manifest.artifacts[0].sha256 == compute_sha256(log_path)
    assert manifest.artifacts[0].size_bytes == log_path.stat().st_size


def test_structured_json_dispatcher_records_alert() -> None:
    dispatcher = StructuredJsonDispatcher()
    alert = SocAlertCard(
        alert_id="alert-1",
        finding=Finding(
            finding_id="f-1",
            title="Test finding",
            summary="Test summary",
            severity=Severity.MEDIUM,
            target_id="hiveward-target-app",
            confidence=0.8,
        ),
        recommended_tier=ActionTier.TIER1_SANDBOX,
        summary="Ready for triage.",
    )
    dispatcher.dispatch(alert)
    assert len(dispatcher.dispatched) == 1
    assert dispatcher.dispatched[0].alert_id == "alert-1"


def test_cli_version() -> None:
    runner = CliRunner()
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == f"hiveward {__version__}"
