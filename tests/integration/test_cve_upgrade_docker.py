"""Live Docker integration test for Trivy ``--scan-cves`` ``package_upgrade`` target."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

import pytest

from hiveward.contracts.alerts import TelemetryEvent
from hiveward.runtime.docker_hygiene import ZeroResidueDockerContext
from hiveward.runtime.inspector import TargetInspector
from hiveward.runtime.llm_client import DeterministicHeuristicLLMClient
from hiveward.runtime.orchestrator import Orchestrator
from hiveward.runtime.sandbox import SandboxRunner
from hiveward.runtime.trivy import TrivyScanner
from hiveward.soc.runbooks import build_operator_runbook

REPO_ROOT = Path(__file__).resolve().parents[2]
COMPOSE_FILE = REPO_ROOT / "lab" / "docker-compose.yml"
TARGET_NAME = "hiveward-target-cve"


def _wait_healthy(container_name: str, timeout: float = 45.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        proc = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Health.Status}}", container_name],
            check=False,
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0 and proc.stdout.strip() == "healthy":
            return
        time.sleep(0.5)
    raise AssertionError(f"Container {container_name} did not become healthy in time.")


@pytest.mark.docker
def test_live_trivy_cve_package_upgrade_zero_residue() -> None:
    with ZeroResidueDockerContext(run_id="test-cve-upgrade") as hygiene:
        try:
            subprocess.run(
                [
                    "docker",
                    "compose",
                    "-f",
                    str(COMPOSE_FILE),
                    "--profile",
                    "cve",
                    "up",
                    "-d",
                    "--build",
                    TARGET_NAME,
                ],
                check=True,
            )
            _wait_healthy(TARGET_NAME)

            trivy = TrivyScanner(enabled=True)
            inspector = TargetInspector(trivy_scanner=trivy)
            sandbox = SandboxRunner(trivy_scanner=trivy)
            profile = inspector.inspect(TARGET_NAME, hygiene, scan_cves=True)
            assert profile.trivy_scanned is True
            assert profile.package_manager == "apk"
            assert len(profile.cves) >= 1, "Expected >=1 fixable HIGH/CRITICAL CVE in alpine:3.19.0"

            audit_event = TelemetryEvent(
                event_id="cve-audit-1",
                source="config-audit",
                target_id=TARGET_NAME,
                raw_message=(
                    f"Read-only Trivy CVE audit on {TARGET_NAME}: "
                    f"{len(profile.cves)} fixable CVE(s) discovered."
                ),
                metadata={
                    "event_subtype": "cve_audit",
                    "cve_ids": [c.cve_id for c in profile.cves],
                },
            )
            orchestrator = Orchestrator(
                llm_client=DeterministicHeuristicLLMClient(),
                inspector=inspector,
                sandbox_runner=sandbox,
                scan_cves=True,
            )
            alerts = orchestrator.run_remediation_loop_sync(
                [audit_event],
                enable_sandbox=True,
                hygiene=hygiene,
                run_id="test-cve-upgrade",
            )
            assert len(alerts) == 1
            card = alerts[0]
            assert card.remediation_status == "sandbox_verified"
            assert card.sandbox_proof is not None
            assert card.sandbox_proof.verified is True
            assert card.sandbox_proof.security_check_passed is True
            assert card.sandbox_proof.availability_check_passed is True
            assert len(card.sandbox_proof.fixed_cve_ids) >= 1
            assert card.sandbox_proof.introduced_cve_ids == []

            runbook = build_operator_runbook(card)
            assert runbook is not None
            assert "sudo apk upgrade" in runbook.apply_cmd
        finally:
            subprocess.run(
                [
                    "docker",
                    "compose",
                    "-f",
                    str(COMPOSE_FILE),
                    "--profile",
                    "cve",
                    "down",
                    "--volumes",
                    "--remove-orphans",
                ],
                check=False,
            )
