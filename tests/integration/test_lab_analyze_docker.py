"""End-to-end live Docker integration test for Phase 2 triage and SOC alerting."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import docker
import pytest

from hiveward.contracts.policy import ActionTier
from hiveward.runtime.docker_hygiene import ZeroResidueDockerContext, snapshot_docker_state
from hiveward.runtime.llm_client import DeterministicHeuristicLLMClient
from hiveward.runtime.orchestrator import Orchestrator
from hiveward.runtime.telemetry import collect_container_telemetry

COMPOSE_FILE = Path(__file__).resolve().parents[2] / "lab" / "docker-compose.yml"


@pytest.mark.docker
def test_lite_lab_analyze_emits_three_soc_alerts_zero_residue() -> None:
    client = docker.from_env()
    try:
        baseline = snapshot_docker_state(client)
        with ZeroResidueDockerContext(client=client):
            try:
                subprocess.run(
                    [
                        "docker",
                        "compose",
                        "-f",
                        str(COMPOSE_FILE),
                        "--profile",
                        "lite",
                        "build",
                        "--no-cache",
                    ],
                    check=True,
                )
                subprocess.run(
                    [
                        "docker",
                        "compose",
                        "-f",
                        str(COMPOSE_FILE),
                        "--profile",
                        "lite",
                        "up",
                        "-d",
                        "hiveward-target-ssh",
                        "hiveward-target-web",
                    ],
                    check=True,
                )
                redteam = subprocess.run(
                    [
                        "docker",
                        "compose",
                        "-f",
                        str(COMPOSE_FILE),
                        "--profile",
                        "lite",
                        "up",
                        "--no-log-prefix",
                        "--exit-code-from",
                        "hiveward-redteam-runner",
                        "hiveward-redteam-runner",
                    ],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                report = json.loads(
                    redteam.stdout[redteam.stdout.index("{") : redteam.stdout.rindex("}") + 1]
                )
                assert report["all_passed"] is True

                events = collect_container_telemetry(client)
                orchestrator = Orchestrator(llm_client=DeterministicHeuristicLLMClient())
                alerts = orchestrator.run_triage_sync(events, run_id="docker-p2-test")

                assert len(alerts) == 3
                attack_ids = {mid for a in alerts for mid in a.mitre_attack_ids}
                cve_ids = {cve for a in alerts for cve in a.cve_ids}
                assert {"T1110.001", "T1190", "AML.T0051"}.issubset(attack_ids)
                assert "CVE-2021-41773" in cve_ids

                quarantined = [a for a in alerts if a.quarantine_enforced]
                assert len(quarantined) == 1
                assert quarantined[0].recommended_tier == ActionTier.TIER2_HUMAN_APPROVAL
            finally:
                subprocess.run(
                    [
                        "docker",
                        "compose",
                        "-f",
                        str(COMPOSE_FILE),
                        "--profile",
                        "lite",
                        "down",
                        "--volumes",
                        "--remove-orphans",
                        "--rmi",
                        "all",
                    ],
                    check=False,
                )
        post = snapshot_docker_state(client)
        assert baseline.diff(post) == {}
    finally:
        client.close()
