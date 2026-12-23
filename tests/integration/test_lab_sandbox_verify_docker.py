"""End-to-end live Docker integration test for Phase 3 clone-only sandbox verification."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import docker
import pytest
import yaml

from hiveward.runtime.docker_hygiene import ZeroResidueDockerContext, snapshot_docker_state
from hiveward.runtime.llm_client import DeterministicHeuristicLLMClient
from hiveward.runtime.orchestrator import Orchestrator
from hiveward.runtime.sandbox import _read_file_from_container
from hiveward.runtime.telemetry import collect_container_telemetry

COMPOSE_FILE = Path(__file__).resolve().parents[2] / "lab" / "docker-compose.yml"


@pytest.mark.docker
def test_lab_sandbox_dual_verification_and_zero_residue() -> None:
    client = docker.from_env()
    try:
        baseline = snapshot_docker_state(client)
        with ZeroResidueDockerContext(client=client) as hygiene:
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

                # Snapshot live target configs BEFORE sandbox run to prove zero live mutation.
                live_ssh = client.containers.get("hiveward-target-ssh")
                live_web = client.containers.get("hiveward-target-web")
                ssh_before = _read_file_from_container(live_ssh, "/etc/ssh/sshd_config")
                web_before = _read_file_from_container(
                    live_web, "/usr/local/apache2/conf/httpd.conf"
                )

                events = collect_container_telemetry(client)
                orchestrator = Orchestrator(llm_client=DeterministicHeuristicLLMClient())
                alerts = orchestrator.run_remediation_loop_sync(
                    events,
                    enable_sandbox=True,
                    hygiene=hygiene,
                    run_id=hygiene.run_id,
                )
                assert len(alerts) == 3

                ssh_alert = next(a for a in alerts if "T1110.001" in a.mitre_attack_ids)
                assert ssh_alert.remediation_status == "sandbox_verified"
                assert ssh_alert.sandbox_proof is not None
                assert ssh_alert.sandbox_proof.security_check_passed is True
                assert ssh_alert.sandbox_proof.availability_check_passed is True
                assert ssh_alert.sandbox_proof.verified is True
                assert ssh_alert.sandbox_proof.sandbox_cleaned is True
                assert ssh_alert.patch_proposal is not None
                assert ssh_alert.patch_proposal.config_diff
                assert yaml.safe_load(ssh_alert.patch_proposal.ansible_playbook_yaml)

                web_alert = next(a for a in alerts if "CVE-2021-41773" in a.cve_ids)
                assert web_alert.remediation_status == "sandbox_verified"
                assert web_alert.sandbox_proof is not None
                assert web_alert.sandbox_proof.security_check_passed is True
                assert web_alert.sandbox_proof.availability_check_passed is True
                assert web_alert.sandbox_proof.verified is True
                assert web_alert.sandbox_proof.sandbox_cleaned is True
                assert web_alert.patch_proposal is not None
                assert web_alert.patch_proposal.config_diff
                assert yaml.safe_load(web_alert.patch_proposal.ansible_playbook_yaml)

                pi_alert = next(a for a in alerts if "AML.T0051" in a.mitre_attack_ids)
                assert pi_alert.quarantine_enforced is True
                assert pi_alert.remediation_status == "blocked_by_quarantine"
                assert pi_alert.sandbox_proof is None

                # Confirm live targets were NEVER mutated by Phase 3 clone-only verification.
                assert _read_file_from_container(live_ssh, "/etc/ssh/sshd_config") == ssh_before
                assert (
                    _read_file_from_container(live_web, "/usr/local/apache2/conf/httpd.conf")
                    == web_before
                )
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
