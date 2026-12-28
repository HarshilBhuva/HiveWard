"""End-to-end Docker integration test for the blind Nginx target proof."""

from __future__ import annotations

import io
import subprocess
import tarfile
from pathlib import Path
from typing import Any

import docker
import pytest

from hiveward.contracts.alerts import TelemetryEvent
from hiveward.runtime.docker_hygiene import ZeroResidueDockerContext, snapshot_docker_state
from hiveward.runtime.inspector import TargetInspector
from hiveward.runtime.llm_client import DeterministicHeuristicLLMClient
from hiveward.runtime.orchestrator import Orchestrator
from hiveward.soc.runbooks import build_operator_runbook

COMPOSE_FILE = Path(__file__).resolve().parents[2] / "lab" / "docker-compose.yml"


def _read_file_from_container(container: Any, path: str) -> str:
    stream, _stat = container.get_archive(path)
    buf = io.BytesIO()
    for chunk in stream:
        buf.write(chunk)
    buf.seek(0)
    with tarfile.open(fileobj=buf, mode="r:*") as tar:
        member = next(m for m in tar.getmembers() if m.isfile())
        extracted = tar.extractfile(member)
        assert extracted is not None
        return extracted.read().decode("utf-8", errors="replace")


@pytest.mark.docker
def test_blind_target_nginx_hunt_and_zero_residue() -> None:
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
                        "blind",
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
                        "blind",
                        "up",
                        "-d",
                        "hiveward-target-blind",
                    ],
                    check=True,
                )

                live_blind = client.containers.get("hiveward-target-blind")
                cfg_before = _read_file_from_container(live_blind, "/etc/nginx/http.d/default.conf")
                assert "autoindex on;" in cfg_before
                assert "server_tokens on;" in cfg_before

                # 1. Inspect target read-only via disposable clone.
                profile = TargetInspector().inspect("hiveward-target-blind", hygiene)
                assert profile.os_id == "alpine"
                assert profile.package_manager == "apk"
                assert 80 in profile.listening_tcp_ports
                assert profile.healthcheck_cmd is not None
                discovered_paths = [c.path for c in profile.discovered_configs]
                assert "/etc/nginx/http.d/default.conf" in discovered_paths

                # 2. Run Orchestrator over a clean config-audit event (mirroring `hiveward hunt`).
                audit_event = TelemetryEvent(
                    event_id="blind-hunt-audit-1",
                    source="config-audit",
                    target_id="hiveward-target-blind",
                    raw_message=(
                        f"Read-only config audit on hiveward-target-blind: "
                        f"{len(discovered_paths)} config(s) discovered."
                    ),
                    metadata={
                        "event_subtype": "config_audit",
                        "config_paths": discovered_paths,
                    },
                )
                orchestrator = Orchestrator(llm_client=DeterministicHeuristicLLMClient())
                alerts = orchestrator.run_remediation_loop_sync(
                    [audit_event],
                    enable_sandbox=True,
                    hygiene=hygiene,
                    run_id=hygiene.run_id,
                )

                assert len(alerts) == 1
                card = alerts[0]
                assert card.quarantine_enforced is False
                assert card.remediation_status == "sandbox_verified"
                assert card.sandbox_proof is not None
                assert card.sandbox_proof.security_check_passed is True
                assert card.sandbox_proof.availability_check_passed is True
                assert card.patch_proposal is not None
                assert "autoindex off;" in card.patch_proposal.config_diff
                assert "server_tokens off;" in card.patch_proposal.config_diff
                assert "ansible.builtin.replace" in card.patch_proposal.ansible_playbook_yaml

                runbook = build_operator_runbook(card)
                assert runbook is not None
                assert "sudo " in runbook.backup_cmd
                assert "sudo " in runbook.apply_cmd
                assert "nginx -t" in runbook.validate_and_reload_cmd

                # 3. Prove live target container remained strictly unmutated.
                cfg_after = _read_file_from_container(live_blind, "/etc/nginx/http.d/default.conf")
                assert cfg_after == cfg_before
            finally:
                subprocess.run(
                    [
                        "docker",
                        "compose",
                        "-f",
                        str(COMPOSE_FILE),
                        "--profile",
                        "blind",
                        "down",
                        "--rmi",
                        "local",
                        "-v",
                        "--remove-orphans",
                    ],
                    check=False,
                )

        post = snapshot_docker_state(client)
        assert baseline.diff(post) == {}
    finally:
        client.close()
