"""End-to-end live Docker integration test for Phase 1 lite cyber range."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import docker
import pytest

from hiveward.runtime.docker_hygiene import ZeroResidueDockerContext, snapshot_docker_state
from hiveward.runtime.telemetry import collect_container_telemetry

COMPOSE_FILE = Path(__file__).resolve().parents[2] / "lab" / "docker-compose.yml"


@pytest.mark.docker
def test_lite_lab_scenarios_and_zero_residue() -> None:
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
                assert redteam.returncode == 0
                report = json.loads(
                    redteam.stdout[redteam.stdout.index("{") : redteam.stdout.rindex("}") + 1]
                )
                assert report["all_passed"] is True

                events = collect_container_telemetry(client)
                sources = {ev.source for ev in events}
                assert "ssh-auth" in sources
                assert "apache-access" in sources
                assert any(
                    flag.rule_id == "PI-001" for ev in events for flag in ev.sanitization_flags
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
