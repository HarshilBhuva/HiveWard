"""Live Docker E2E test for ``hiveward watch`` with read-only mock Wazuh MCP."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from hiveward.runtime.docker_hygiene import ZeroResidueDockerContext
from hiveward.runtime.watcher import HiveWardWatcher, WatchConfig

REPO_ROOT = Path(__file__).resolve().parents[2]
COMPOSE_FILE = REPO_ROOT / "lab" / "docker-compose.yml"
MOCK_WAZUH_SERVER_PY = REPO_ROOT / "lab" / "targets" / "mock-wazuh-mcp" / "server.py"


def _load_mock_wazuh_factory() -> Any:
    spec = importlib.util.spec_from_file_location("mock_wazuh_mcp_server", MOCK_WAZUH_SERVER_PY)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.create_mock_wazuh_server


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
def test_watch_wazuh_mcp_end_to_end_and_cooldown_dedup(tmp_path: Path) -> None:
    token = "hiveward-test-bearer"  # noqa: S105
    create_mock_wazuh_server = _load_mock_wazuh_factory()
    server = create_mock_wazuh_server("127.0.0.1", 0, token=token)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        with ZeroResidueDockerContext(run_id="test-watch-wazuh") as _hygiene:
            try:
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
                        "--build",
                        "hiveward-target-ssh",
                        "hiveward-target-web",
                    ],
                    check=True,
                )
                _wait_healthy("hiveward-target-ssh")
                _wait_healthy("hiveward-target-web")

                out_dir = tmp_path / "watch-out"
                config = WatchConfig(
                    source="wazuh",
                    interval_seconds=0.1,
                    cooldown_minutes=30,
                    max_concurrent_hunts=2,
                    max_llm_calls_per_hour=20,
                    state_db=tmp_path / "watch.db",
                    out_dir=out_dir,
                    mode="heuristic",
                    max_cycles=2,
                    wazuh_url=f"http://127.0.0.1:{port}",
                    wazuh_token=token,
                    audit_log=tmp_path / "audit.jsonl",
                )
                results = HiveWardWatcher(config).run_sync()
                assert len(results) == 2

                cycle1, cycle2 = results
                assert cycle1.hunts_executed >= 2
                assert cycle2.hunts_executed == 0
                assert cycle2.clusters_skipped_cooldown >= 2

                alerts = json.loads(
                    (out_dir / "latest" / "alerts.json").read_text(encoding="utf-8")
                )
                quarantined = [a for a in alerts if a["quarantine_enforced"]]
                assert quarantined, "Expected AML.T0051 prompt-injection alert to be quarantined"
                assert all(a["remediation_status"] == "blocked_by_quarantine" for a in quarantined)

                verified = [a for a in alerts if a["remediation_status"] == "sandbox_verified"]
                assert len(verified) >= 2
                assert (out_dir / "latest" / "hiveward-report.html").is_file()
                ocsf = json.loads(
                    (out_dir / "latest" / "findings.ocsf.json").read_text(encoding="utf-8")
                )
                assert all(item["class_uid"] == 2004 for item in ocsf)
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
                    ],
                    check=False,
                )
    finally:
        server.shutdown()
        server.server_close()
