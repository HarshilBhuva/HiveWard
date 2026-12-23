"""Full live Docker lifecycle test: attack -> triage -> sandbox -> approve -> rollback."""

from __future__ import annotations

import json
import subprocess
from typing import TYPE_CHECKING

import docker
import pytest

from hiveward.contracts.remediation import ApprovalDecision, compute_proof_sha256
from hiveward.runtime.docker_hygiene import ZeroResidueDockerContext, snapshot_docker_state
from hiveward.runtime.llm_client import DeterministicHeuristicLLMClient
from hiveward.runtime.orchestrator import Orchestrator
from hiveward.runtime.remediator import RemediationDeniedError, Remediator
from hiveward.runtime.telemetry import collect_container_telemetry

if TYPE_CHECKING:
    from pathlib import Path

from pathlib import Path as _Path

COMPOSE_FILE = _Path(__file__).resolve().parents[2] / "lab" / "docker-compose.yml"


@pytest.mark.docker
def test_full_lab_approval_and_rollback_zero_residue(tmp_path: Path) -> None:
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

                events = collect_container_telemetry(client)
                orchestrator = Orchestrator(llm_client=DeterministicHeuristicLLMClient())
                alerts = orchestrator.run_remediation_loop_sync(
                    events,
                    enable_sandbox=True,
                    hygiene=hygiene,
                    run_id=hygiene.run_id,
                )

                remediator = Remediator()

                # 1. Quarantined AML.T0051 card MUST be denied live apply.
                pi_card = next(a for a in alerts if "AML.T0051" in a.mitre_attack_ids)
                bad_decision = ApprovalDecision(
                    alert_id=pi_card.alert_id,
                    proposal_id="none",
                    approved=True,
                    approver="test-operator",
                    reason="Should be denied",
                    sandbox_proof_sha256="0" * 64,
                )
                with pytest.raises(RemediationDeniedError):
                    remediator.apply_approved_card(pi_card, bad_decision, tmp_path / "bak", hygiene)

                # 2. Approve & apply verified CVE-2021-41773 fix to live hiveward-target-web.
                web_card = next(a for a in alerts if "CVE-2021-41773" in a.cve_ids)
                assert web_card.patch_proposal is not None
                assert web_card.sandbox_proof is not None
                web_decision = ApprovalDecision(
                    alert_id=web_card.alert_id,
                    proposal_id=web_card.patch_proposal.proposal_id,
                    approved=True,
                    approver="test-operator",
                    reason="Sandbox proof verified",
                    sandbox_proof_sha256=compute_proof_sha256(web_card.sandbox_proof),
                )
                apply_record = remediator.apply_approved_card(
                    web_card, web_decision, tmp_path / "bak", hygiene
                )
                assert apply_record.applied is True
                assert apply_record.post_apply_security_passed is True
                assert apply_record.post_apply_availability_passed is True

                # 3. Manual rollback restores exact pre-apply SHA-256 and keeps /health 200.
                rb_record = remediator.rollback_target(apply_record, hygiene)
                assert rb_record.rolled_back is True
                assert rb_record.matches_pre_apply is True
                assert rb_record.availability_check_passed is True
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
