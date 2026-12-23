"""Unit tests for Remediator approval preconditions, auto-rollback, and manual rollback."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import pytest

from hiveward.contracts.alerts import Finding, Severity, SocAlertCard
from hiveward.contracts.policy import ActionTier
from hiveward.contracts.remediation import (
    ApprovalDecision,
    PatchAction,
    PatchProposal,
    SandboxProof,
    compute_proof_sha256,
)
from hiveward.runtime.audit import AuditLogger
from hiveward.runtime.remediator import RemediationDeniedError, Remediator

if TYPE_CHECKING:
    from pathlib import Path

ORIG_HTTPD = (
    "ServerName hiveward-target-web\n"
    "<Directory />\n"
    "    AllowOverride none\n"
    "    Require all granted\n"
    "</Directory>\n"
)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _tar_bytes(filename: str, content: str) -> bytes:
    buf = io.BytesIO()
    encoded = content.encode("utf-8")
    with tarfile.open(fileobj=buf, mode="w") as tar:
        info = tarfile.TarInfo(name=filename)
        info.size = len(encoded)
        tar.addfile(info, io.BytesIO(encoded))
    return buf.getvalue()


def _extract_tar_text(data: bytes) -> str:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tar:
        member = next(m for m in tar.getmembers() if m.isfile())
        extracted = tar.extractfile(member)
        assert extracted is not None
        return extracted.read().decode("utf-8")


def _verified_card(
    *,
    target_id: str = "hiveward-target-web",
    quarantined: bool = False,
    verified: bool = True,
    remediation_status: str = "sandbox_verified",
) -> SocAlertCard:
    finding = Finding(
        finding_id="f-web-1",
        title="Apache CVE-2021-41773",
        summary="Path traversal probe",
        severity=Severity.CRITICAL,
        target_id=target_id,
        mitre_attack_ids=["T1190"],
        cve_ids=["CVE-2021-41773"],
        recommended_action_tier=ActionTier.TIER1_SANDBOX,
        quarantine_enforced=quarantined,
        confidence=0.96,
    )
    proposal = PatchProposal(
        proposal_id="prop-web-1",
        finding_id=finding.finding_id,
        target_id=target_id,
        tier=ActionTier.TIER1_SANDBOX,
        rationale="Restrict root directory access.",
        actions=[
            PatchAction(
                kind="apache_restrict_root_directory",
                target_path="/usr/local/apache2/conf/httpd.conf",
                value="Require all denied",
                parameters={"directive": "Require all denied"},
                description="Restrict Apache root directory",
            )
        ],
        rollback_plan="Restore backup.",
    )
    proof = SandboxProof(
        proof_id="proof-1",
        proposal_id=proposal.proposal_id,
        run_id="run-1",
        passed=verified,
        verified=verified,
        security_check_passed=verified,
        availability_check_passed=verified,
        sandbox_cleaned=True,
        diff_sha256="a" * 64,
    )
    return SocAlertCard(
        alert_id="alert-web-1",
        finding=finding,
        recommended_tier=ActionTier.TIER1_SANDBOX,
        summary="Verified fix ready.",
        quarantine_enforced=quarantined,
        patch_proposal=proposal,
        sandbox_proof=proof,
        remediation_status=remediation_status,  # type: ignore[arg-type]
    )


def _decision_for(
    card: SocAlertCard, *, approved: bool = True, proof_sha: str | None = None
) -> ApprovalDecision:
    assert card.patch_proposal is not None and card.sandbox_proof is not None
    return ApprovalDecision(
        alert_id=card.alert_id,
        proposal_id=card.patch_proposal.proposal_id,
        approved=approved,
        approver="sec-ops",
        reason="Reviewed sandbox diff and proof.",
        sandbox_proof_sha256=proof_sha or compute_proof_sha256(card.sandbox_proof),
    )


@dataclass
class _ExecRes:
    exit_code: int = 0
    output: bytes = b"Syntax OK"


@dataclass
class _FakeContainer:
    content: str = ORIG_HTTPD
    probe_json: dict[str, Any] = field(default_factory=dict)
    removed: bool = False

    def get_archive(self, path: str) -> tuple[list[bytes], dict[str, Any]]:
        return [_tar_bytes("httpd.conf", self.content)], {}

    def put_archive(self, path: str, data: bytes) -> bool:
        self.content = _extract_tar_text(data)
        return True

    def exec_run(self, cmd: list[str]) -> _ExecRes:
        return _ExecRes(exit_code=0, output=b"ok")

    def start(self) -> None:
        pass

    def wait(self, timeout: int = 120) -> dict[str, int]:
        return {"StatusCode": 0}

    def logs(self, stdout: bool = True, stderr: bool = True) -> bytes:
        return json.dumps(self.probe_json).encode("utf-8")

    def remove(self, force: bool = False, v: bool = False) -> None:
        self.removed = True


class _FakeHygiene:
    def __init__(self, target: _FakeContainer, probe_json: dict[str, Any]) -> None:
        self.run_id = "run-p4-test"
        self.target = target
        self.probes: list[_FakeContainer] = []

        probes = self.probes

        class _Containers:
            def get(self, name: str) -> _FakeContainer:
                return target

            def create(self, image: str, **kwargs: Any) -> _FakeContainer:
                probe = _FakeContainer(probe_json=probe_json)
                probes.append(probe)
                return probe

        class _Client:
            containers = _Containers()

        self.docker_client = _Client()

    def labels(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        return {"hiveward.managed": "true", "hiveward.run_id": self.run_id, **(extra or {})}


def test_remediator_denies_invalid_preconditions(tmp_path: Path) -> None:
    target = _FakeContainer()
    hygiene = _FakeHygiene(
        target, {"security_check_passed": True, "availability_check_passed": True}
    )
    remediator = Remediator()

    card = _verified_card()
    with pytest.raises(RemediationDeniedError, match="approved is False"):
        remediator.apply_approved_card(card, _decision_for(card, approved=False), tmp_path, hygiene)  # type: ignore[arg-type]

    quarantined = _verified_card(quarantined=True)
    with pytest.raises(RemediationDeniedError, match="quarantined"):
        remediator.apply_approved_card(
            quarantined,
            _decision_for(quarantined),
            tmp_path,
            hygiene,  # type: ignore[arg-type]
        )

    unverified = _verified_card(verified=False)
    with pytest.raises(RemediationDeniedError, match="verified is not True"):
        remediator.apply_approved_card(
            unverified,
            _decision_for(unverified),
            tmp_path,
            hygiene,  # type: ignore[arg-type]
        )

    with pytest.raises(RemediationDeniedError, match="sandbox_proof_sha256"):
        remediator.apply_approved_card(
            card,
            _decision_for(card, proof_sha="b" * 64),
            tmp_path,
            hygiene,  # type: ignore[arg-type]
        )

    bad_target = _verified_card(target_id="prod-web-1")
    with pytest.raises(RemediationDeniedError, match="Gatekeeper denied"):
        remediator.apply_approved_card(
            bad_target,
            _decision_for(bad_target),
            tmp_path,
            hygiene,  # type: ignore[arg-type]
        )


def test_remediator_apply_and_manual_rollback(tmp_path: Path) -> None:
    target = _FakeContainer()
    probe_ok = {
        "security_check_passed": True,
        "availability_check_passed": True,
        "security_detail": "403 Forbidden",
        "availability_detail": "200 OK",
    }
    hygiene = _FakeHygiene(target, probe_ok)
    audit = AuditLogger(tmp_path / "audit.jsonl")
    remediator = Remediator(audit_logger=audit)

    card = _verified_card()
    record = remediator.apply_approved_card(card, _decision_for(card), tmp_path / "bak", hygiene)  # type: ignore[arg-type]

    assert record.applied is True
    assert record.auto_rolled_back is False
    assert record.pre_apply_config_sha256 == _sha256(ORIG_HTTPD)
    assert "Require all denied" in target.content
    assert all(p.removed for p in hygiene.probes)

    rb = remediator.rollback_target(record, hygiene)  # type: ignore[arg-type]
    assert rb.rolled_back is True
    assert rb.matches_pre_apply is True
    assert rb.restored_config_sha256 == record.pre_apply_config_sha256
    assert target.content == ORIG_HTTPD


def test_remediator_auto_rolls_back_when_post_apply_probe_fails(tmp_path: Path) -> None:
    target = _FakeContainer()
    probe_fail = {
        "security_check_passed": True,
        "availability_check_passed": False,
        "security_detail": "403 Forbidden",
        "availability_detail": "500 Internal Server Error",
    }
    hygiene = _FakeHygiene(target, probe_fail)
    remediator = Remediator()

    card = _verified_card()
    record = remediator.apply_approved_card(card, _decision_for(card), tmp_path / "bak", hygiene)  # type: ignore[arg-type]

    assert record.applied is False
    assert record.auto_rolled_back is True
    assert target.content == ORIG_HTTPD
    assert _sha256(target.content) == record.pre_apply_config_sha256
