"""Unit tests for strict Pydantic v2 contracts."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from hiveward.contracts import (
    ActionTier,
    Finding,
    PatchAction,
    PatchProposal,
    PolicyDecision,
    SandboxProof,
    Severity,
    SocAlertCard,
    TelemetryEvent,
)

SAMPLE_SHA256 = "a" * 64


def test_action_tier_values() -> None:
    assert ActionTier.TIER0_READ.value == "TIER0_READ"
    assert ActionTier.TIER1_SANDBOX.value == "TIER1_SANDBOX"
    assert ActionTier.TIER2_HUMAN_APPROVAL.value == "TIER2_HUMAN_APPROVAL"


def test_telemetry_event_forbids_extra_fields() -> None:
    with pytest.raises(ValidationError):
        TelemetryEvent(
            event_id="evt-1",
            source="nginx",
            target_id="hiveward-target-web",
            raw_message="GET /index.html 200",
            unexpected="boom",  # type: ignore[call-arg]
        )


def test_finding_and_soc_alert_card_roundtrip() -> None:
    finding = Finding(
        finding_id="f-1",
        title="Outdated OpenSSL",
        summary="Vulnerable version detected in target container.",
        severity=Severity.HIGH,
        target_id="hiveward-target-web",
        evidence_event_ids=["evt-1"],
        confidence=0.92,
    )
    alert = SocAlertCard(
        alert_id="alert-1",
        finding=finding,
        recommended_tier=ActionTier.TIER1_SANDBOX,
        summary="Patch verified in sandbox.",
        verification_status="verified",
        artifact_sha256=SAMPLE_SHA256,
    )
    restored = SocAlertCard.model_validate_json(alert.model_dump_json())
    assert restored.alert_id == "alert-1"
    assert restored.finding.severity == Severity.HIGH

    with pytest.raises(ValidationError):
        Finding(
            finding_id="f-2",
            title="Bad confidence",
            summary="Out of range",
            severity=Severity.LOW,
            target_id="hiveward-target-web",
            confidence=1.5,
        )


def test_patch_proposal_and_sandbox_proof_validation() -> None:
    action = PatchAction(
        kind="update_package",
        target_path="system/packages",
        value="openssl=3.0.15",
        description="Upgrade openssl",
    )
    proposal = PatchProposal(
        proposal_id="prop-1",
        finding_id="f-1",
        target_id="hiveward-target-web",
        tier=ActionTier.TIER1_SANDBOX,
        rationale="Mitigate CVE",
        actions=[action],
        rollback_plan="Revert container image tag.",
    )
    assert proposal.actions[0].kind == "update_package"

    with pytest.raises(ValidationError):
        PatchProposal(
            proposal_id="prop-2",
            finding_id="f-1",
            target_id="hiveward-target-web",
            rationale="Empty actions forbidden",
            actions=[],
            rollback_plan="N/A",
        )

    proof = SandboxProof(
        proof_id="proof-1",
        proposal_id="prop-1",
        run_id="run-123",
        passed=True,
        checks_run=["smoke", "version"],
        diff_sha256=SAMPLE_SHA256,
    )
    assert proof.passed is True

    with pytest.raises(ValidationError):
        SandboxProof(
            proof_id="proof-2",
            proposal_id="prop-1",
            run_id="run-123",
            passed=True,
            diff_sha256="not-a-sha256",
        )


def test_policy_decision_forbids_extra_fields() -> None:
    with pytest.raises(ValidationError):
        PolicyDecision(
            allowed=True,
            required_tier=ActionTier.TIER1_SANDBOX,
            extra_field=123,  # type: ignore[call-arg]
        )
