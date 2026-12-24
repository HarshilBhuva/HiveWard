"""Unit tests for strict Pydantic v2 contracts and the 5 safe primitives."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from hiveward.contracts import (
    ActionTier,
    ConfigReplaceAction,
    DiscoveredConfig,
    FilePermissionsAction,
    Finding,
    PackageUpgradeAction,
    PatchProposal,
    PolicyDecision,
    SandboxProof,
    ServiceReloadAction,
    Severity,
    SocAlertCard,
    SysctlSetAction,
    TargetProfile,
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


def test_five_primitives_and_proposal_validation() -> None:
    proposal = PatchProposal(
        proposal_id="prop-1",
        finding_id="f-1",
        target_id="hiveward-target-web",
        tier=ActionTier.TIER1_SANDBOX,
        rationale="Apply defense-in-depth hardening",
        actions=[
            ConfigReplaceAction(
                path="/etc/ssh/sshd_config",
                search_block="PermitRootLogin yes",
                replace_block="PermitRootLogin no",
                validator="sshd",
                description="Disable root login",
            ),
            PackageUpgradeAction(
                manager="apk",
                packages=["openssl"],
                description="Upgrade openssl",
            ),
            FilePermissionsAction(
                path="/etc/ssh/sshd_config",
                mode="0600",
                owner="root:root",
                description="Restrict config mode",
            ),
            SysctlSetAction(
                key="net.ipv4.conf.all.rp_filter",
                value="1",
                description="Enable rp_filter",
            ),
            ServiceReloadAction(
                service="sshd",
                strategy="hup",
                description="Reload sshd",
            ),
        ],
        rollback_plan="Restore backup.",
    )
    restored = PatchProposal.model_validate_json(proposal.model_dump_json())
    assert len(restored.actions) == 5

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
        checks_run=["generic_security_gate", "auto_availability_gate"],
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


def test_target_profile_and_policy_decision_forbid_extra_fields() -> None:
    profile = TargetProfile(
        target_id="hiveward-target-ssh",
        os_id="alpine",
        os_version="3.21",
        package_manager="apk",
        listening_tcp_ports=[22],
        processes=["sshd"],
        discovered_configs=[
            DiscoveredConfig(
                path="/etc/ssh/sshd_config",
                sha256=SAMPLE_SHA256,
                excerpt="PermitRootLogin yes",
            )
        ],
    )
    assert profile.listening_tcp_ports == [22]

    with pytest.raises(ValidationError):
        PolicyDecision(
            allowed=True,
            required_tier=ActionTier.TIER1_SANDBOX,
            extra_field=123,  # type: ignore[call-arg]
        )
