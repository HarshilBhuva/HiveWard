"""Remediation proposal, sandbox verification proof, approval, and rollback contracts."""

import hashlib
import json
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from hiveward.contracts.policy import ActionTier

AllowedActionKind = Literal[
    "update_package",
    "write_config",
    "apply_patch",
    "restart_service",
    "set_file_mode",
    "sshd_harden_config",
    "apache_restrict_root_directory",
]


class PatchAction(BaseModel):
    """Single structured remediation action subject to gatekeeper allowlisting."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: AllowedActionKind
    target_path: str = Field(..., min_length=1, max_length=512)
    value: str = Field(default="", max_length=8_192)
    parameters: dict[str, str] = Field(default_factory=dict)
    description: str = Field(..., min_length=1, max_length=256)


class PatchProposal(BaseModel):
    """Proposed remediation plan targeting a single managed HiveWard target."""

    model_config = ConfigDict(extra="forbid")

    proposal_id: str = Field(..., min_length=1, max_length=128)
    finding_id: str = Field(..., min_length=1, max_length=128)
    target_id: str = Field(..., min_length=1, max_length=128)
    tier: ActionTier = ActionTier.TIER1_SANDBOX
    rationale: str = Field(..., min_length=1, max_length=2_048)
    actions: list[PatchAction] = Field(..., min_length=1)
    rollback_plan: str = Field(..., min_length=1, max_length=2_048)
    ansible_playbook_yaml: str = Field(default="", max_length=16_384)
    config_diff: str = Field(default="", max_length=32_768)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @property
    def target_name(self) -> str:
        """Alias for the target container name (always starts with ``hiveward-target-``)."""
        return self.target_id


class SandboxProof(BaseModel):
    """Deterministic evidence record proving a patch was verified in an isolated sandbox."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    proof_id: str = Field(..., min_length=1, max_length=128)
    proposal_id: str = Field(..., min_length=1, max_length=128)
    run_id: str = Field(..., min_length=1, max_length=128)
    passed: bool
    checks_run: list[str] = Field(default_factory=list)
    diff_sha256: str = Field(..., pattern=r"^[a-fA-F0-9]{64}$")
    stdout_excerpt: str = Field(default="", max_length=4_096)
    snapshot_image_id: str = Field(default="", max_length=256)
    clone_container_name: str = Field(default="", max_length=256)
    security_check_passed: bool = False
    security_check_detail: str = Field(default="", max_length=2_048)
    availability_check_passed: bool = False
    availability_check_detail: str = Field(default="", max_length=2_048)
    verified: bool = False
    sandbox_cleaned: bool = False
    config_diff: str = Field(default="", max_length=32_768)
    verified_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


def compute_proof_sha256(proof: SandboxProof) -> str:
    """Compute a canonical JSON SHA-256 digest binding approvals to an exact SandboxProof."""
    canonical = json.dumps(proof.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ApprovalDecision(BaseModel):
    """Explicit human approval record bound cryptographically to a verified SandboxProof."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    alert_id: str = Field(..., min_length=1, max_length=128)
    proposal_id: str = Field(..., min_length=1, max_length=128)
    approved: bool
    approver: str = Field(..., min_length=1, max_length=128)
    reason: str = Field(..., min_length=1, max_length=1_024)
    sandbox_proof_sha256: str = Field(..., pattern=r"^[a-fA-F0-9]{64}$")
    decided_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ApplyRecord(BaseModel):
    """Immutable audit record capturing a human-approved live apply and dual-gate check."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    alert_id: str = Field(..., min_length=1, max_length=128)
    proposal_id: str = Field(..., min_length=1, max_length=128)
    target_name: str = Field(..., min_length=1, max_length=128)
    action_kind: AllowedActionKind
    pre_apply_config_sha256: str = Field(..., pattern=r"^[a-fA-F0-9]{64}$")
    post_apply_config_sha256: str = Field(..., pattern=r"^[a-fA-F0-9]{64}$")
    backup_path: str = Field(..., min_length=1, max_length=1_024)
    post_apply_security_passed: bool
    post_apply_availability_passed: bool
    applied: bool
    auto_rolled_back: bool = False
    detail: str = Field(default="", max_length=2_048)


class RollbackRecord(BaseModel):
    """Immutable audit record proving a target configuration was restored byte-for-byte."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    target_name: str = Field(..., min_length=1, max_length=128)
    restored_config_sha256: str = Field(..., pattern=r"^[a-fA-F0-9]{64}$")
    matches_pre_apply: bool
    availability_check_passed: bool
    rolled_back: bool
    detail: str = Field(default="", max_length=2_048)
