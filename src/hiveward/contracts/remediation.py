"""Remediation proposal and sandbox verification proof contracts."""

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
