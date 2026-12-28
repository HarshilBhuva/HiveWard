"""Composable 5-primitive remediation proposal and sandbox verification contracts."""

import hashlib
import json
from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from hiveward.contracts.policy import ActionTier

ConfigValidator = Literal["sshd", "httpd", "nginx", "none"]
SupportedPackageManager = Literal["apk", "apt", "dnf"]
SupportedService = Literal["sshd", "httpd", "nginx", "redis"]
ReloadStrategy = Literal["hup", "graceful", "restart"]


class ConfigReplaceAction(BaseModel):
    """Declarative substring/block replacement inside an allowlisted configuration file."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: Literal["config_replace"] = "config_replace"
    path: str = Field(..., min_length=1, max_length=512)
    search_block: str = Field(..., min_length=1, max_length=4_096)
    replace_block: str = Field(..., min_length=1, max_length=4_096)
    validator: ConfigValidator = "none"
    description: str = Field(..., min_length=1, max_length=256)


class PackageUpgradeAction(BaseModel):
    """Declarative package upgrade executed via fixed argv (never shell=True)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: Literal["package_upgrade"] = "package_upgrade"
    manager: SupportedPackageManager
    packages: list[str] = Field(..., min_length=1, max_length=16)
    description: str = Field(..., min_length=1, max_length=256)


class FilePermissionsAction(BaseModel):
    """Declarative octal permission and optional ownership hardening on an allowlisted path."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: Literal["file_permissions"] = "file_permissions"
    path: str = Field(..., min_length=1, max_length=512)
    mode: str = Field(..., pattern=r"^0?[0-7]{3,4}$")
    owner: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9_.-]+(?::[a-zA-Z0-9_.-]+)?$")
    description: str = Field(..., min_length=1, max_length=256)


class SysctlSetAction(BaseModel):
    """Declarative kernel parameter hardening under allowlisted sysctl namespaces."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: Literal["sysctl_set"] = "sysctl_set"
    key: str = Field(..., min_length=3, max_length=128)
    value: str = Field(..., min_length=1, max_length=64)
    description: str = Field(..., min_length=1, max_length=256)


class ServiceReloadAction(BaseModel):
    """Declarative reload/restart of an allowlisted daemon."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: Literal["service_reload"] = "service_reload"
    service: SupportedService
    strategy: ReloadStrategy = "hup"
    description: str = Field(..., min_length=1, max_length=256)


PrimitiveAction = Annotated[
    ConfigReplaceAction
    | PackageUpgradeAction
    | FilePermissionsAction
    | SysctlSetAction
    | ServiceReloadAction,
    Field(discriminator="kind"),
]


class PatchProposal(BaseModel):
    """Proposed remediation plan composed strictly of safe allowlisted primitives."""

    model_config = ConfigDict(extra="forbid")

    proposal_id: str = Field(..., min_length=1, max_length=128)
    finding_id: str = Field(..., min_length=1, max_length=128)
    target_id: str = Field(..., min_length=1, max_length=128)
    tier: ActionTier = ActionTier.TIER1_SANDBOX
    rationale: str = Field(..., min_length=1, max_length=2_048)
    actions: list[PrimitiveAction] = Field(..., min_length=1, max_length=6)
    rollback_plan: str = Field(..., min_length=1, max_length=2_048)
    ansible_playbook_yaml: str = Field(default="", max_length=32_768)
    config_diff: str = Field(default="", max_length=32_768)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @property
    def target_name(self) -> str:
        """Alias for the target container name (always starts with ``hiveward-target-``)."""
        return self.target_id


FeedbackStage = Literal["gatekeeper", "sandbox_apply", "security_gate", "availability_gate"]


class AttemptFeedback(BaseModel):
    """Sanitized deterministic failure feedback passed to Attempt 2 of self-correction."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    attempt: int = Field(..., ge=1, le=2)
    stage: FeedbackStage
    reason: str = Field(..., min_length=1, max_length=2_048)
    validator_stderr: str = Field(default="", max_length=2_048)


class SandboxProof(BaseModel):
    """Deterministic evidence record proving a patch was verified in an isolated clone."""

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
    attempts_used: int = Field(default=1, ge=1)
    attempt_notes: list[str] = Field(default_factory=list)
    before_cve_ids: list[str] = Field(default_factory=list)
    after_cve_ids: list[str] = Field(default_factory=list)
    fixed_cve_ids: list[str] = Field(default_factory=list)
    introduced_cve_ids: list[str] = Field(default_factory=list)
    verified_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


def compute_proof_sha256(proof: SandboxProof) -> str:
    """Compute a canonical JSON SHA-256 digest for tamper-evident proof reporting."""
    canonical = json.dumps(proof.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
