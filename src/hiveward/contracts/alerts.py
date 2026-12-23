"""Telemetry, finding, cluster, and SOC alerting contracts."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from hiveward.contracts.policy import ActionTier, SanitizationFlag
from hiveward.contracts.remediation import PatchProposal, SandboxProof

RemediationStatus = Literal[
    "not_applicable",
    "blocked_by_quarantine",
    "blocked_by_policy",
    "sandbox_verified",
    "sandbox_failed",
]


class Severity(StrEnum):
    """Normalized severity level for findings and SOC alerts."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class TelemetryEvent(BaseModel):
    """Raw or sanitized security telemetry event ingested from a target."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(..., min_length=1, max_length=128)
    source: str = Field(..., min_length=1, max_length=128)
    target_id: str = Field(..., min_length=1, max_length=128)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    raw_message: str = Field(..., max_length=32_768)
    sanitized_message: str | None = Field(default=None, max_length=40_960)
    sanitization_flags: list[SanitizationFlag] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class TelemetryCluster(BaseModel):
    """Correlated candidate incident produced by MonitorSubagent."""

    model_config = ConfigDict(extra="forbid")

    cluster_id: str = Field(..., min_length=1, max_length=128)
    category: str = Field(..., min_length=1, max_length=64)
    target_id: str = Field(..., min_length=1, max_length=128)
    events: list[TelemetryEvent] = Field(..., min_length=1)
    has_injection_flags: bool = False
    flag_ids: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    """Structured security finding produced by the analyst stage."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(..., min_length=1, max_length=128)
    title: str = Field(..., min_length=1, max_length=256)
    summary: str = Field(..., min_length=1, max_length=4_096)
    severity: Severity
    target_id: str = Field(..., min_length=1, max_length=128)
    evidence_event_ids: list[str] = Field(default_factory=list)
    rule_references: list[str] = Field(default_factory=list)
    mitre_attack_ids: list[str] = Field(default_factory=list)
    cve_ids: list[str] = Field(default_factory=list)
    evidence_summary: str = Field(default="", max_length=4_096)
    recommended_action_tier: ActionTier = ActionTier.TIER1_SANDBOX
    quarantine_enforced: bool = False
    quarantine_notes: list[str] = Field(default_factory=list)
    confidence: float = Field(..., ge=0.0, le=1.0)
    detected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class SocAlertCard(BaseModel):
    """Human-readable, structured SOC alert card dispatched after analysis/verification."""

    model_config = ConfigDict(extra="forbid")

    alert_id: str = Field(..., min_length=1, max_length=128)
    finding: Finding
    recommended_tier: ActionTier
    summary: str = Field(..., min_length=1, max_length=2_048)
    verification_status: str = Field(default="pending", min_length=1, max_length=64)
    artifact_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    mitre_attack_ids: list[str] = Field(default_factory=list)
    cve_ids: list[str] = Field(default_factory=list)
    quarantine_enforced: bool = False
    evidence_excerpts: list[str] = Field(default_factory=list)
    timeline: list[str] = Field(default_factory=list)
    patch_proposal: PatchProposal | None = None
    sandbox_proof: SandboxProof | None = None
    remediation_status: RemediationStatus = "not_applicable"
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
