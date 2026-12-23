"""Telemetry, finding, and SOC alerting contracts."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from hiveward.contracts.policy import ActionTier, SanitizationFlag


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
    confidence: float = Field(..., ge=0.0, le=1.0)
    detected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class SocAlertCard(BaseModel):
    """Human-readable, structured SOC alert card dispatched after verification."""

    model_config = ConfigDict(extra="forbid")

    alert_id: str = Field(..., min_length=1, max_length=128)
    finding: Finding
    recommended_tier: ActionTier
    summary: str = Field(..., min_length=1, max_length=2_048)
    verification_status: str = Field(default="pending", min_length=1, max_length=64)
    artifact_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
