"""Policy, action-tier, and sanitization contracts."""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class ActionTier(StrEnum):
    """Authorization tier required before an action may execute."""

    TIER0_READ = "TIER0_READ"
    TIER1_SANDBOX = "TIER1_SANDBOX"
    TIER2_HUMAN_APPROVAL = "TIER2_HUMAN_APPROVAL"


class SanitizationFlag(BaseModel):
    """Represents a single prompt-injection or suspicious pattern match."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: str = Field(..., min_length=1, max_length=64)
    category: str = Field(..., min_length=1, max_length=64)
    description: str = Field(..., min_length=1, max_length=256)
    matched_excerpt: str = Field(..., max_length=160)


class PolicyDecision(BaseModel):
    """Result returned by the gatekeeper when evaluating a proposal."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    allowed: bool
    required_tier: ActionTier
    reasons: list[str] = Field(default_factory=list)
    rejected_actions: list[str] = Field(default_factory=list)
