"""Typed Pydantic v2 contracts shared across HiveWard components."""

from hiveward.contracts.alerts import (
    Finding,
    RemediationStatus,
    Severity,
    SocAlertCard,
    TelemetryCluster,
    TelemetryEvent,
)
from hiveward.contracts.policy import ActionTier, PolicyDecision, SanitizationFlag
from hiveward.contracts.remediation import (
    ConfigReplaceAction,
    FilePermissionsAction,
    PackageUpgradeAction,
    PatchProposal,
    PrimitiveAction,
    SandboxProof,
    ServiceReloadAction,
    SysctlSetAction,
    compute_proof_sha256,
)
from hiveward.contracts.target import DiscoveredConfig, PackageManager, TargetProfile

__all__ = [
    "ActionTier",
    "ConfigReplaceAction",
    "DiscoveredConfig",
    "FilePermissionsAction",
    "Finding",
    "PackageManager",
    "PackageUpgradeAction",
    "PatchProposal",
    "PolicyDecision",
    "PrimitiveAction",
    "RemediationStatus",
    "SandboxProof",
    "SanitizationFlag",
    "ServiceReloadAction",
    "Severity",
    "SocAlertCard",
    "SysctlSetAction",
    "TargetProfile",
    "TelemetryCluster",
    "TelemetryEvent",
    "compute_proof_sha256",
]
