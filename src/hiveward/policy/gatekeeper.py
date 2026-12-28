"""Generic allowlist gatekeeper enforcing safety invariants across the 5 safe primitives."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from hiveward.contracts.policy import ActionTier, PolicyDecision
from hiveward.contracts.remediation import (
    ConfigReplaceAction,
    FilePermissionsAction,
    PackageUpgradeAction,
    PatchProposal,
    PrimitiveAction,
    ServiceReloadAction,
    SysctlSetAction,
)

if TYPE_CHECKING:
    from hiveward.contracts.alerts import Finding

TARGET_PREFIX = "hiveward-target-"
MAX_ACTIONS_PER_PROPOSAL = 6
MAX_BLOCK_LINES = 40

_ALLOWED_CONFIG_ROOTS: tuple[str, ...] = (
    "/etc/",
    "/usr/local/apache2/conf/",
    "/usr/local/etc/",
    "/opt/",
)

_DENIED_PATHS: tuple[str, ...] = (
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/sudoers.d/",
    "/root/.ssh/",
    "/bin/",
    "/sbin/",
    "/usr/bin/",
    "/usr/sbin/",
)

_PATH_TRAVERSAL_RE = re.compile(r"(?:^|/)\.\.(?:/|$)")
_PACKAGE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,127}$")
_OCTAL_MODE_RE = re.compile(r"^0?[0-7]{3,4}$")
_SYSCTL_KEY_RE = re.compile(r"^(?:net|kernel)\.[a-z0-9_]+(?:\.[a-z0-9_]+)+$")
_SYSCTL_VALUE_RE = re.compile(r"^[0-9]+(?:\s+[0-9]+){0,3}$")

_DANGEROUS_DIRECTIVES_RE = re.compile(
    r"(?:\bProxyCommand\b|\bForceCommand\b|\bAuthorizedKeysCommand\b|"
    r"\bExecStart\b|\bIncludeOptional\b|\blua_|\$\(|`|;|&&|\|\||\||\bcurl\b|\bwget\b)",
    re.IGNORECASE,
)


def can_enter_sandbox(
    finding: Finding, *, required_target_prefix: str = TARGET_PREFIX
) -> PolicyDecision:
    """Determine whether a Finding is permitted to enter automated sandbox verification."""
    reasons: list[str] = []
    if finding.quarantine_enforced:
        reasons.append(
            "Finding is quarantined due to prompt-injection telemetry; automated patching blocked."
        )
    if finding.recommended_action_tier != ActionTier.TIER1_SANDBOX:
        reasons.append(
            f"Finding tier '{finding.recommended_action_tier.value}' is not eligible "
            f"for automated sandbox entry (requires '{ActionTier.TIER1_SANDBOX.value}')."
        )
    if not finding.target_id.startswith(required_target_prefix):
        reasons.append(
            f"Target '{finding.target_id}' is not allowlisted "
            f"(must start with '{required_target_prefix}')."
        )

    allowed = len(reasons) == 0
    return PolicyDecision(
        allowed=allowed,
        required_tier=ActionTier.TIER1_SANDBOX if allowed else ActionTier.TIER2_HUMAN_APPROVAL,
        reasons=reasons,
        rejected_actions=[],
    )


def _validate_managed_path(path: str) -> list[str]:
    errors: list[str] = []
    if "\x00" in path:
        errors.append("Null bytes are forbidden in path.")
        return errors
    if _PATH_TRAVERSAL_RE.search(path):
        errors.append("Path traversal ('..') is forbidden.")
    if not path.startswith("/"):
        errors.append("Path must be absolute.")
    if not any(path.startswith(root) for root in _ALLOWED_CONFIG_ROOTS):
        errors.append(
            f"Path '{path}' is outside allowed configuration roots {_ALLOWED_CONFIG_ROOTS}."
        )
    for denied in _DENIED_PATHS:
        if path == denied or path.startswith(denied.rstrip("/") + "/") or path.startswith(denied):
            errors.append(f"Path '{path}' is explicitly denied by policy.")
            break
    return errors


class Gatekeeper:
    """Validates findings and PatchProposal objects composed of the 5 safe primitives."""

    def __init__(self, *, required_target_prefix: str = TARGET_PREFIX) -> None:
        self._required_target_prefix = required_target_prefix

    def can_enter_sandbox(self, finding: Finding) -> PolicyDecision:
        """Delegate sandbox eligibility check with this gatekeeper's target prefix."""
        return can_enter_sandbox(finding, required_target_prefix=self._required_target_prefix)

    def validate_patch_proposal(self, proposal: PatchProposal) -> PolicyDecision:
        """Alias for ``evaluate`` providing explicit naming for callers."""
        return self.evaluate(proposal)

    def evaluate(self, proposal: PatchProposal) -> PolicyDecision:
        """Evaluate a PatchProposal and return an explicit allow/deny PolicyDecision."""
        reasons: list[str] = []
        rejected: list[str] = []

        if not proposal.target_id.startswith(self._required_target_prefix):
            reasons.append(
                f"Target '{proposal.target_id}' is not allowlisted "
                f"(must start with '{self._required_target_prefix}')."
            )

        if proposal.tier == ActionTier.TIER0_READ:
            reasons.append("Patch proposals cannot execute under TIER0_READ.")

        if len(proposal.actions) > MAX_ACTIONS_PER_PROPOSAL:
            reasons.append(
                f"Proposal contains {len(proposal.actions)} actions "
                f"(exceeds max {MAX_ACTIONS_PER_PROPOSAL})."
            )

        for idx, action in enumerate(proposal.actions):
            action_label = f"actions[{idx}]({action.kind})"
            action_errors = self._validate_action(action)
            if action_errors:
                rejected.append(action_label)
                reasons.extend(f"{action_label}: {err}" for err in action_errors)

        allowed = len(reasons) == 0
        required_tier = (
            ActionTier.TIER2_HUMAN_APPROVAL
            if proposal.tier == ActionTier.TIER2_HUMAN_APPROVAL
            else ActionTier.TIER1_SANDBOX
        )
        return PolicyDecision(
            allowed=allowed,
            required_tier=required_tier,
            reasons=reasons,
            rejected_actions=rejected,
        )

    def _validate_action(self, action: PrimitiveAction) -> list[str]:
        if isinstance(action, ConfigReplaceAction):
            return self._validate_config_replace(action)
        if isinstance(action, PackageUpgradeAction):
            return self._validate_package_upgrade(action)
        if isinstance(action, FilePermissionsAction):
            return self._validate_file_permissions(action)
        if isinstance(action, SysctlSetAction):
            return self._validate_sysctl(action)
        if isinstance(action, ServiceReloadAction):
            return []
        return [f"Unsupported primitive action type: {type(action).__name__}."]

    def _validate_config_replace(self, action: ConfigReplaceAction) -> list[str]:
        errors = _validate_managed_path(action.path)
        if "\x00" in action.search_block or "\x00" in action.replace_block:
            errors.append("Null bytes are forbidden in config blocks.")
        if len(action.search_block.splitlines()) > MAX_BLOCK_LINES:
            errors.append(f"search_block exceeds max {MAX_BLOCK_LINES} lines.")
        if len(action.replace_block.splitlines()) > MAX_BLOCK_LINES:
            errors.append(f"replace_block exceeds max {MAX_BLOCK_LINES} lines.")
        check_block = action.replace_block
        if action.validator == "nginx":
            # Nginx requires a trailing semicolon on directives; mid-line ';' stays blocked.
            check_block = "\n".join(line.rstrip(";") for line in check_block.splitlines())
        match = _DANGEROUS_DIRECTIVES_RE.search(check_block)
        if match:
            errors.append(f"Blocked dangerous directive/operator '{match.group(0)}' in replace.")
        return errors

    def _validate_package_upgrade(self, action: PackageUpgradeAction) -> list[str]:
        errors: list[str] = []
        for pkg in action.packages:
            if pkg.startswith("-"):
                errors.append(f"Package '{pkg}' cannot start with '-'.")
            elif not _PACKAGE_NAME_RE.match(pkg):
                errors.append(f"Package '{pkg}' contains disallowed characters.")
        return errors

    def _validate_file_permissions(self, action: FilePermissionsAction) -> list[str]:
        errors = _validate_managed_path(action.path)
        if not _OCTAL_MODE_RE.match(action.mode):
            errors.append(f"Invalid octal mode '{action.mode}'.")
        return errors

    def _validate_sysctl(self, action: SysctlSetAction) -> list[str]:
        errors: list[str] = []
        if not _SYSCTL_KEY_RE.match(action.key):
            errors.append(f"Sysctl key '{action.key}' is not under an allowlisted namespace.")
        if not _SYSCTL_VALUE_RE.match(action.value):
            errors.append(f"Sysctl value '{action.value}' contains disallowed characters.")
        return errors
