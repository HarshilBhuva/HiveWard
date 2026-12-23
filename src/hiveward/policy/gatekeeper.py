"""Allowlist gatekeeper validating findings and PatchProposal actions before execution."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from hiveward.contracts.policy import ActionTier, PolicyDecision

if TYPE_CHECKING:
    from hiveward.contracts.alerts import Finding
    from hiveward.contracts.remediation import PatchAction, PatchProposal

TARGET_PREFIX = "hiveward-target-"

_ALLOWED_KINDS: frozenset[str] = frozenset(
    {
        "update_package",
        "write_config",
        "apply_patch",
        "restart_service",
        "set_file_mode",
        "sshd_harden_config",
        "apache_restrict_root_directory",
    }
)

_UNSAFE_VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "remote pipe to shell (curl/wget | sh)",
        re.compile(r"\b(?:curl|wget)\b[^\n]*\|\s*(?:sh|bash|zsh|dash|python3?)\b", re.IGNORECASE),
    ),
    (
        "shell command chaining operator",
        re.compile(r"(?:;|&&|\|\|)"),
    ),
    (
        "command substitution",
        re.compile(r"(?:\$\([^)]*\)|`[^`]*`)"),
    ),
    (
        "raw privileged shell invocation",
        re.compile(r"\b(?:rm\s+-rf\s+/|chmod\s+777\b|mkfs\b|dd\s+if=|nc\s+-e\b)", re.IGNORECASE),
    ),
    (
        "docker daemon escape attempt",
        re.compile(r"(?:docker\.sock|--privileged|--pid=host|--net=host)", re.IGNORECASE),
    ),
)

_PATH_TRAVERSAL_RE = re.compile(r"(?:^|/)\.\.(?:/|$)")
_ALLOWED_PACKAGE_RE = re.compile(r"^[a-zA-Z0-9._+-]+(?:=[a-zA-Z0-9._:+-]+)?$")
_ALLOWED_SERVICE_RE = re.compile(r"^[a-zA-Z0-9_.-]+$")
_ALLOWED_FILE_MODE_RE = re.compile(r"^0?[0-7]{3}$")
_ALLOWED_SSHD_KEYS: frozenset[str] = frozenset(
    {"PermitRootLogin", "PasswordAuthentication", "MaxAuthTries", "PerSourcePenalties"}
)


def can_enter_sandbox(
    finding: Finding, *, required_target_prefix: str = TARGET_PREFIX
) -> PolicyDecision:
    """Determine whether a Finding is permitted to enter automated sandbox patching."""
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


class Gatekeeper:
    """Validates findings and PatchProposal objects against strict allowlists."""

    def __init__(self, *, required_target_prefix: str = TARGET_PREFIX) -> None:
        self._required_target_prefix = required_target_prefix

    def can_enter_sandbox(self, finding: Finding) -> PolicyDecision:
        """Delegate sandbox eligibility check with this gatekeeper's target prefix."""
        return can_enter_sandbox(finding, required_target_prefix=self._required_target_prefix)

    def validate_patch_proposal(self, proposal: PatchProposal) -> PolicyDecision:
        """Alias for ``evaluate`` providing explicit naming for Phase 3 callers."""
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

        for idx, action in enumerate(proposal.actions):
            action_label = f"actions[{idx}]({action.kind}:{action.target_path})"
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

    def _validate_action(self, action: PatchAction) -> list[str]:
        errors: list[str] = []

        if action.kind not in _ALLOWED_KINDS:
            errors.append(f"Action kind '{action.kind}' is not allowlisted.")
            return errors

        if _PATH_TRAVERSAL_RE.search(action.target_path):
            errors.append("Path traversal ('..') is forbidden in target_path.")

        values_to_scan = [action.target_path, action.value, *action.parameters.values()]
        if any("\x00" in item for item in values_to_scan):
            errors.append("Null bytes are forbidden.")

        for label, pattern in _UNSAFE_VALUE_PATTERNS:
            if any(pattern.search(item) for item in values_to_scan):
                errors.append(f"Blocked unsafe pattern: {label}.")

        if action.kind == "update_package" and not _ALLOWED_PACKAGE_RE.match(action.value):
            errors.append("Package specifier contains disallowed characters.")
        elif action.kind == "restart_service" and not _ALLOWED_SERVICE_RE.match(action.value):
            errors.append("Service name contains disallowed characters.")
        elif action.kind == "set_file_mode" and not _ALLOWED_FILE_MODE_RE.match(action.value):
            errors.append("File mode must be a valid 3-digit octal permission (e.g. 0640).")
        elif action.kind == "sshd_harden_config":
            bad_keys = sorted(set(action.parameters) - _ALLOWED_SSHD_KEYS)
            if bad_keys:
                errors.append(f"Disallowed sshd directive(s): {bad_keys}.")
            if action.target_path != "/etc/ssh/sshd_config":
                errors.append("sshd_harden_config must target '/etc/ssh/sshd_config'.")
        elif (
            action.kind == "apache_restrict_root_directory"
            and action.target_path != "/usr/local/apache2/conf/httpd.conf"
        ):
            errors.append(
                "apache_restrict_root_directory must target '/usr/local/apache2/conf/httpd.conf'."
            )

        return errors
