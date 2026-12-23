"""Allowlist gatekeeper validating PatchProposal actions before execution."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from hiveward.contracts.policy import ActionTier, PolicyDecision

if TYPE_CHECKING:
    from hiveward.contracts.remediation import PatchAction, PatchProposal

TARGET_PREFIX = "hiveward-target-"

_ALLOWED_KINDS: frozenset[str] = frozenset(
    {
        "update_package",
        "write_config",
        "apply_patch",
        "restart_service",
        "set_file_mode",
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


class Gatekeeper:
    """Validates PatchProposal objects against strict allowlists and target boundaries."""

    def __init__(self, *, required_target_prefix: str = TARGET_PREFIX) -> None:
        self._required_target_prefix = required_target_prefix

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

        if "\x00" in action.target_path or "\x00" in action.value:
            errors.append("Null bytes are forbidden.")

        for label, pattern in _UNSAFE_VALUE_PATTERNS:
            if pattern.search(action.value) or pattern.search(action.target_path):
                errors.append(f"Blocked unsafe pattern: {label}.")

        if action.kind == "update_package" and not _ALLOWED_PACKAGE_RE.match(action.value):
            errors.append("Package specifier contains disallowed characters.")
        elif action.kind == "restart_service" and not _ALLOWED_SERVICE_RE.match(action.value):
            errors.append("Service name contains disallowed characters.")
        elif action.kind == "set_file_mode" and not _ALLOWED_FILE_MODE_RE.match(action.value):
            errors.append("File mode must be a valid 3-digit octal permission (e.g. 0640).")

        return errors
