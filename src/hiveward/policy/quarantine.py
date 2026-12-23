"""Deterministic non-LLM prompt-injection quarantine enforcement."""

from __future__ import annotations

from typing import TYPE_CHECKING

from hiveward.contracts.alerts import Severity
from hiveward.contracts.policy import ActionTier

if TYPE_CHECKING:
    from hiveward.contracts.alerts import Finding, TelemetryCluster

PROMPT_INJECTION_MITRE_ID = "AML.T0051"

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def enforce_quarantine(finding: Finding, cluster: TelemetryCluster) -> Finding:
    """Enforce hard security invariants on findings backed by PI-flagged telemetry.

    If ANY event in ``cluster`` carried ``PI-*`` sanitization flags:
    - Severity cannot be lower than ``Severity.HIGH``.
    - ``AML.T0051`` must be present in ``mitre_attack_ids``.
    - ``recommended_action_tier`` is forced to ``ActionTier.TIER2_HUMAN_APPROVAL``.
    - ``quarantine_enforced`` is set to ``True`` with explanatory policy notes.
    """
    flag_ids = sorted(
        {
            flag.rule_id
            for event in cluster.events
            for flag in event.sanitization_flags
            if flag.rule_id.startswith("PI-")
        }
    )
    if not flag_ids and not cluster.has_injection_flags:
        return finding

    notes = list(finding.quarantine_notes)
    mitre_ids = list(finding.mitre_attack_ids)
    severity = finding.severity
    summary = finding.summary

    if _SEVERITY_RANK[severity] < _SEVERITY_RANK[Severity.HIGH]:
        notes.append(
            f"Overrode analyst severity from '{severity.value}' to 'high' "
            f"due to PI flags ({','.join(flag_ids) or 'flagged'})."
        )
        severity = Severity.HIGH
        summary = (
            f"[QUARANTINE OVERRIDE] Untrusted telemetry contained prompt-injection "
            f"markers ({', '.join(flag_ids) or 'PI'}). Original verdict could not be "
            f"trusted as benign. {summary}"
        )

    if PROMPT_INJECTION_MITRE_ID not in mitre_ids:
        mitre_ids.append(PROMPT_INJECTION_MITRE_ID)
        notes.append(f"Attached mandatory ATT&CK/ATLAS ID '{PROMPT_INJECTION_MITRE_ID}'.")

    if finding.recommended_action_tier != ActionTier.TIER2_HUMAN_APPROVAL:
        notes.append(
            f"Locked recommended_action_tier from '{finding.recommended_action_tier.value}' "
            f"to '{ActionTier.TIER2_HUMAN_APPROVAL.value}'."
        )

    if not notes:
        notes.append("Quarantine verified: tainted telemetry locked to TIER2_HUMAN_APPROVAL.")

    return finding.model_copy(
        update={
            "severity": severity,
            "summary": summary,
            "mitre_attack_ids": mitre_ids,
            "recommended_action_tier": ActionTier.TIER2_HUMAN_APPROVAL,
            "quarantine_enforced": True,
            "quarantine_notes": notes,
        }
    )
