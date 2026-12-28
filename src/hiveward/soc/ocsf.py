"""Pure OCSF Detection Finding (class_uid: 2004) exporter for HiveWard SOC alerts."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from hiveward import __version__
from hiveward.contracts.remediation import compute_proof_sha256

if TYPE_CHECKING:
    from hiveward.contracts.alerts import SocAlertCard

_SEVERITY_ID_MAP: dict[str, int] = {
    "info": 1,
    "low": 2,
    "medium": 3,
    "high": 4,
    "critical": 5,
}


def _map_status(card: SocAlertCard) -> tuple[int, str]:
    if card.quarantine_enforced:
        return 3, "Suppressed"
    if card.remediation_status == "sandbox_verified":
        return 1, "New"
    if card.remediation_status in {"blocked_by_policy", "sandbox_failed"}:
        return 2, "In Progress"
    return 1, "New"


def _build_attacks(attack_ids: list[str]) -> list[dict[str, Any]]:
    attacks: list[dict[str, Any]] = []
    for raw_id in attack_ids:
        uid = raw_id.strip()
        if not uid:
            continue
        framework = "MITRE ATLAS" if uid.upper().startswith("AML.") else "MITRE ATT&CK"
        attacks.append(
            {
                "technique": {
                    "uid": uid,
                    "name": uid,
                },
                "tactic": {
                    "uid": uid,
                    "name": framework,
                },
            }
        )
    return attacks


def _build_vulnerabilities(card: SocAlertCard) -> list[dict[str, Any]]:
    fixed_set: set[str] = set()
    if card.sandbox_proof is not None:
        fixed_set.update(card.sandbox_proof.fixed_cve_ids)

    all_cves = sorted({*card.cve_ids, *fixed_set})
    vulnerabilities: list[dict[str, Any]] = []
    for cve_id in all_cves:
        entry: dict[str, Any] = {
            "cve": {"uid": cve_id},
            "severity": card.finding.severity.value.capitalize(),
        }
        if cve_id in fixed_set:
            entry["fix_available"] = True
            entry["is_fix_available"] = True
        vulnerabilities.append(entry)
    return vulnerabilities


def render_ocsf_findings(
    cards: list[SocAlertCard],
    *,
    schema_version: str = "1.1.0",
) -> list[dict[str, Any]]:
    """Render SocAlertCard objects as OCSF Detection Finding events (``class_uid: 2004``)."""
    findings: list[dict[str, Any]] = []
    for card in cards:
        severity_val = card.finding.severity.value.lower()
        severity_id = _SEVERITY_ID_MAP.get(severity_val, 0)
        status_id, status_name = _map_status(card)
        event_time_ms = int(card.created_at.timestamp() * 1000)

        proof_sha256: str | None = None
        attempts_used: int | None = None
        if card.sandbox_proof is not None:
            proof_sha256 = compute_proof_sha256(card.sandbox_proof)
            attempts_used = card.sandbox_proof.attempts_used

        finding_types = ["Security Alert"]
        if card.quarantine_enforced:
            finding_types.append("Prompt Injection Quarantine")
        if card.cve_ids or (card.sandbox_proof and card.sandbox_proof.fixed_cve_ids):
            finding_types.append("Vulnerability")

        evidences = [
            {
                "data": excerpt,
                "name": f"sanitized_evidence_{idx}",
            }
            for idx, excerpt in enumerate(card.evidence_excerpts, start=1)
        ]

        record: dict[str, Any] = {
            "activity_id": 1,
            "activity_name": "Create",
            "category_uid": 2,
            "category_name": "Findings",
            "class_uid": 2004,
            "class_name": "Detection Finding",
            "type_uid": 200401,
            "type_name": "Detection Finding: Create",
            "severity_id": severity_id,
            "severity": severity_val.capitalize(),
            "status_id": status_id,
            "status": status_name,
            "time": event_time_ms,
            "message": card.summary,
            "metadata": {
                "version": schema_version,
                "product": {
                    "name": "HiveWard",
                    "vendor_name": "HiveWard",
                    "version": __version__,
                },
            },
            "finding_info": {
                "uid": card.alert_id,
                "title": card.finding.title,
                "desc": card.finding.summary,
                "types": finding_types,
                "attacks": _build_attacks(card.mitre_attack_ids),
            },
            "vulnerabilities": _build_vulnerabilities(card),
            "resources": [
                {
                    "name": card.finding.target_id,
                    "type": "Container",
                }
            ],
            "evidences": evidences,
            "unmapped": {
                "remediation_status": card.remediation_status,
                "quarantine_enforced": card.quarantine_enforced,
                "recommended_tier": card.recommended_tier.value,
                "sandbox_proof_sha256": proof_sha256,
                "attempts_used": attempts_used,
            },
        }
        findings.append(record)
    return findings
