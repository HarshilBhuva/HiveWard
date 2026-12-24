"""Structured JSON, Markdown case report, and webhook SOC alert dispatchers."""

from __future__ import annotations

import json
import os
from typing import TYPE_CHECKING, Any, Literal, Protocol

import httpx
import structlog

from hiveward.soc.runbooks import build_operator_runbook

if TYPE_CHECKING:
    from pathlib import Path

    from hiveward.contracts.alerts import SocAlertCard

logger = structlog.get_logger(__name__)

WebhookFormat = Literal["generic", "slack", "discord"]


class AlertDispatcher(Protocol):
    """Protocol for delivering structured SOC alert cards."""

    def dispatch(self, alert: SocAlertCard) -> None:
        """Emit a single SOC alert card to the configured sink."""
        ...


SOCDispatcher = AlertDispatcher


def _generic_payload(alert: SocAlertCard) -> dict[str, Any]:
    return {
        "alert_id": alert.alert_id,
        "severity": alert.finding.severity.value,
        "title": alert.finding.title,
        "target_id": alert.finding.target_id,
        "recommended_tier": alert.recommended_tier.value,
        "quarantine_enforced": alert.quarantine_enforced,
        "remediation_status": alert.remediation_status,
        "mitre_attack_ids": alert.mitre_attack_ids,
        "cve_ids": alert.cve_ids,
        "summary": alert.summary,
        "evidence_excerpts": alert.evidence_excerpts,
        "timeline": alert.timeline,
    }


def build_slack_payload(alert: SocAlertCard) -> dict[str, Any]:
    """Build a Slack Block Kit webhook payload for a SOC alert card."""
    badge = " [QUARANTINED]" if alert.quarantine_enforced else ""
    ids = ", ".join(alert.mitre_attack_ids + alert.cve_ids) or "none"
    header = f"[{alert.finding.severity.value.upper()}]{badge} {alert.finding.title}"
    return {
        "text": f"{header} on {alert.finding.target_id}",
        "blocks": [
            {"type": "header", "text": {"type": "plain_text", "text": header[:150]}},
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Target:*\n`{alert.finding.target_id}`"},
                    {"type": "mrkdwn", "text": f"*Tier:*\n`{alert.recommended_tier.value}`"},
                    {"type": "mrkdwn", "text": f"*ATT&CK/CVE:*\n`{ids}`"},
                    {"type": "mrkdwn", "text": f"*Remediation:*\n`{alert.remediation_status}`"},
                ],
            },
            {"type": "section", "text": {"type": "mrkdwn", "text": alert.summary[:2_000]}},
        ],
    }


def build_discord_payload(alert: SocAlertCard) -> dict[str, Any]:
    """Build a Discord embed webhook payload for a SOC alert card."""
    ids = ", ".join(alert.mitre_attack_ids + alert.cve_ids) or "none"
    color_map = {
        "critical": 0xD92D20,
        "high": 0xF79009,
        "medium": 0xEAAA08,
        "low": 0x2E90FA,
        "info": 0x667085,
    }
    return {
        "embeds": [
            {
                "title": f"[{alert.finding.severity.value.upper()}] {alert.finding.title}"[:256],
                "description": alert.summary[:2_000],
                "color": color_map.get(alert.finding.severity.value, 0x667085),
                "fields": [
                    {"name": "Target", "value": alert.finding.target_id, "inline": True},
                    {"name": "Tier", "value": alert.recommended_tier.value, "inline": True},
                    {
                        "name": "Quarantined",
                        "value": "YES" if alert.quarantine_enforced else "no",
                        "inline": True,
                    },
                    {"name": "ATT&CK / CVE", "value": ids, "inline": False},
                    {
                        "name": "Remediation",
                        "value": alert.remediation_status,
                        "inline": True,
                    },
                ],
            }
        ]
    }


def render_markdown_report(cards: list[SocAlertCard]) -> str:
    """Render an analyst-ready SOC Markdown case report from SocAlertCard records."""
    lines: list[str] = [
        "# HiveWard SOC Case Report",
        "",
        "## Executive Summary",
        "",
        "| Alert ID | Severity | Target | ATT&CK / CVE | Quarantine | Remediation | Title |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for card in cards:
        ids = ", ".join(card.mitre_attack_ids + card.cve_ids) or "-"
        quar = "YES" if card.quarantine_enforced else "no"
        lines.append(
            f"| `{card.alert_id}` | **{card.finding.severity.value.upper()}** | "
            f"`{card.finding.target_id}` | `{ids}` | {quar} | `{card.remediation_status}` | "
            f"{card.finding.title} |"
        )

    for card in cards:
        ids = ", ".join(card.mitre_attack_ids + card.cve_ids) or "none"
        lines.extend(
            [
                "",
                "---",
                "",
                f"## {card.finding.title} (`{card.alert_id}`)",
                "",
                f"- **Severity**: `{card.finding.severity.value.upper()}`",
                f"- **Target**: `{card.finding.target_id}`",
                f"- **Recommended Tier**: `{card.recommended_tier.value}`",
                f"- **ATT&CK / CVE**: `{ids}`",
                f"- **Remediation Status**: `{card.remediation_status}`",
            ]
        )
        if card.quarantine_enforced:
            lines.extend(
                [
                    "",
                    "> **QUARANTINE ENFORCED**: Prompt-injection markers detected in telemetry. "
                    "Automated patching is blocked pending human SOC review.",
                ]
            )
        lines.extend(["", f"**Summary**: {card.summary}"])

        if card.timeline:
            lines.extend(["", "### Timeline", ""])
            for entry in card.timeline:
                lines.append(f"- `{entry}`")

        if card.sandbox_proof is not None:
            proof = card.sandbox_proof
            sec = "PASS" if proof.security_check_passed else "FAIL"
            avail = "PASS" if proof.availability_check_passed else "FAIL"
            lines.extend(
                [
                    "",
                    "### Dual Verification Gate Proof",
                    "",
                    f"- **Security Check**: `{sec}` — {proof.security_check_detail}",
                    f"- **Availability Check**: `{avail}` — {proof.availability_check_detail}",
                    f"- **Verified**: `{proof.verified}` · "
                    f"**Sandbox Cleaned**: `{proof.sandbox_cleaned}`",
                    f"- **Diff SHA-256**: `{proof.diff_sha256}`",
                ]
            )

        if card.patch_proposal is not None:
            prop = card.patch_proposal
            if prop.config_diff:
                lines.extend(
                    [
                        "",
                        "### Proposed Config Diff",
                        "",
                        "```diff",
                        prop.config_diff.rstrip(),
                        "```",
                    ]
                )
            if prop.ansible_playbook_yaml:
                lines.extend(
                    [
                        "",
                        "### Rendered Ansible Playbook",
                        "",
                        "```yaml",
                        prop.ansible_playbook_yaml.rstrip(),
                        "```",
                    ]
                )
            runbook = build_operator_runbook(card)
            if runbook is not None:
                lines.extend(
                    [
                        "",
                        "### Human Remediation Runbook (Apply with `sudo`)",
                        "",
                        "> HiveWard operates with zero host privileges. Review the sandbox proof "
                        "and diff above, then execute these verified steps on the target host "
                        "under your operator credentials.",
                        "",
                        "**1. Backup**",
                        "```bash",
                        runbook.backup_cmd,
                        "```",
                        "**2. Apply Verified Fix**",
                        "```bash",
                        runbook.apply_cmd,
                        "```",
                        "**3. Validate & Reload**",
                        "```bash",
                        runbook.validate_and_reload_cmd,
                        "```",
                        "**4. Live Verification**",
                        "```bash",
                        runbook.verify_cmd,
                        "```",
                        "**5. Rollback**",
                        "```bash",
                        runbook.rollback_cmd,
                        "```",
                        "**Ansible Alternative**",
                        "```bash",
                        runbook.ansible_check_cmd,
                        runbook.ansible_apply_cmd,
                        "```",
                    ]
                )

    return "\n".join(lines) + "\n"


class StructuredJsonDispatcher:
    """Dispatcher that records SOC alert cards and optionally writes them to JSON/JSONL."""

    def __init__(self, *, output_path: Path | None = None) -> None:
        self._output_path = output_path
        self._dispatched: list[SocAlertCard] = []

    @property
    def dispatched(self) -> tuple[SocAlertCard, ...]:
        """Return alerts dispatched in this session."""
        return tuple(self._dispatched)

    def dispatch(self, alert: SocAlertCard) -> None:
        """Record and emit the alert payload as structured JSON."""
        self._dispatched.append(alert)
        payload = alert.model_dump(mode="json")
        logger.info("soc_alert_dispatched", alert=payload)

    def flush(self) -> Path | None:
        """Write all recorded alerts to ``output_path`` as JSON (or JSONL if ``.jsonl``)."""
        if self._output_path is None:
            return None
        self._output_path.parent.mkdir(parents=True, exist_ok=True)
        records = [alert.model_dump(mode="json") for alert in self._dispatched]
        if self._output_path.suffix == ".jsonl":
            content = "\n".join(json.dumps(r, sort_keys=True) for r in records)
            self._output_path.write_text(f"{content}\n" if content else "", encoding="utf-8")
        else:
            self._output_path.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
        return self._output_path


class WebhookDispatcher:
    """Optional SOC webhook sink supporting generic, Slack, and Discord formats."""

    def __init__(
        self,
        *,
        webhook_url: str | None = None,
        webhook_format: WebhookFormat | None = None,
        timeout_seconds: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._webhook_url = (
            webhook_url
            if webhook_url is not None
            else os.environ.get("HIVEWARD_SOC_WEBHOOK_URL", "")
        ).strip()
        env_fmt = os.environ.get("HIVEWARD_SOC_WEBHOOK_FORMAT", "generic").lower()
        chosen = webhook_format or (
            env_fmt if env_fmt in {"generic", "slack", "discord"} else "generic"
        )
        self._format: WebhookFormat = chosen  # type: ignore[assignment]
        self._timeout_seconds = timeout_seconds
        self._transport = transport

    @property
    def enabled(self) -> bool:
        """Return True when a webhook URL is configured."""
        return bool(self._webhook_url)

    def build_payload(self, alert: SocAlertCard) -> dict[str, Any]:
        """Format an alert card according to the configured webhook format."""
        if self._format == "slack":
            return build_slack_payload(alert)
        if self._format == "discord":
            return build_discord_payload(alert)
        return _generic_payload(alert)

    def dispatch(self, alert: SocAlertCard) -> None:
        """POST the formatted SOC alert card JSON when enabled."""
        if not self.enabled:
            return
        payload = self.build_payload(alert)
        with httpx.Client(timeout=self._timeout_seconds, transport=self._transport) as client:
            response = client.post(self._webhook_url, json=payload)
            response.raise_for_status()
