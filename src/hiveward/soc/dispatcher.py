"""Structured JSON and optional webhook SOC alert dispatchers."""

from __future__ import annotations

import json
import os
from typing import TYPE_CHECKING, Protocol

import httpx
import structlog

if TYPE_CHECKING:
    from pathlib import Path

    from hiveward.contracts.alerts import SocAlertCard

logger = structlog.get_logger(__name__)


class AlertDispatcher(Protocol):
    """Protocol for delivering structured SOC alert cards."""

    def dispatch(self, alert: SocAlertCard) -> None:
        """Emit a single SOC alert card to the configured sink."""
        ...


SOCDispatcher = AlertDispatcher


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
    """Optional SOC webhook sink using httpx (disabled unless URL is configured)."""

    def __init__(
        self,
        *,
        webhook_url: str | None = None,
        timeout_seconds: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._webhook_url = (
            webhook_url
            if webhook_url is not None
            else os.environ.get("HIVEWARD_SOC_WEBHOOK_URL", "")
        ).strip()
        self._timeout_seconds = timeout_seconds
        self._transport = transport

    @property
    def enabled(self) -> bool:
        """Return True when a webhook URL is configured."""
        return bool(self._webhook_url)

    def dispatch(self, alert: SocAlertCard) -> None:
        """POST the SOC alert card JSON to the configured webhook URL when enabled."""
        if not self.enabled:
            return
        payload = {
            "alert_id": alert.alert_id,
            "severity": alert.finding.severity.value,
            "title": alert.finding.title,
            "target_id": alert.finding.target_id,
            "recommended_tier": alert.recommended_tier.value,
            "quarantine_enforced": alert.quarantine_enforced,
            "mitre_attack_ids": alert.mitre_attack_ids,
            "cve_ids": alert.cve_ids,
            "summary": alert.summary,
            "evidence_excerpts": alert.evidence_excerpts,
            "timeline": alert.timeline,
        }
        with httpx.Client(timeout=self._timeout_seconds, transport=self._transport) as client:
            response = client.post(self._webhook_url, json=payload)
            response.raise_for_status()
