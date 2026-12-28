"""Lightweight read-only Wazuh MCP telemetry adapter."""

from __future__ import annotations

import os
import uuid
from typing import Any
from urllib.parse import urlparse

import httpx

from hiveward.contracts.alerts import TelemetryEvent
from hiveward.policy.sanitizer import sanitize_telemetry

_SSH_RULE_IDS: frozenset[str] = frozenset({"5710", "5712", "5760", "5763"})
_WEB_TRAVERSAL_RULE_IDS: frozenset[str] = frozenset({"31104", "31106", "31151"})


def normalize_wazuh_alerts(raw_alerts: list[dict[str, Any]]) -> list[TelemetryEvent]:
    """Normalize Wazuh alert JSON records into sanitized TelemetryEvent models."""
    events: list[TelemetryEvent] = []
    for alert in raw_alerts:
        raw_rule = alert.get("rule")
        rule: dict[str, Any] = raw_rule if isinstance(raw_rule, dict) else {}
        raw_agent = alert.get("agent")
        agent: dict[str, Any] = raw_agent if isinstance(raw_agent, dict) else {}
        raw_data = alert.get("data")
        data: dict[str, Any] = raw_data if isinstance(raw_data, dict) else {}

        rule_id = str(rule.get("id", ""))
        agent_name = str(agent.get("name", "hiveward-target-unknown"))
        full_log = str(alert.get("full_log") or rule.get("description") or "")
        user_agent = str(data.get("user_agent") or data.get("srcuser") or "")
        raw_message = f"{full_log} {user_agent}".strip() if user_agent else full_log

        metadata: dict[str, Any] = {
            "wazuh_rule_id": rule_id,
            "wazuh_rule_level": rule.get("level"),
            "wazuh_description": rule.get("description", ""),
        }
        source = "wazuh-alert"
        if rule_id in _SSH_RULE_IDS:
            source = "ssh-auth"
            metadata["event_subtype"] = "ssh_auth_failure"
        elif rule_id in _WEB_TRAVERSAL_RULE_IDS or ".%2e" in raw_message.lower():
            source = "apache-access"
            metadata["event_subtype"] = "apache_path_traversal"
            metadata["path_traversal_detected"] = True
            metadata["cve_hint"] = "CVE-2021-41773"

        event = TelemetryEvent(
            event_id=str(alert.get("id") or f"wazuh-{uuid.uuid4().hex[:12]}"),
            source=source,
            target_id=agent_name,
            raw_message=raw_message,
            metadata=metadata,
        )
        events.append(sanitize_telemetry(event))
    return events


class WazuhMCPClient:
    """Thin read-only httpx client fetching alerts from a Wazuh MCP endpoint."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        token: str | None = None,
        timeout_seconds: float = 15.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base_url = (base_url or os.environ.get("HIVEWARD_WAZUH_MCP_URL") or "").rstrip("/")
        self._token = token if token is not None else os.environ.get("HIVEWARD_WAZUH_MCP_TOKEN", "")
        self._timeout_seconds = timeout_seconds
        self._transport = transport

    @property
    def configured(self) -> bool:
        """Return True when a Wazuh MCP URL is configured."""
        return bool(self._base_url)

    def fetch_alerts(self, *, limit: int = 100) -> list[TelemetryEvent]:
        """Fetch read-only alerts (``wazuh:read`` scope) and normalize + sanitize them."""
        if not self._base_url:
            raise RuntimeError("HIVEWARD_WAZUH_MCP_URL is not configured.")
        headers = {"X-HiveWard-Scope": "wazuh:read"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"

        host = (urlparse(self._base_url).hostname or "").lower()
        is_loopback = host in {"127.0.0.1", "localhost", "::1"}
        with httpx.Client(
            timeout=self._timeout_seconds,
            transport=self._transport,
            trust_env=not is_loopback,
        ) as client:
            response = client.get(
                f"{self._base_url}/alerts",
                params={"limit": limit},
                headers=headers,
            )
            response.raise_for_status()
            payload = response.json()

        raw_alerts = payload.get("alerts", []) if isinstance(payload, dict) else payload
        if not isinstance(raw_alerts, list):
            raise ValueError("Wazuh MCP response must contain a list of alerts.")
        return normalize_wazuh_alerts(raw_alerts)
