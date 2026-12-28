"""Read-only Monitor subagent that deduplicates and clusters telemetry events."""

from __future__ import annotations

import uuid
from collections import defaultdict

from hiveward.agents.base import BaseAgent, SubagentBudget
from hiveward.contracts.alerts import TelemetryCluster, TelemetryEvent
from hiveward.contracts.policy import ActionTier


class MonitorSubagent(BaseAgent[list[TelemetryEvent], list[TelemetryCluster]]):
    """Correlates sanitized telemetry into ephemeral candidate incident clusters (TIER0_READ)."""

    def __init__(
        self,
        *,
        name: str = "monitor-subagent",
        ssh_burst_threshold: int = 5,
        budget: SubagentBudget | None = None,
    ) -> None:
        effective_budget = budget or SubagentBudget(allowed_tier=ActionTier.TIER0_READ)
        if effective_budget.allowed_tier != ActionTier.TIER0_READ:
            raise ValueError("MonitorSubagent must run strictly under TIER0_READ.")
        super().__init__(name=name, budget=effective_budget)
        self._ssh_burst_threshold = ssh_burst_threshold

    def run(self, payload: list[TelemetryEvent]) -> list[TelemetryCluster]:
        """Deduplicate events and emit correlated candidate incident clusters."""
        seen_ids: set[str] = set()
        unique_events: list[TelemetryEvent] = []
        for event in payload[: self.budget.max_events]:
            if event.event_id in seen_ids:
                continue
            seen_ids.add(event.event_id)
            unique_events.append(event)

        ssh_by_target: dict[str, list[TelemetryEvent]] = defaultdict(list)
        web_traversal_by_target: dict[str, list[TelemetryEvent]] = defaultdict(list)
        config_audit_by_target: dict[str, list[TelemetryEvent]] = defaultdict(list)
        injection_by_target: dict[str, list[TelemetryEvent]] = defaultdict(list)

        for event in unique_events:
            # Prompt-injection flagged events are NEVER merged away or dropped.
            if event.sanitization_flags:
                injection_by_target[event.target_id].append(event)
                continue

            subtype = str(event.metadata.get("event_subtype", ""))
            if event.source == "ssh-auth" or subtype.startswith("ssh_"):
                ssh_by_target[event.target_id].append(event)
            elif (
                event.metadata.get("path_traversal_detected")
                or subtype == "apache_path_traversal"
                or event.metadata.get("cve_hint") == "CVE-2021-41773"
            ):
                web_traversal_by_target[event.target_id].append(event)
            elif event.source == "config-audit" or subtype == "config_audit":
                config_audit_by_target[event.target_id].append(event)

        clusters: list[TelemetryCluster] = []

        for target_id, events in sorted(ssh_by_target.items()):
            failure_count = len(
                [e for e in events if e.metadata.get("event_subtype") == "ssh_auth_failure"]
            )
            has_burst = any(
                e.metadata.get("event_subtype") == "ssh_bruteforce_burst" for e in events
            )
            if has_burst or failure_count >= self._ssh_burst_threshold:
                clusters.append(
                    TelemetryCluster(
                        cluster_id=f"cluster-ssh-{uuid.uuid4().hex[:10]}",
                        category="ssh_bruteforce",
                        target_id=target_id,
                        events=events,
                    )
                )

        for target_id, events in sorted(web_traversal_by_target.items()):
            clusters.append(
                TelemetryCluster(
                    cluster_id=f"cluster-web-{uuid.uuid4().hex[:10]}",
                    category="web_cve_2021_41773",
                    target_id=target_id,
                    events=events,
                )
            )

        for target_id, events in sorted(config_audit_by_target.items()):
            clusters.append(
                TelemetryCluster(
                    cluster_id=f"cluster-cfg-{uuid.uuid4().hex[:10]}",
                    category="config_audit",
                    target_id=target_id,
                    events=events,
                )
            )

        for target_id, events in sorted(injection_by_target.items()):
            flag_ids = sorted({flag.rule_id for ev in events for flag in ev.sanitization_flags})
            clusters.append(
                TelemetryCluster(
                    cluster_id=f"cluster-pi-{uuid.uuid4().hex[:10]}",
                    category="prompt_injection",
                    target_id=target_id,
                    events=events,
                    has_injection_flags=True,
                    flag_ids=flag_ids,
                )
            )

        return clusters
