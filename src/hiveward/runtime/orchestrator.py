"""Async pipeline orchestrator coordinating Monitor, Analyst, Quarantine, and SOC dispatch."""

import asyncio
import uuid
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from hiveward.agents.analyst import AnalystSubagent
from hiveward.agents.base import LLMClient
from hiveward.agents.monitor import MonitorSubagent
from hiveward.contracts.alerts import (
    Finding,
    SocAlertCard,
    TelemetryCluster,
    TelemetryEvent,
)
from hiveward.contracts.remediation import PatchProposal, SandboxProof
from hiveward.policy.quarantine import enforce_quarantine
from hiveward.runtime.audit import ArtifactManifest, AuditLogger
from hiveward.runtime.llm_client import build_llm_client
from hiveward.soc.dispatcher import AlertDispatcher, StructuredJsonDispatcher


class PipelineResult(BaseModel):
    """Aggregated outcome of a single HiveWard monitoring/remediation cycle."""

    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(..., min_length=1, max_length=128)
    findings: list[Finding] = Field(default_factory=list)
    proposals: list[PatchProposal] = Field(default_factory=list)
    proofs: list[SandboxProof] = Field(default_factory=list)
    alerts: list[SocAlertCard] = Field(default_factory=list)


def _build_alert_card(finding: Finding, cluster: TelemetryCluster) -> SocAlertCard:
    excerpts = [ev.raw_message[:200] for ev in cluster.events[:5]]
    timeline = [
        f"{ev.timestamp.isoformat()} [{ev.source}] {ev.event_id}" for ev in cluster.events[:5]
    ]
    badge = "[QUARANTINED] " if finding.quarantine_enforced else ""
    summary = f"{badge}{finding.title} on {finding.target_id}: {finding.summary}"
    return SocAlertCard(
        alert_id=f"alert-{uuid.uuid4().hex[:12]}",
        finding=finding,
        recommended_tier=finding.recommended_action_tier,
        summary=summary[:2_048],
        verification_status="triaged",
        mitre_attack_ids=list(finding.mitre_attack_ids),
        cve_ids=list(finding.cve_ids),
        quarantine_enforced=finding.quarantine_enforced,
        evidence_excerpts=excerpts,
        timeline=timeline,
    )


class Orchestrator:
    """Coordinates ephemeral read-only subagents, quarantine policy, and SOC alerting."""

    def __init__(
        self,
        *,
        llm_client: LLMClient | None = None,
        dispatcher: AlertDispatcher | None = None,
        audit_logger: AuditLogger | None = None,
        max_concurrency: int = 3,
    ) -> None:
        self._llm_client = llm_client or build_llm_client()
        self._dispatcher: AlertDispatcher = dispatcher or StructuredJsonDispatcher()
        self._audit_logger = audit_logger
        self._max_concurrency = max(1, max_concurrency)

    def _audit(self, event_type: str, payload: dict[str, object], *, run_id: str) -> None:
        if self._audit_logger is not None:
            self._audit_logger.append(event_type, payload, run_id=run_id)

    async def _analyze_cluster(
        self,
        cluster: TelemetryCluster,
        semaphore: asyncio.Semaphore,
        *,
        run_id: str,
    ) -> tuple[Finding, SocAlertCard]:
        async with semaphore:
            # Spawn a fresh ephemeral AnalystSubagent per cluster (no cross-incident state).
            analyst = AnalystSubagent(llm_client=self._llm_client)
            raw_finding = await asyncio.to_thread(analyst.run, cluster)
            self._audit(
                "analyst_verdict",
                {
                    "cluster_id": cluster.cluster_id,
                    "category": cluster.category,
                    "finding_id": raw_finding.finding_id,
                    "severity": raw_finding.severity.value,
                    "mitre_attack_ids": raw_finding.mitre_attack_ids,
                    "recommended_action_tier": raw_finding.recommended_action_tier.value,
                },
                run_id=run_id,
            )

            enforced = enforce_quarantine(raw_finding, cluster)
            if enforced.quarantine_enforced:
                self._audit(
                    "quarantine_enforced",
                    {
                        "cluster_id": cluster.cluster_id,
                        "finding_id": enforced.finding_id,
                        "original_severity": raw_finding.severity.value,
                        "enforced_severity": enforced.severity.value,
                        "mitre_attack_ids": enforced.mitre_attack_ids,
                        "recommended_action_tier": enforced.recommended_action_tier.value,
                        "notes": enforced.quarantine_notes,
                    },
                    run_id=run_id,
                )

            alert = _build_alert_card(enforced, cluster)
            return enforced, alert

    async def run_triage(
        self,
        events: list[TelemetryEvent],
        *,
        run_id: str | None = None,
    ) -> list[SocAlertCard]:
        """Run Monitor -> ephemeral Analyst(s) -> Quarantine -> SOC dispatch."""
        active_run_id = run_id or uuid.uuid4().hex[:16]
        self._audit("triage_started", {"event_count": len(events)}, run_id=active_run_id)

        monitor = MonitorSubagent()
        clusters = monitor.run(events)
        self._audit(
            "monitor_clustered",
            {
                "cluster_count": len(clusters),
                "categories": [c.category for c in clusters],
            },
            run_id=active_run_id,
        )

        semaphore = asyncio.Semaphore(self._max_concurrency)
        results = await asyncio.gather(
            *(self._analyze_cluster(c, semaphore, run_id=active_run_id) for c in clusters)
        )

        alerts: list[SocAlertCard] = []
        for _finding, alert in results:
            self._dispatcher.dispatch(alert)
            alerts.append(alert)
            self._audit(
                "soc_alert_dispatched",
                {
                    "alert_id": alert.alert_id,
                    "finding_id": alert.finding.finding_id,
                    "severity": alert.finding.severity.value,
                    "target_id": alert.finding.target_id,
                    "quarantine_enforced": alert.quarantine_enforced,
                    "recommended_tier": alert.recommended_tier.value,
                },
                run_id=active_run_id,
            )

        if isinstance(self._dispatcher, StructuredJsonDispatcher):
            out_path = self._dispatcher.flush()
            if out_path is not None:
                manifest = ArtifactManifest.from_paths(active_run_id, [out_path])
                self._audit(
                    "artifact_manifest",
                    manifest.model_dump(mode="json"),
                    run_id=active_run_id,
                )

        self._audit("triage_finished", {"alert_count": len(alerts)}, run_id=active_run_id)
        return alerts

    def run_triage_sync(
        self,
        events: list[TelemetryEvent],
        *,
        run_id: str | None = None,
    ) -> list[SocAlertCard]:
        """Synchronous convenience wrapper around ``run_triage``."""
        return asyncio.run(self.run_triage(events, run_id=run_id))

    def build_manifest(self, run_id: str, paths: list[Path]) -> ArtifactManifest:
        """Build a SHA-256 artifact manifest for the provided output files."""
        return ArtifactManifest.from_paths(run_id, paths)
