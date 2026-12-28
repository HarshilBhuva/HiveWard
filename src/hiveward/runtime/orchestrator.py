"""Async orchestrator: Monitor -> Analyst -> Quarantine -> Inspector -> Patch -> Sandbox."""

import asyncio
import uuid
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from hiveward.agents.analyst import AnalystSubagent
from hiveward.agents.base import LLMClient
from hiveward.agents.monitor import MonitorSubagent
from hiveward.agents.patcher import PatchSubagent
from hiveward.contracts.alerts import (
    Finding,
    RemediationStatus,
    SocAlertCard,
    TelemetryCluster,
    TelemetryEvent,
)
from hiveward.contracts.remediation import (
    AttemptFeedback,
    FeedbackStage,
    PatchProposal,
    SandboxProof,
)
from hiveward.contracts.target import TargetProfile
from hiveward.policy.gatekeeper import Gatekeeper, can_enter_sandbox
from hiveward.policy.quarantine import enforce_quarantine
from hiveward.runtime.audit import ArtifactManifest, AuditLogger
from hiveward.runtime.docker_hygiene import ZeroResidueDockerContext
from hiveward.runtime.inspector import TargetInspector
from hiveward.runtime.llm_client import build_llm_client
from hiveward.runtime.sandbox import SandboxRunner
from hiveward.soc.dispatcher import AlertDispatcher, StructuredJsonDispatcher


class PipelineResult(BaseModel):
    """Aggregated outcome of a single HiveWard monitoring/remediation cycle."""

    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(..., min_length=1, max_length=128)
    findings: list[Finding] = Field(default_factory=list)
    proposals: list[PatchProposal] = Field(default_factory=list)
    proofs: list[SandboxProof] = Field(default_factory=list)
    alerts: list[SocAlertCard] = Field(default_factory=list)


def _build_alert_card(
    finding: Finding,
    cluster: TelemetryCluster,
    *,
    patch_proposal: PatchProposal | None = None,
    sandbox_proof: SandboxProof | None = None,
    remediation_status: RemediationStatus = "not_applicable",
    verification_status: str = "triaged",
) -> SocAlertCard:
    excerpts = [ev.raw_message[:200] for ev in cluster.events[:5]]
    timeline = [
        f"{ev.timestamp.isoformat()} [{ev.source}] {ev.event_id}" for ev in cluster.events[:5]
    ]
    badge = "[QUARANTINED] " if finding.quarantine_enforced else ""
    target_suffix = (
        "" if finding.target_id.lower() in finding.title.lower() else f" on {finding.target_id}"
    )
    summary = f"{badge}{finding.title}{target_suffix}: {finding.summary}"
    return SocAlertCard(
        alert_id=f"alert-{uuid.uuid4().hex[:12]}",
        finding=finding,
        recommended_tier=finding.recommended_action_tier,
        summary=summary[:2_048],
        verification_status=verification_status,
        artifact_sha256=sandbox_proof.diff_sha256 if sandbox_proof is not None else None,
        mitre_attack_ids=list(finding.mitre_attack_ids),
        cve_ids=list(finding.cve_ids),
        quarantine_enforced=finding.quarantine_enforced,
        evidence_excerpts=excerpts,
        timeline=timeline,
        patch_proposal=patch_proposal,
        sandbox_proof=sandbox_proof,
        remediation_status=remediation_status,
    )


class Orchestrator:
    """Coordinates ephemeral Zero-Privilege subagents, inspection, sandbox, and SOC alerting."""

    def __init__(
        self,
        *,
        llm_client: LLMClient | None = None,
        dispatcher: AlertDispatcher | None = None,
        audit_logger: AuditLogger | None = None,
        gatekeeper: Gatekeeper | None = None,
        inspector: TargetInspector | None = None,
        sandbox_runner: SandboxRunner | None = None,
        max_concurrency: int = 3,
        max_remediation_attempts: int = 2,
        scan_cves: bool = False,
    ) -> None:
        self._llm_client = llm_client or build_llm_client()
        self._dispatcher: AlertDispatcher = dispatcher or StructuredJsonDispatcher()
        self._audit_logger = audit_logger
        self._gatekeeper = gatekeeper or Gatekeeper()
        self._inspector = inspector or TargetInspector()
        self._sandbox_runner = sandbox_runner or SandboxRunner(gatekeeper=self._gatekeeper)
        self._max_concurrency = max(1, max_concurrency)
        self._max_remediation_attempts = min(max(1, max_remediation_attempts), 2)
        self._scan_cves = scan_cves

    def _audit(self, event_type: str, payload: dict[str, object], *, run_id: str) -> None:
        if self._audit_logger is not None:
            self._audit_logger.append(event_type, payload, run_id=run_id)

    async def _analyze_cluster(
        self,
        cluster: TelemetryCluster,
        semaphore: asyncio.Semaphore,
        *,
        run_id: str,
    ) -> tuple[TelemetryCluster, Finding]:
        async with semaphore:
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

            return cluster, enforced

    def _remediate_finding(
        self,
        cluster: TelemetryCluster,
        finding: Finding,
        *,
        enable_sandbox: bool,
        hygiene: ZeroResidueDockerContext | None,
        run_id: str,
        pre_inspected_profiles: dict[str, TargetProfile] | None = None,
    ) -> SocAlertCard:
        eligibility = can_enter_sandbox(finding)
        if not eligibility.allowed:
            status: RemediationStatus = (
                "blocked_by_quarantine" if finding.quarantine_enforced else "blocked_by_policy"
            )
            self._audit(
                "remediation_blocked",
                {
                    "finding_id": finding.finding_id,
                    "target_id": finding.target_id,
                    "status": status,
                    "reasons": eligibility.reasons,
                },
                run_id=run_id,
            )
            return _build_alert_card(
                finding,
                cluster,
                remediation_status=status,
                verification_status=status,
            )

        if not enable_sandbox or hygiene is None:
            return _build_alert_card(finding, cluster)

        # 1. Inspect target via read-only disposable clone (reuse pre-inspected profile if given).
        if pre_inspected_profiles and finding.target_id in pre_inspected_profiles:
            profile = pre_inspected_profiles[finding.target_id]
        else:
            profile = self._inspector.inspect(finding.target_id, hygiene, scan_cves=self._scan_cves)
        self._audit(
            "target_inspected",
            {
                "target_id": profile.target_id,
                "os_id": profile.os_id,
                "os_version": profile.os_version,
                "package_manager": profile.package_manager,
                "listening_tcp_ports": profile.listening_tcp_ports,
                "config_count": len(profile.discovered_configs),
                "trivy_scanned": profile.trivy_scanned,
                "cve_count": len(profile.cves),
            },
            run_id=run_id,
        )

        # 2. Bounded self-correction remediation loop (hard-capped at max 2 attempts).
        feedback: AttemptFeedback | None = None
        attempt_notes: list[str] = []
        last_proposal: PatchProposal | None = None
        last_proof: SandboxProof | None = None

        for attempt in range(1, self._max_remediation_attempts + 1):
            patcher = PatchSubagent(llm_client=self._llm_client)
            proposal = patcher.run(finding, profile, feedback=feedback)
            last_proposal = proposal
            self._audit(
                "patch_proposed",
                {
                    "finding_id": finding.finding_id,
                    "proposal_id": proposal.proposal_id,
                    "target_id": proposal.target_id,
                    "action_kinds": [a.kind for a in proposal.actions],
                    "attempt": attempt,
                },
                run_id=run_id,
            )

            # 3. Validate primitives strictly via Gatekeeper v2.
            decision = self._gatekeeper.validate_patch_proposal(proposal)
            if not decision.allowed:
                reason = "; ".join(decision.reasons) or "Policy rejected proposal."
                note = f"Attempt {attempt} blocked by gatekeeper: {reason}"
                attempt_notes.append(note)
                if attempt < self._max_remediation_attempts:
                    feedback = AttemptFeedback(
                        attempt=attempt,
                        stage="gatekeeper",
                        reason=reason[:2_048],
                    )
                    self._audit(
                        "remediation_retry_scheduled",
                        {
                            "finding_id": finding.finding_id,
                            "proposal_id": proposal.proposal_id,
                            "attempt": attempt,
                            "next_attempt": attempt + 1,
                            "stage": "gatekeeper",
                            "reason": reason[:512],
                        },
                        run_id=run_id,
                    )
                    continue
                self._audit(
                    "remediation_blocked",
                    {
                        "finding_id": finding.finding_id,
                        "proposal_id": proposal.proposal_id,
                        "status": "blocked_by_policy",
                        "reasons": decision.reasons,
                        "attempts_used": attempt,
                    },
                    run_id=run_id,
                )
                return _build_alert_card(
                    finding,
                    cluster,
                    patch_proposal=proposal,
                    remediation_status="blocked_by_policy",
                    verification_status="blocked_by_policy",
                )

            # 4. Verify primitives inside a disposable clone with Security + Availability Gates.
            raw_proof = self._sandbox_runner.verify_proposal(proposal, profile, hygiene)
            proof = raw_proof.model_copy(
                update={
                    "attempts_used": attempt,
                    "attempt_notes": list(attempt_notes),
                }
            )
            last_proof = proof
            proposal_with_diff = proposal.model_copy(update={"config_diff": proof.config_diff})

            if proof.verified:
                self._audit(
                    "sandbox_verified",
                    {
                        "finding_id": finding.finding_id,
                        "proposal_id": proposal.proposal_id,
                        "proof_id": proof.proof_id,
                        "attempts_used": proof.attempts_used,
                        "security_check_passed": proof.security_check_passed,
                        "availability_check_passed": proof.availability_check_passed,
                        "sandbox_cleaned": proof.sandbox_cleaned,
                        "diff_sha256": proof.diff_sha256,
                        "fixed_cve_ids": proof.fixed_cve_ids,
                        "introduced_cve_ids": proof.introduced_cve_ids,
                    },
                    run_id=run_id,
                )
                return _build_alert_card(
                    finding,
                    cluster,
                    patch_proposal=proposal_with_diff,
                    sandbox_proof=proof,
                    remediation_status="sandbox_verified",
                    verification_status="sandbox_verified",
                )

            fail_stage: FeedbackStage = (
                "security_gate" if not proof.security_check_passed else "availability_gate"
            )
            fail_reason = (
                proof.security_check_detail
                if not proof.security_check_passed
                else proof.availability_check_detail
            )
            note = f"Attempt {attempt} failed {fail_stage}: {fail_reason}"
            attempt_notes.append(note)
            if attempt < self._max_remediation_attempts:
                feedback = AttemptFeedback(
                    attempt=attempt,
                    stage=fail_stage,
                    reason=fail_reason[:2_048],
                    validator_stderr=proof.stdout_excerpt[:2_048],
                )
                self._audit(
                    "remediation_retry_scheduled",
                    {
                        "finding_id": finding.finding_id,
                        "proposal_id": proposal.proposal_id,
                        "attempt": attempt,
                        "next_attempt": attempt + 1,
                        "stage": fail_stage,
                        "reason": fail_reason[:512],
                    },
                    run_id=run_id,
                )
                continue

        assert last_proposal is not None and last_proof is not None
        final_proposal = last_proposal.model_copy(update={"config_diff": last_proof.config_diff})
        final_proof = last_proof.model_copy(update={"attempt_notes": list(attempt_notes)})
        self._audit(
            "sandbox_failed",
            {
                "finding_id": finding.finding_id,
                "proposal_id": final_proposal.proposal_id,
                "proof_id": final_proof.proof_id,
                "attempts_used": final_proof.attempts_used,
                "security_check_passed": final_proof.security_check_passed,
                "availability_check_passed": final_proof.availability_check_passed,
                "sandbox_cleaned": final_proof.sandbox_cleaned,
                "diff_sha256": final_proof.diff_sha256,
            },
            run_id=run_id,
        )
        return _build_alert_card(
            finding,
            cluster,
            patch_proposal=final_proposal,
            sandbox_proof=final_proof,
            remediation_status="sandbox_failed",
            verification_status="sandbox_failed",
        )

    async def run_triage(
        self,
        events: list[TelemetryEvent],
        *,
        run_id: str | None = None,
    ) -> list[SocAlertCard]:
        """Run Monitor -> ephemeral Analyst(s) -> Quarantine -> SOC dispatch."""
        return await self.run_remediation_loop(
            events,
            enable_sandbox=False,
            hygiene=None,
            run_id=run_id,
        )

    async def run_remediation_loop(
        self,
        events: list[TelemetryEvent],
        *,
        enable_sandbox: bool = False,
        hygiene: ZeroResidueDockerContext | None = None,
        run_id: str | None = None,
        pre_inspected_profiles: dict[str, TargetProfile] | None = None,
    ) -> list[SocAlertCard]:
        """Run Monitor -> Analyst -> Quarantine -> (optional) Inspect + Patch + Sandbox."""
        active_run_id = run_id or uuid.uuid4().hex[:16]
        self._audit(
            "triage_started",
            {"event_count": len(events), "enable_sandbox": enable_sandbox},
            run_id=active_run_id,
        )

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
        analyzed = await asyncio.gather(
            *(self._analyze_cluster(c, semaphore, run_id=active_run_id) for c in clusters)
        )

        alerts: list[SocAlertCard] = []
        for cluster, finding in analyzed:
            alert = self._remediate_finding(
                cluster,
                finding,
                enable_sandbox=enable_sandbox,
                hygiene=hygiene,
                run_id=active_run_id,
                pre_inspected_profiles=pre_inspected_profiles,
            )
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
                    "remediation_status": alert.remediation_status,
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

    def run_remediation_loop_sync(
        self,
        events: list[TelemetryEvent],
        *,
        enable_sandbox: bool = False,
        hygiene: ZeroResidueDockerContext | None = None,
        run_id: str | None = None,
        pre_inspected_profiles: dict[str, TargetProfile] | None = None,
    ) -> list[SocAlertCard]:
        """Synchronous convenience wrapper around ``run_remediation_loop``."""
        return asyncio.run(
            self.run_remediation_loop(
                events,
                enable_sandbox=enable_sandbox,
                hygiene=hygiene,
                run_id=run_id,
                pre_inspected_profiles=pre_inspected_profiles,
            )
        )

    def build_manifest(self, run_id: str, paths: list[Path]) -> ArtifactManifest:
        """Build a SHA-256 artifact manifest for the provided output files."""
        return ArtifactManifest.from_paths(run_id, paths)
