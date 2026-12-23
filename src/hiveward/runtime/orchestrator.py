"""Pipeline orchestrator interface stub (Phase 1-3)."""

from pydantic import BaseModel, ConfigDict, Field

from hiveward.contracts.alerts import Finding, SocAlertCard
from hiveward.contracts.remediation import PatchProposal, SandboxProof


class PipelineResult(BaseModel):
    """Aggregated outcome of a single HiveWard monitoring/remediation cycle."""

    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(..., min_length=1, max_length=128)
    findings: list[Finding] = Field(default_factory=list)
    proposals: list[PatchProposal] = Field(default_factory=list)
    proofs: list[SandboxProof] = Field(default_factory=list)
    alerts: list[SocAlertCard] = Field(default_factory=list)


class Orchestrator:
    """Stub coordinator connecting agents, gatekeeper, sandbox, and SOC dispatcher."""

    def run_once(self, *, run_id: str) -> PipelineResult:
        """Placeholder entrypoint; full pipeline execution is added in Phase 1-3."""
        raise NotImplementedError(
            f"Orchestrator.run_once is not implemented in Phase 0 (run_id={run_id})."
        )
