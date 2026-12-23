"""Sandbox execution interface stub (Phase 1-3)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

from pydantic import BaseModel, ConfigDict, Field

if TYPE_CHECKING:
    from hiveward.contracts.remediation import PatchProposal, SandboxProof


class SandboxConfig(BaseModel):
    """Configuration for an isolated, ephemeral verification sandbox."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    network_disabled: bool = True
    read_only_root_fs: bool = True
    memory_limit: str = Field(default="256m", min_length=2, max_length=16)
    cpu_quota: int = Field(default=50_000, gt=0)
    timeout_seconds: int = Field(default=120, gt=0, le=900)


class SandboxRunner(Protocol):
    """Protocol implemented by Phase 1-3 Docker verification sandboxes."""

    def verify(self, proposal: PatchProposal, config: SandboxConfig) -> SandboxProof:
        """Apply a proposal inside an isolated sandbox and return deterministic proof."""
        ...
