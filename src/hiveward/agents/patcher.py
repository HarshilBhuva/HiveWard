"""Patcher agent interface stub (Phase 2-3)."""

from __future__ import annotations

from abc import ABC

from hiveward.agents.base import BaseAgent
from hiveward.contracts.alerts import Finding
from hiveward.contracts.remediation import PatchProposal


class PatcherAgent(BaseAgent[Finding, PatchProposal], ABC):
    """Proposes allowlisted remediation plans for gatekeeper evaluation (TIER1_SANDBOX)."""
