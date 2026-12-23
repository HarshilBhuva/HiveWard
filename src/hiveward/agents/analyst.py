"""Analyst agent interface stub (Phase 2)."""

from __future__ import annotations

from abc import ABC

from hiveward.agents.base import BaseAgent
from hiveward.contracts.alerts import Finding, TelemetryEvent


class AnalystAgent(BaseAgent[list[TelemetryEvent], list[Finding]], ABC):
    """Correlates sanitized telemetry into structured security findings (TIER0_READ)."""
