"""Monitor agent interface stub (Phase 1-2)."""

from __future__ import annotations

from abc import ABC

from hiveward.agents.base import BaseAgent
from hiveward.contracts.alerts import TelemetryEvent


class MonitorAgent(BaseAgent[list[TelemetryEvent], list[TelemetryEvent]], ABC):
    """Ingests, sanitizes, and triages telemetry events (TIER0_READ)."""
