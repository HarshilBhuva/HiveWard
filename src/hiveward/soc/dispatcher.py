"""Structured JSON SOC alert dispatcher stub."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

import structlog

if TYPE_CHECKING:
    from hiveward.contracts.alerts import SocAlertCard

logger = structlog.get_logger(__name__)


class AlertDispatcher(Protocol):
    """Protocol for delivering structured SOC alert cards."""

    def dispatch(self, alert: SocAlertCard) -> None:
        """Emit a single SOC alert card to the configured sink."""
        ...


class StructuredJsonDispatcher:
    """Phase 0 stub dispatcher that records alerts as structured JSON log events."""

    def __init__(self) -> None:
        self._dispatched: list[SocAlertCard] = []

    @property
    def dispatched(self) -> tuple[SocAlertCard, ...]:
        """Return alerts dispatched in this session (useful for testing)."""
        return tuple(self._dispatched)

    def dispatch(self, alert: SocAlertCard) -> None:
        """Record and emit the alert payload as JSON via structlog."""
        self._dispatched.append(alert)
        logger.info("soc_alert_dispatched", alert=alert.model_dump(mode="json"))
