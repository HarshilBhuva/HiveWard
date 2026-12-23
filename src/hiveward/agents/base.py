"""Abstract base class for HiveWard agents.

Trust boundary: modules under ``hiveward.agents`` must NEVER import
``docker``, ``subprocess``, or invoke ``os.system``. All side effects
are mediated by the policy gatekeeper and runtime sandbox.
"""

from __future__ import annotations

from abc import ABC, abstractmethod


class BaseAgent[InputT, OutputT](ABC):
    """Generic typed interface for a HiveWard agent stage."""

    name: str

    def __init__(self, name: str) -> None:
        self.name = name

    @abstractmethod
    def run(self, payload: InputT) -> OutputT:
        """Process the typed input payload and return a typed output."""
