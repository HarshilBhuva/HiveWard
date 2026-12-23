"""Abstract base class and execution budget contracts for HiveWard agents.

Trust boundary: modules under ``hiveward.agents`` must NEVER import
``docker``, ``subprocess``, ``os.system``, ``httpx``, ``urllib``,
``requests``, or ``socket``. All side effects and LLM network calls are
mediated by injected protocols and the runtime layer.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from hiveward.contracts.policy import ActionTier

if TYPE_CHECKING:
    from pydantic import BaseModel


class LLMClient(Protocol):
    """Provider-agnostic structured JSON completion protocol injected into agents."""

    def complete_json[T: BaseModel](
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema: type[T],
    ) -> T:
        """Return a Pydantic-validated instance of ``schema`` from an LLM backend."""
        ...


@dataclass(frozen=True, slots=True)
class SubagentBudget:
    """Hard execution budget enforcing ephemeral, read-only subagent scope."""

    max_steps: int = 4
    max_events: int = 200
    allowed_tier: ActionTier = ActionTier.TIER0_READ


class BaseAgent[InputT, OutputT](ABC):
    """Generic typed interface for an ephemeral HiveWard agent stage."""

    name: str
    budget: SubagentBudget

    def __init__(self, name: str, *, budget: SubagentBudget | None = None) -> None:
        self.name = name
        self.budget = budget or SubagentBudget()

    @abstractmethod
    def run(self, payload: InputT) -> OutputT:
        """Process the typed input payload and return a typed output."""
