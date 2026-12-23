"""Agent interfaces (isolated from direct Docker, shell, or network execution)."""

from hiveward.agents.analyst import ANALYST_SYSTEM_PROMPT, AnalystSubagent
from hiveward.agents.base import BaseAgent, LLMClient, SubagentBudget
from hiveward.agents.monitor import MonitorSubagent
from hiveward.agents.patcher import (
    PATCHER_SYSTEM_PROMPT,
    PatcherAgent,
    PatchSubagent,
    render_ansible_playbook,
)

__all__ = [
    "ANALYST_SYSTEM_PROMPT",
    "PATCHER_SYSTEM_PROMPT",
    "AnalystSubagent",
    "BaseAgent",
    "LLMClient",
    "MonitorSubagent",
    "PatchSubagent",
    "PatcherAgent",
    "SubagentBudget",
    "render_ansible_playbook",
]
