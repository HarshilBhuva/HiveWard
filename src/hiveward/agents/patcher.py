"""Patcher agent interface and ephemeral PatchSubagent (Phase 3)."""

from __future__ import annotations

import uuid
from abc import ABC
from typing import Any

import yaml

from hiveward.agents.base import BaseAgent, LLMClient, SubagentBudget
from hiveward.contracts.alerts import Finding
from hiveward.contracts.policy import ActionTier
from hiveward.contracts.remediation import PatchProposal

PATCHER_SYSTEM_PROMPT = (
    "You are HiveWard's Remediation PatchSubagent. "
    "Generate ONLY a strict JSON object matching the PatchProposal schema using "
    "declarative allowlisted action kinds (sshd_harden_config or apache_restrict_root_directory). "
    "NEVER emit raw shell commands, curl/wget pipes, or arbitrary exec directives. "
    "Always include a concrete rollback_plan."
)


def render_ansible_playbook(proposal: PatchProposal) -> str:
    """Render a deterministic, valid Ansible YAML playbook from a PatchProposal."""
    tasks: list[dict[str, Any]] = []
    for action in proposal.actions:
        if action.kind == "sshd_harden_config":
            for directive, value in action.parameters.items():
                tasks.append(
                    {
                        "name": f"Set sshd {directive} to {value}",
                        "ansible.builtin.lineinfile": {
                            "path": action.target_path,
                            "regexp": f"^#?\\s*{directive}\\b",
                            "line": f"{directive} {value}",
                            "state": "present",
                            "validate": "sshd -t -f %s",
                        },
                    }
                )
            tasks.append(
                {
                    "name": "Reload sshd after hardening",
                    "ansible.builtin.service": {"name": "sshd", "state": "reloaded"},
                }
            )
        elif action.kind == "apache_restrict_root_directory":
            tasks.append(
                {
                    "name": "Restrict Apache root <Directory /> access",
                    "ansible.builtin.blockinfile": {
                        "path": action.target_path,
                        "marker": "# {mark} HIVEWARD CVE-2021-41773 MITIGATION",
                        "block": (
                            "<Directory />\n"
                            "    AllowOverride none\n"
                            "    Require all denied\n"
                            "</Directory>"
                        ),
                    },
                }
            )
            tasks.append(
                {
                    "name": "Validate and gracefully reload Apache httpd",
                    "ansible.builtin.service": {"name": "httpd", "state": "reloaded"},
                }
            )
        else:
            tasks.append(
                {
                    "name": action.description,
                    "ansible.builtin.debug": {
                        "msg": f"{action.kind} on {action.target_path}: {action.value}"
                    },
                }
            )

    playbook = [
        {
            "name": f"HiveWard remediation {proposal.proposal_id} for {proposal.target_id}",
            "hosts": proposal.target_id,
            "become": True,
            "tasks": tasks,
        }
    ]
    return yaml.safe_dump(playbook, sort_keys=False)


class PatcherAgent(BaseAgent[Finding, PatchProposal], ABC):
    """Proposes allowlisted remediation plans for gatekeeper evaluation (TIER1_SANDBOX)."""


class PatchSubagent(PatcherAgent):
    """Ephemeral pure-reasoning subagent that turns eligible Findings into PatchProposals."""

    def __init__(
        self,
        *,
        llm_client: LLMClient,
        name: str = "patch-subagent",
        budget: SubagentBudget | None = None,
    ) -> None:
        effective_budget = budget or SubagentBudget(allowed_tier=ActionTier.TIER1_SANDBOX)
        super().__init__(name=name, budget=effective_budget)
        self._llm_client = llm_client

    def _build_user_prompt(self, finding: Finding) -> str:
        return "\n".join(
            [
                f"finding_id: {finding.finding_id}",
                f"target_id: {finding.target_id}",
                f"severity: {finding.severity.value}",
                f"title: {finding.title}",
                f"mitre_attack_ids: {','.join(finding.mitre_attack_ids)}",
                f"cve_ids: {','.join(finding.cve_ids)}",
                f"summary: {finding.summary}",
            ]
        )

    def run(self, payload: Finding) -> PatchProposal:
        """Generate a declarative PatchProposal with rendered Ansible playbook YAML."""
        proposal = self._llm_client.complete_json(
            system_prompt=PATCHER_SYSTEM_PROMPT,
            user_prompt=self._build_user_prompt(payload),
            schema=PatchProposal,
        )
        normalized = proposal.model_copy(
            update={
                "proposal_id": proposal.proposal_id or f"prop-{uuid.uuid4().hex[:10]}",
                "finding_id": payload.finding_id,
                "target_id": payload.target_id,
                "tier": ActionTier.TIER1_SANDBOX,
            }
        )
        playbook_yaml = normalized.ansible_playbook_yaml or render_ansible_playbook(normalized)
        return normalized.model_copy(update={"ansible_playbook_yaml": playbook_yaml})
