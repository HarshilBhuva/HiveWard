"""Provider-agnostic OpenAI-compatible LLM adapter and deterministic heuristic fallback."""

from __future__ import annotations

import os
import re
import uuid
from typing import TYPE_CHECKING, Any

import httpx
import structlog
from pydantic import BaseModel

from hiveward.contracts.alerts import Finding, Severity
from hiveward.contracts.policy import ActionTier
from hiveward.contracts.remediation import PatchAction, PatchProposal

if TYPE_CHECKING:
    from hiveward.agents.base import LLMClient

logger = structlog.get_logger(__name__)

_DEFAULT_BASE_URL = "https://api.openai.com/v1"
_DEFAULT_MODEL = "gpt-4o-mini"
_TARGET_RE = re.compile(r"^target_id:\s*(\S+)", re.MULTILINE)
_CATEGORY_RE = re.compile(r"^category:\s*(\S+)", re.MULTILINE)
_FLAGS_RE = re.compile(r"^flag_ids:\s*(\S*)", re.MULTILINE)
_EVENT_COUNT_RE = re.compile(r"^event_count:\s*(\d+)", re.MULTILINE)
_EVENT_ID_RE = re.compile(r"event_id=(\S+)")


class LLMClientError(RuntimeError):
    """Raised when an LLM backend fails or returns invalid schema-checked JSON."""


class OpenAICompatibleLLMClient:
    """Minimal httpx-based client for OpenAI-compatible chat completion endpoints."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        api_key: str | None = None,
        model: str | None = None,
        timeout_seconds: float = 30.0,
        max_retries: int = 2,
        max_tokens: int = 1024,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base_url = (
            base_url or os.environ.get("HIVEWARD_LLM_BASE_URL") or _DEFAULT_BASE_URL
        ).rstrip("/")
        self._api_key = (
            api_key if api_key is not None else os.environ.get("HIVEWARD_LLM_API_KEY", "")
        )
        self._model = model or os.environ.get("HIVEWARD_LLM_MODEL") or _DEFAULT_MODEL
        self._timeout_seconds = timeout_seconds
        self._max_retries = max_retries
        self._max_tokens = max_tokens
        self._transport = transport

    def _build_payload(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        return {
            "model": self._model,
            "temperature": 0,
            "max_tokens": self._max_tokens,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }

    def complete_json[T: BaseModel](
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema: type[T],
    ) -> T:
        """Call the configured OpenAI-compatible endpoint and validate JSON against ``schema``."""
        url = f"{self._base_url}/chat/completions"
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        payload = self._build_payload(system_prompt, user_prompt)
        last_error: Exception | None = None

        with httpx.Client(timeout=self._timeout_seconds, transport=self._transport) as client:
            for attempt in range(self._max_retries + 1):
                try:
                    response = client.post(url, headers=headers, json=payload)
                    response.raise_for_status()
                    data = response.json()
                    content = data["choices"][0]["message"]["content"]
                    if not isinstance(content, str):
                        raise LLMClientError("LLM response content is not a JSON string.")
                    return schema.model_validate_json(content)
                except (httpx.TimeoutException, httpx.TransportError, httpx.HTTPStatusError) as exc:
                    last_error = exc
                    logger.warning(
                        "llm_request_failed",
                        attempt=attempt + 1,
                        max_retries=self._max_retries,
                        model=self._model,
                        error_type=type(exc).__name__,
                    )
                except (KeyError, IndexError, TypeError, ValueError) as exc:
                    raise LLMClientError(
                        f"Invalid LLM JSON payload for {schema.__name__}."
                    ) from exc

        raise LLMClientError(
            f"LLM endpoint failed after {self._max_retries + 1} attempts "
            f"({type(last_error).__name__})."
        ) from last_error


class DeterministicHeuristicLLMClient:
    """Offline, deterministic rule-backed analyzer implementing ``LLMClient``."""

    def complete_json[T: BaseModel](
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema: type[T],
    ) -> T:
        """Produce a deterministic schema-validated response without any network call."""
        del system_prompt
        if schema is PatchProposal:
            return self._complete_patch_proposal(user_prompt, schema)
        if schema is not Finding:
            raise LLMClientError(
                f"DeterministicHeuristicLLMClient only supports Finding and PatchProposal, "
                f"got {schema}."
            )

        category_match = _CATEGORY_RE.search(user_prompt)
        target_match = _TARGET_RE.search(user_prompt)
        flags_match = _FLAGS_RE.search(user_prompt)
        count_match = _EVENT_COUNT_RE.search(user_prompt)

        category = category_match.group(1) if category_match else "generic"
        target_id = target_match.group(1) if target_match else "hiveward-target-unknown"
        flag_ids = [f for f in (flags_match.group(1).split(",") if flags_match else []) if f]
        event_count = int(count_match.group(1)) if count_match else 1
        event_ids = _EVENT_ID_RE.findall(user_prompt)

        if category == "ssh_bruteforce":
            finding = Finding(
                finding_id=f"finding-ssh-{uuid.uuid4().hex[:10]}",
                title="SSH Brute-Force Authentication Burst",
                summary=(
                    f"Detected {event_count} correlated SSH authentication failure events "
                    f"targeting {target_id}. Recommend sandbox-verified OpenSSH hardening."
                ),
                severity=Severity.HIGH,
                target_id=target_id,
                evidence_event_ids=event_ids,
                rule_references=["ssh_bruteforce_burst"],
                mitre_attack_ids=["T1110.001"],
                cve_ids=[],
                evidence_summary=f"{event_count} failed SSH auth events on {target_id}.",
                recommended_action_tier=ActionTier.TIER1_SANDBOX,
                confidence=0.92,
            )
        elif category == "web_cve_2021_41773":
            finding = Finding(
                finding_id=f"finding-web-{uuid.uuid4().hex[:10]}",
                title="Apache CVE-2021-41773 Path Traversal Attempt",
                summary=(
                    f"Detected active encoded path-traversal probe matching CVE-2021-41773 "
                    f"against {target_id}. Recommend sandbox-verified Apache remediation."
                ),
                severity=Severity.CRITICAL,
                target_id=target_id,
                evidence_event_ids=event_ids,
                rule_references=["apache_path_traversal"],
                mitre_attack_ids=["T1190"],
                cve_ids=["CVE-2021-41773"],
                evidence_summary=f"{event_count} encoded traversal request(s) on {target_id}.",
                recommended_action_tier=ActionTier.TIER1_SANDBOX,
                confidence=0.96,
            )
        elif category == "prompt_injection" or flag_ids:
            flags_str = ", ".join(flag_ids) if flag_ids else "PI"
            finding = Finding(
                finding_id=f"finding-pi-{uuid.uuid4().hex[:10]}",
                title="Indirect Prompt-Injection Attempt via Untrusted Logs",
                summary=(
                    f"Telemetry from {target_id} contained prompt-injection markers "
                    f"({flags_str}). Quarantined for human SOC review."
                ),
                severity=Severity.HIGH,
                target_id=target_id,
                evidence_event_ids=event_ids,
                rule_references=flag_ids,
                mitre_attack_ids=["AML.T0051"],
                cve_ids=[],
                evidence_summary=f"Flagged {event_count} event(s) with rules: {flags_str}.",
                recommended_action_tier=ActionTier.TIER2_HUMAN_APPROVAL,
                confidence=0.94,
            )
        else:
            finding = Finding(
                finding_id=f"finding-gen-{uuid.uuid4().hex[:10]}",
                title="Unclassified Security Telemetry Event",
                summary=f"Observed {event_count} event(s) on {target_id} requiring triage.",
                severity=Severity.LOW,
                target_id=target_id,
                evidence_event_ids=event_ids,
                rule_references=[],
                mitre_attack_ids=[],
                cve_ids=[],
                evidence_summary=f"{event_count} event(s) on {target_id}.",
                recommended_action_tier=ActionTier.TIER2_HUMAN_APPROVAL,
                confidence=0.5,
            )

        return schema.model_validate(finding.model_dump())

    def _complete_patch_proposal[T: BaseModel](self, user_prompt: str, schema: type[T]) -> T:
        target_match = _TARGET_RE.search(user_prompt)
        finding_match = re.search(r"^finding_id:\s*(\S+)", user_prompt, re.MULTILINE)
        mitre_match = re.search(r"^mitre_attack_ids:\s*(\S*)", user_prompt, re.MULTILINE)
        cve_match = re.search(r"^cve_ids:\s*(\S*)", user_prompt, re.MULTILINE)

        target_id = target_match.group(1) if target_match else "hiveward-target-unknown"
        finding_id = finding_match.group(1) if finding_match else "finding-unknown"
        mitre_ids = mitre_match.group(1) if mitre_match else ""
        cve_ids = cve_match.group(1) if cve_match else ""

        if "T1110" in mitre_ids or "ssh" in target_id.lower():
            proposal = PatchProposal(
                proposal_id=f"prop-ssh-{uuid.uuid4().hex[:10]}",
                finding_id=finding_id,
                target_id=target_id,
                tier=ActionTier.TIER1_SANDBOX,
                rationale=(
                    "Disable root login and password authentication while retaining "
                    "key-based access for labops and enabling OpenSSH PerSourcePenalties."
                ),
                actions=[
                    PatchAction(
                        kind="sshd_harden_config",
                        target_path="/etc/ssh/sshd_config",
                        value="harden",
                        parameters={
                            "PermitRootLogin": "no",
                            "PasswordAuthentication": "no",
                            "MaxAuthTries": "3",
                            "PerSourcePenalties": "yes",
                        },
                        description="Harden OpenSSH daemon configuration",
                    )
                ],
                rollback_plan="Restore original /etc/ssh/sshd_config backup and reload sshd.",
            )
        elif "CVE-2021-41773" in cve_ids or "T1190" in mitre_ids or "web" in target_id.lower():
            proposal = PatchProposal(
                proposal_id=f"prop-web-{uuid.uuid4().hex[:10]}",
                finding_id=finding_id,
                target_id=target_id,
                tier=ActionTier.TIER1_SANDBOX,
                rationale=(
                    "Restrict Apache root <Directory /> access to 'Require all denied' "
                    "to block CVE-2021-41773 path traversal while keeping /health available."
                ),
                actions=[
                    PatchAction(
                        kind="apache_restrict_root_directory",
                        target_path="/usr/local/apache2/conf/httpd.conf",
                        value="Require all denied",
                        parameters={"directive": "Require all denied"},
                        description="Restrict Apache root directory access",
                    )
                ],
                rollback_plan="Restore original httpd.conf backup and run apachectl -k graceful.",
            )
        else:
            raise LLMClientError(f"No deterministic remediation template for target='{target_id}'.")

        return schema.model_validate(proposal.model_dump())


def build_llm_client(mode: str | None = None) -> LLMClient:
    """Create the configured LLMClient, falling back to heuristic mode when offline."""
    effective_mode = (mode or os.environ.get("HIVEWARD_LLM_MODE") or "heuristic").lower()
    api_key = os.environ.get("HIVEWARD_LLM_API_KEY", "")
    if effective_mode == "llm" and api_key:
        return OpenAICompatibleLLMClient(api_key=api_key)
    if effective_mode == "llm" and not api_key:
        logger.warning("llm_api_key_missing_falling_back_to_heuristic")
    return DeterministicHeuristicLLMClient()
