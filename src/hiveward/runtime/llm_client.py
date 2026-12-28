"""Provider-agnostic OpenAI-compatible LLM adapter and deterministic heuristic fallback."""

from __future__ import annotations

import json
import os
import re
import time
import uuid
from typing import TYPE_CHECKING, Any

import httpx
import structlog
from pydantic import BaseModel

from hiveward.contracts.alerts import Finding, Severity
from hiveward.contracts.policy import ActionTier
from hiveward.contracts.remediation import (
    ConfigReplaceAction,
    PackageUpgradeAction,
    PatchProposal,
    ServiceReloadAction,
)

if TYPE_CHECKING:
    from hiveward.agents.base import LLMClient

logger = structlog.get_logger(__name__)

_DEFAULT_BASE_URL = "https://api.openai.com/v1"
_DEFAULT_MODEL = "gpt-4o-mini"
_TARGET_RE = re.compile(r"^target_id:[ \t]*(\S+)", re.MULTILINE)
_CATEGORY_RE = re.compile(r"^category:[ \t]*(\S+)", re.MULTILINE)
_FLAGS_RE = re.compile(r"^flag_ids:[ \t]*([^\r\n]*)", re.MULTILINE)
_PI_ID_RE = re.compile(r"\bPI-\d+\b")
_CVE_ID_RE = re.compile(r"\bCVE-\d{4}-\d+\b")
_EVENT_COUNT_RE = re.compile(r"^event_count:[ \t]*(\d+)", re.MULTILINE)
_EVENT_ID_RE = re.compile(r"event_id=(\S+)")
_CODE_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL | re.IGNORECASE)
_PKG_MANAGER_RE = re.compile(r"^package_manager:\s*(\S+)", re.MULTILINE)
_CVE_LINE_RE = re.compile(
    r"^-\s+(\S+)\s+pkg=(\S+)\s+installed=\S+\s+fixed=(\S+)",
    re.MULTILINE,
)
_CONFIG_SECTION_RE = re.compile(
    r"^--- CONFIG path=(\S+) sha256=[a-fA-F0-9]+ ---\n(.*?)(?=^--- CONFIG |\Z)",
    re.MULTILINE | re.DOTALL,
)


class LLMClientError(RuntimeError):
    """Raised when an LLM backend fails or returns invalid schema-checked JSON."""


def _extract_json_text(message: dict[str, Any]) -> str | None:
    """Extract JSON string from standard string content, content-part lists, or fences."""
    content = message.get("content")
    if isinstance(content, list):
        parts = [
            str(part.get("text", ""))
            for part in content
            if isinstance(part, dict) and part.get("type") == "text"
        ]
        content = "\n".join(parts)
    if not isinstance(content, str) or not content.strip():
        return None
    text = content.strip()
    fence_match = _CODE_FENCE_RE.search(text)
    if fence_match:
        text = fence_match.group(1).strip()
    if not text.startswith("{"):
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end > start:
            text = text[start : end + 1]
    return text


class OpenAICompatibleLLMClient:
    """Minimal httpx-based client for OpenAI-compatible chat completion endpoints."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        api_key: str | None = None,
        model: str | None = None,
        timeout_seconds: float = 90.0,
        max_retries: int = 2,
        max_tokens: int | None = None,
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
        env_max = os.environ.get("HIVEWARD_LLM_MAX_TOKENS")
        self._max_tokens = (
            max_tokens if max_tokens is not None else (int(env_max) if env_max else 8192)
        )
        self._transport = transport

    def _build_payload(
        self,
        system_prompt: str,
        user_prompt: str,
        schema: type[BaseModel],
    ) -> dict[str, Any]:
        schema_json = json.dumps(schema.model_json_schema(), separators=(",", ":"))
        augmented_system = (
            f"{system_prompt}\n\n"
            f"Respond with ONLY a single valid JSON object matching this exact JSON Schema "
            f"(no extra keys, no markdown prose):\n{schema_json}"
        )
        return {
            "model": self._model,
            "temperature": 0,
            "max_tokens": self._max_tokens,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": augmented_system},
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

        payload = self._build_payload(system_prompt, user_prompt, schema)
        last_error: Exception | None = None

        with httpx.Client(timeout=self._timeout_seconds, transport=self._transport) as client:
            for attempt in range(self._max_retries + 1):
                try:
                    response = client.post(url, headers=headers, json=payload)
                    response.raise_for_status()
                    data = response.json()
                    message = data["choices"][0]["message"]
                    if not isinstance(message, dict):
                        raise LLMClientError("LLM response message is not an object.")
                    content = _extract_json_text(message)
                    if content is None:
                        finish_reason = data["choices"][0].get("finish_reason", "unknown")
                        raise LLMClientError(
                            f"LLM response content is empty (finish_reason={finish_reason})."
                        )
                    return schema.model_validate_json(content)
                except httpx.HTTPStatusError as exc:
                    status_code = exc.response.status_code
                    if 400 <= status_code < 500 and status_code != 429:
                        raise LLMClientError(
                            f"Non-retryable LLM HTTP error ({status_code})."
                        ) from exc
                    last_error = exc
                    logger.warning(
                        "llm_request_failed",
                        attempt=attempt + 1,
                        max_retries=self._max_retries,
                        model=self._model,
                        status_code=status_code,
                        error_type=type(exc).__name__,
                    )
                    if attempt < self._max_retries and self._transport is None:
                        retry_after = exc.response.headers.get("retry-after")
                        delay = (
                            min(float(retry_after), 15.0)
                            if retry_after and retry_after.replace(".", "", 1).isdigit()
                            else min(2.0 * (2**attempt), 8.0)
                        )
                        time.sleep(delay)
                except (httpx.TimeoutException, httpx.TransportError) as exc:
                    last_error = exc
                    logger.warning(
                        "llm_request_failed",
                        attempt=attempt + 1,
                        max_retries=self._max_retries,
                        model=self._model,
                        error_type=type(exc).__name__,
                    )
                    if attempt < self._max_retries and self._transport is None:
                        time.sleep(min(2.0 * (2**attempt), 8.0))
                except (KeyError, IndexError, TypeError, ValueError) as exc:
                    raise LLMClientError(
                        f"Invalid LLM JSON payload for {schema.__name__}: {exc}"
                    ) from exc

        raise LLMClientError(
            f"LLM endpoint failed after {self._max_retries + 1} attempts "
            f"({type(last_error).__name__})."
        ) from last_error


class DeterministicHeuristicLLMClient:
    """Offline, deterministic rule-backed analyzer emitting Findings & 5-Primitive plans."""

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
        raw_flags = flags_match.group(1) if flags_match else ""
        flag_ids = sorted(set(_PI_ID_RE.findall(raw_flags)))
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
        elif (
            category in {"config_audit", "cve_audit", "nginx_hardening"}
            or "config-audit" in user_prompt
            or "insecure directive" in user_prompt
        ):
            cve_ids = sorted(set(_CVE_ID_RE.findall(user_prompt)))
            finding = Finding(
                finding_id=f"finding-cfg-{uuid.uuid4().hex[:10]}",
                title="Service Configuration & Vulnerability Hardening Assessment",
                summary=(
                    f"Read-only audit of {target_id} identified insecure service defaults "
                    "or fixable packages. Recommend sandbox-verified remediation."
                ),
                severity=Severity.HIGH,
                target_id=target_id,
                evidence_event_ids=event_ids,
                rule_references=["generic_config_audit"],
                mitre_attack_ids=["T1190"],
                cve_ids=cve_ids,
                evidence_summary=f"Discovered hardening opportunities on {target_id}.",
                recommended_action_tier=ActionTier.TIER1_SANDBOX,
                confidence=0.88,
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
        pkg_mgr_match = _PKG_MANAGER_RE.search(user_prompt)

        target_id = target_match.group(1) if target_match else "hiveward-target-unknown"
        finding_id = finding_match.group(1) if finding_match else "finding-unknown"
        pkg_mgr = pkg_mgr_match.group(1) if pkg_mgr_match else "unknown"

        # Compose strictly from the 5 generic primitives using discovered configs & CVEs.
        actions: list[ConfigReplaceAction | PackageUpgradeAction | ServiceReloadAction] = []
        rationale_parts: list[str] = []
        rollback_parts: list[str] = []
        reload_services: set[str] = set()

        # 1. Generic fixable CVE package upgrades.
        if pkg_mgr in {"apk", "apt", "dnf"}:
            fixable_pkgs = sorted(
                {
                    match.group(2)
                    for match in _CVE_LINE_RE.finditer(user_prompt)
                    if match.group(3).lower() != "none"
                }
            )
            if fixable_pkgs:
                actions.append(
                    PackageUpgradeAction(
                        manager=pkg_mgr,  # type: ignore[arg-type]
                        packages=fixable_pkgs[:16],
                        description=f"Upgrade vulnerable {pkg_mgr} package(s) with fixed CVEs",
                    )
                )
                rationale_parts.append(
                    f"Upgrade {len(fixable_pkgs)} vulnerable package(s) via {pkg_mgr}."
                )
                rollback_parts.append(
                    "Restore previous image snapshot if package upgrade regresses."
                )

        # 2. Generic directive hardening over discovered config sections.
        sections = _CONFIG_SECTION_RE.findall(user_prompt)
        for cfg_path, cfg_body in sections:
            if "PermitRootLogin yes" in cfg_body:
                actions.append(
                    ConfigReplaceAction(
                        path=cfg_path,
                        search_block="PermitRootLogin yes",
                        replace_block="PermitRootLogin no",
                        validator="sshd",
                        description="Disable direct root SSH login",
                    )
                )
                reload_services.add("sshd")
            if "PasswordAuthentication yes" in cfg_body:
                actions.append(
                    ConfigReplaceAction(
                        path=cfg_path,
                        search_block="PasswordAuthentication yes",
                        replace_block="PasswordAuthentication no",
                        validator="sshd",
                        description="Disable password-based SSH authentication",
                    )
                )
                reload_services.add("sshd")
            if "MaxAuthTries 10" in cfg_body:
                actions.append(
                    ConfigReplaceAction(
                        path=cfg_path,
                        search_block="MaxAuthTries 10",
                        replace_block="MaxAuthTries 3",
                        validator="sshd",
                        description="Limit SSH maximum authentication attempts",
                    )
                )
                reload_services.add("sshd")
            if "PerSourcePenalties no" in cfg_body:
                actions.append(
                    ConfigReplaceAction(
                        path=cfg_path,
                        search_block="PerSourcePenalties no",
                        replace_block="PerSourcePenalties yes",
                        validator="sshd",
                        description="Enable OpenSSH per-source penalties",
                    )
                )
                reload_services.add("sshd")

            apache_bad = (
                "<Directory />\n    AllowOverride none\n    Require all granted\n</Directory>"
            )
            apache_good = (
                "<Directory />\n    AllowOverride none\n    Require all denied\n</Directory>"
            )
            is_apache_cfg = cfg_path.endswith(("httpd.conf", "apache2.conf"))
            if apache_bad in cfg_body or (is_apache_cfg and "CVE-2021-41773" in user_prompt):
                actions.append(
                    ConfigReplaceAction(
                        path=cfg_path,
                        search_block=apache_bad,
                        replace_block=apache_good,
                        validator="httpd",
                        description="Deny unmapped filesystem root access in Apache config",
                    )
                )
                reload_services.add("httpd")

            if "autoindex on;" in cfg_body:
                actions.append(
                    ConfigReplaceAction(
                        path=cfg_path,
                        search_block="autoindex on;",
                        replace_block="autoindex off;",
                        validator="nginx",
                        description="Disable Nginx directory listing (autoindex)",
                    )
                )
                reload_services.add("nginx")
            if "server_tokens on;" in cfg_body:
                actions.append(
                    ConfigReplaceAction(
                        path=cfg_path,
                        search_block="server_tokens on;",
                        replace_block="server_tokens off;",
                        validator="nginx",
                        description="Suppress Nginx version disclosure (server_tokens)",
                    )
                )
                reload_services.add("nginx")

            if len(actions) >= 5:
                break

        for svc in sorted(reload_services):
            if len(actions) >= 6:
                break
            if svc == "httpd":
                actions.append(
                    ServiceReloadAction(
                        service="httpd",
                        strategy="graceful",
                        description="Reload httpd configuration",
                    )
                )
            elif svc == "sshd":
                actions.append(
                    ServiceReloadAction(
                        service="sshd",
                        strategy="hup",
                        description="Reload sshd configuration",
                    )
                )
            elif svc == "nginx":
                actions.append(
                    ServiceReloadAction(
                        service="nginx",
                        strategy="hup",
                        description="Reload nginx configuration",
                    )
                )
            else:
                actions.append(
                    ServiceReloadAction(
                        service="redis",
                        strategy="hup",
                        description="Reload redis configuration",
                    )
                )
            rollback_parts.append(f"Restore original config backup and reload {svc}.")

        if "sshd" in reload_services:
            rationale_parts.append(
                "Harden discovered OpenSSH configuration while retaining key authentication."
            )
        if "httpd" in reload_services:
            rationale_parts.append(
                "Restore 'Require all denied' on root <Directory /> to block path traversal."
            )
        if "nginx" in reload_services:
            rationale_parts.append(
                "Harden discovered Nginx directives (disable autoindex and server_tokens)."
            )

        if not actions:
            raise LLMClientError(
                f"No deterministic primitive template matched target='{target_id}'."
            )

        proposal = PatchProposal(
            proposal_id=f"prop-{uuid.uuid4().hex[:12]}",
            finding_id=finding_id,
            target_id=target_id,
            tier=ActionTier.TIER1_SANDBOX,
            rationale=(
                " ".join(rationale_parts) or "Apply discovered security hardening primitives."
            ),
            actions=actions[:6],  # type: ignore[arg-type]
            rollback_plan=" ".join(dict.fromkeys(rollback_parts))
            or "Restore original configuration backup and reload affected service.",
        )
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
