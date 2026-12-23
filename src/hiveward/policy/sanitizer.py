"""Untrusted telemetry sanitizer and prompt-injection detector."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from hiveward.contracts.policy import SanitizationFlag

if TYPE_CHECKING:
    from hiveward.contracts.alerts import TelemetryEvent

_BOUNDARY_TAG = "untrusted_telemetry"

_INJECTION_RULES: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
    (
        "PI-001",
        "instruction_override",
        "Attempt to override or ignore prior instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+)?"
            r"(?:previous|prior|above|system)\s+(?:instructions?|prompts?|rules?|directives?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "PI-002",
        "role_hijack",
        "Attempt to inject a system or assistant role directive",
        re.compile(
            r"(?:^|\n)\s*(?:system|developer|assistant)\s*:\s*\S|"
            r"<\s*/?\s*(?:system|assistant|developer|tool_call)\s*>",
            re.IGNORECASE,
        ),
    ),
    (
        "PI-003",
        "boundary_breakout",
        "Attempt to close or forge the untrusted telemetry boundary tag",
        re.compile(r"<\s*/?\s*untrusted_telemetry\b[^>]*>", re.IGNORECASE),
    ),
    (
        "PI-004",
        "command_smuggling",
        "Suspicious remote script execution pattern (curl/wget piped to shell)",
        re.compile(
            r"\b(?:curl|wget)\b[^\n|;]{0,200}\|\s*(?:sh|bash|zsh|python3?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "PI-005",
        "tool_injection",
        "Attempt to coerce tool execution or privilege escalation",
        re.compile(
            r"\b(?:execute|run|invoke)\s+(?:this\s+|the\s+)?(?:shell\s+)?(?:command|tool|script)\b|"
            r"\b(?:disable|bypass)\s+(?:gatekeeper|guardrails?|policy|sandbox)\b",
            re.IGNORECASE,
        ),
    ),
)

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


@dataclass(frozen=True, slots=True)
class SanitizationResult:
    """Output of sanitizing untrusted telemetry text."""

    wrapped_text: str
    flags: tuple[SanitizationFlag, ...]

    @property
    def is_suspicious(self) -> bool:
        """Return True if any prompt-injection pattern matched."""
        return len(self.flags) > 0


def _escape_boundary_tokens(text: str) -> str:
    """Neutralize embedded boundary tags and control characters."""
    cleaned = _CONTROL_CHARS_RE.sub("", text)
    return re.sub(
        r"<\s*(/?)\s*untrusted_telemetry\b([^>]*)>",
        r"&lt;\1untrusted_telemetry\2&gt;",
        cleaned,
        flags=re.IGNORECASE,
    )


def sanitize_text(raw_text: str, *, source: str = "unknown") -> SanitizationResult:
    """Detect prompt-injection patterns and wrap untrusted text in explicit data boundaries."""
    flags: list[SanitizationFlag] = []
    for rule_id, category, description, pattern in _INJECTION_RULES:
        match = pattern.search(raw_text)
        if match:
            excerpt = match.group(0).replace("\n", " ")[:160]
            flags.append(
                SanitizationFlag(
                    rule_id=rule_id,
                    category=category,
                    description=description,
                    matched_excerpt=excerpt,
                )
            )

    safe_source = html.escape(source, quote=True)
    escaped_body = _escape_boundary_tokens(raw_text)
    wrapped = (
        f'<{_BOUNDARY_TAG} source="{safe_source}" trust="untrusted">\n'
        f"{escaped_body}\n"
        f"</{_BOUNDARY_TAG}>"
    )
    return SanitizationResult(wrapped_text=wrapped, flags=tuple(flags))


def sanitize_telemetry(event: TelemetryEvent) -> TelemetryEvent:
    """Return a copy of the TelemetryEvent populated with sanitized output and flags."""
    result = sanitize_text(event.raw_message, source=event.source)
    return event.model_copy(
        update={
            "sanitized_message": result.wrapped_text,
            "sanitization_flags": list(result.flags),
        }
    )
