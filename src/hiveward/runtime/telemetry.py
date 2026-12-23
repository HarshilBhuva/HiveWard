"""Lightweight telemetry parsing and read-only Docker log ingestion."""

from __future__ import annotations

import re
import uuid
from typing import TYPE_CHECKING, Any

from docker.errors import DockerException

from hiveward.contracts.alerts import TelemetryEvent
from hiveward.policy.gatekeeper import TARGET_PREFIX
from hiveward.policy.sanitizer import sanitize_telemetry

if TYPE_CHECKING:
    import docker

_SSH_FAILURE_RE = re.compile(
    r"(?:Failed\s+(?:password|keyboard-interactive)|"
    r"Invalid\s+user|"
    r"maximum\s+authentication\s+attempts|"
    r"Connection\s+closed\s+by\s+authenticating\s+user)",
    re.IGNORECASE,
)

_APACHE_COMBINED_RE = re.compile(
    r"^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+(?P<proto>[^"]+)"\s+'
    r"(?P<status>\d{3})\s+(?P<bytes>\S+)"
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
)

_APACHE_TRAVERSAL_RE = re.compile(
    r"(?:\.%2e|%2e%2e|\.\.%2f|%252e)",
    re.IGNORECASE,
)


def parse_ssh_logs(
    raw_logs: str,
    *,
    target_id: str,
    burst_threshold: int = 5,
) -> list[TelemetryEvent]:
    """Parse raw OpenSSH logs into sanitized TelemetryEvent records.

    Emits one event per matching authentication failure line and, when the failure
    count reaches ``burst_threshold``, an additional summarized burst event.
    """
    events: list[TelemetryEvent] = []
    failure_lines: list[str] = []

    for line in raw_logs.splitlines():
        stripped = line.strip()
        if not stripped or not _SSH_FAILURE_RE.search(stripped):
            continue
        failure_lines.append(stripped)
        event = TelemetryEvent(
            event_id=f"ssh-{uuid.uuid4().hex[:12]}",
            source="ssh-auth",
            target_id=target_id,
            raw_message=stripped,
            metadata={"event_subtype": "ssh_auth_failure"},
        )
        events.append(sanitize_telemetry(event))

    if len(failure_lines) >= burst_threshold:
        summary = (
            f"Detected SSH authentication failure burst: "
            f"{len(failure_lines)} failed attempts against {target_id}."
        )
        burst_event = TelemetryEvent(
            event_id=f"ssh-burst-{uuid.uuid4().hex[:12]}",
            source="ssh-auth",
            target_id=target_id,
            raw_message=summary,
            metadata={
                "event_subtype": "ssh_bruteforce_burst",
                "failure_count": len(failure_lines),
            },
        )
        events.append(sanitize_telemetry(burst_event))

    return events


def parse_apache_logs(raw_logs: str, *, target_id: str) -> list[TelemetryEvent]:
    """Parse raw Apache combined/common access logs into sanitized TelemetryEvent records.

    Always emits events for suspicious path-traversal requests (e.g. CVE-2021-41773
    ``.%2e`` / ``%2e%2e`` across any URI prefix) and for any request whose content
    triggers sanitizer flags (such as indirect prompt injection in ``User-Agent`` headers).
    """
    events: list[TelemetryEvent] = []

    for line in raw_logs.splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        match = _APACHE_COMBINED_RE.match(stripped)
        metadata: dict[str, Any] = {}
        is_traversal = bool(_APACHE_TRAVERSAL_RE.search(stripped))
        if match:
            path = match.group("path")
            status = int(match.group("status"))
            user_agent = match.group("user_agent") or ""
            is_traversal = is_traversal or bool(_APACHE_TRAVERSAL_RE.search(path))
            metadata = {
                "client_ip": match.group("ip"),
                "method": match.group("method"),
                "path": path,
                "status": status,
                "user_agent": user_agent,
                "path_traversal_detected": is_traversal,
            }
            if is_traversal:
                metadata["event_subtype"] = "apache_path_traversal"
                metadata["cve_hint"] = "CVE-2021-41773"
        elif is_traversal:
            metadata = {
                "path_traversal_detected": True,
                "event_subtype": "apache_path_traversal",
                "cve_hint": "CVE-2021-41773",
            }

        event = TelemetryEvent(
            event_id=f"apache-{uuid.uuid4().hex[:12]}",
            source="apache-access",
            target_id=target_id,
            raw_message=stripped,
            metadata=metadata,
        )
        sanitized = sanitize_telemetry(event)

        if is_traversal or sanitized.sanitization_flags:
            events.append(sanitized)

    return events


def _detect_source_kind(name: str, labels: dict[str, str]) -> str:
    component = labels.get("hiveward.component", "")
    combined = f"{component} {name}".lower()
    if "ssh" in combined:
        return "ssh"
    if "web" in combined or "apache" in combined or "httpd" in combined:
        return "apache"
    return "generic"


def collect_container_telemetry(
    client: docker.DockerClient,
    *,
    target_prefix: str = TARGET_PREFIX,
    tail: int = 500,
) -> list[TelemetryEvent]:
    """Read logs from running/stopped ``hiveward-target-*`` containers without mutating state."""
    events: list[TelemetryEvent] = []
    for container in client.containers.list(all=True):
        name = str(getattr(container, "name", "") or "").lstrip("/")
        if not name.startswith(target_prefix):
            continue
        labels = dict(getattr(container, "labels", None) or {})
        try:
            raw_bytes = container.logs(stdout=True, stderr=True, tail=tail)
        except DockerException:
            continue
        raw_text = raw_bytes.decode("utf-8", errors="replace")
        kind = _detect_source_kind(name, labels)
        if kind == "ssh":
            events.extend(parse_ssh_logs(raw_text, target_id=name))
        elif kind == "apache":
            events.extend(parse_apache_logs(raw_text, target_id=name))
        else:
            for line in raw_text.splitlines():
                stripped = line.strip()
                if not stripped:
                    continue
                ev = TelemetryEvent(
                    event_id=f"gen-{uuid.uuid4().hex[:12]}",
                    source="container-log",
                    target_id=name,
                    raw_message=stripped,
                )
                events.append(sanitize_telemetry(ev))
    return events
