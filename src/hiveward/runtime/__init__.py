"""Runtime infrastructure: zero-residue Docker hygiene, audit logging, and stubs."""

from hiveward.runtime.audit import ArtifactEntry, ArtifactManifest, AuditLogger, compute_sha256
from hiveward.runtime.docker_hygiene import (
    MANAGED_LABEL,
    MANAGED_VALUE,
    RUN_ID_LABEL,
    DockerResidueError,
    DockerSnapshot,
    ZeroResidueDockerContext,
    cleanup_managed_resources,
    snapshot_docker_state,
)
from hiveward.runtime.orchestrator import Orchestrator, PipelineResult
from hiveward.runtime.sandbox import SandboxConfig, SandboxRunner
from hiveward.runtime.telemetry import (
    collect_container_telemetry,
    parse_apache_logs,
    parse_ssh_logs,
)

__all__ = [
    "MANAGED_LABEL",
    "MANAGED_VALUE",
    "RUN_ID_LABEL",
    "ArtifactEntry",
    "ArtifactManifest",
    "AuditLogger",
    "DockerResidueError",
    "DockerSnapshot",
    "Orchestrator",
    "PipelineResult",
    "SandboxConfig",
    "SandboxRunner",
    "ZeroResidueDockerContext",
    "cleanup_managed_resources",
    "collect_container_telemetry",
    "compute_sha256",
    "parse_apache_logs",
    "parse_ssh_logs",
    "snapshot_docker_state",
]
