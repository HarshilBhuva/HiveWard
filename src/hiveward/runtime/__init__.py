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
from hiveward.runtime.llm_client import (
    DeterministicHeuristicLLMClient,
    LLMClientError,
    OpenAICompatibleLLMClient,
    build_llm_client,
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
    "DeterministicHeuristicLLMClient",
    "DockerResidueError",
    "DockerSnapshot",
    "LLMClientError",
    "OpenAICompatibleLLMClient",
    "Orchestrator",
    "PipelineResult",
    "SandboxConfig",
    "SandboxRunner",
    "ZeroResidueDockerContext",
    "build_llm_client",
    "cleanup_managed_resources",
    "collect_container_telemetry",
    "compute_sha256",
    "parse_apache_logs",
    "parse_ssh_logs",
    "snapshot_docker_state",
]
