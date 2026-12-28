"""Runtime infrastructure: zero-residue Docker hygiene, inspector, sandbox, and orchestrator."""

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
from hiveward.runtime.inspector import (
    TargetInspector,
    detect_package_manager,
    parse_os_release,
    parse_proc_net_tcp_listening_ports,
)
from hiveward.runtime.llm_client import (
    DeterministicHeuristicLLMClient,
    LLMClientError,
    OpenAICompatibleLLMClient,
    build_llm_client,
)
from hiveward.runtime.orchestrator import Orchestrator, PipelineResult
from hiveward.runtime.sandbox import (
    SandboxConfig,
    SandboxRunner,
    apply_config_replace,
    compute_unified_diff,
)
from hiveward.runtime.telemetry import (
    collect_container_telemetry,
    parse_apache_logs,
    parse_ssh_logs,
)
from hiveward.runtime.watch_state import WatchStateStore, compute_fingerprint
from hiveward.runtime.watcher import HiveWardWatcher, WatchConfig, WatchCycleResult
from hiveward.runtime.wazuh_mcp import WazuhMCPClient, normalize_wazuh_alerts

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
    "HiveWardWatcher",
    "LLMClientError",
    "OpenAICompatibleLLMClient",
    "Orchestrator",
    "PipelineResult",
    "SandboxConfig",
    "SandboxRunner",
    "TargetInspector",
    "WatchConfig",
    "WatchCycleResult",
    "WatchStateStore",
    "WazuhMCPClient",
    "ZeroResidueDockerContext",
    "apply_config_replace",
    "build_llm_client",
    "cleanup_managed_resources",
    "collect_container_telemetry",
    "compute_fingerprint",
    "compute_sha256",
    "compute_unified_diff",
    "detect_package_manager",
    "normalize_wazuh_alerts",
    "parse_apache_logs",
    "parse_os_release",
    "parse_proc_net_tcp_listening_ports",
    "parse_ssh_logs",
    "snapshot_docker_state",
]
