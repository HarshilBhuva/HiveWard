# HiveWard Threat Model

This document captures the core security risks and Phase 0 controls for HiveWard.

## 1. Indirect Prompt Injection via Logs

- **Threat**: Attackers embed instructions inside application logs, HTTP headers, or error traces to hijack downstream LLM-based agents into suppressing alerts or proposing malicious patches.
- **Mitigations**:
  - `hiveward.policy.sanitizer` wraps every raw telemetry payload inside explicit `<untrusted_telemetry source="..." trust="untrusted">` boundary tags.
  - Control characters and embedded closing boundary tags are neutralized.
  - Common injection signatures (instruction overrides, role hijacking, boundary breakouts, `curl|sh` command smuggling, tool coercion) are flagged and attached to `TelemetryEvent.sanitization_flags`.
  - Agents have zero direct execution capability (enforced by AST trust-boundary tests).

## 2. Container Escape & LAN Exposure

- **Threat**: A compromised target container or misconfigured verification sandbox could escape to the host daemon or expose vulnerable services on the local network.
- **Mitigations**:
  - Default `SandboxConfig` specifies `network_disabled=True`, `read_only_root_fs=True`, bounded memory/CPU quotas, and execution timeouts.
  - Gatekeeper blocks `--privileged`, `docker.sock`, `--pid=host`, and `--net=host`.
  - Target names must begin with the `hiveward-target-` prefix.
  - Future Phase 1 lab services must bind to loopback or isolated internal Docker networks only.

## 3. Blast Radius & Residual Artifacts

- **Threat**: Autonomous actions or crashed runs could modify unrelated host containers/volumes, run arbitrary shell commands, or exhaust disk space on lightweight hosts.
- **Mitigations**:
  - `Gatekeeper` enforces strict action-kind allowlists (`update_package`, `write_config`, `apply_patch`, `restart_service`, `set_file_mode`) and rejects shell chaining, command substitution, path traversal, and `curl|sh`.
  - `ActionTier` separates read-only (`TIER0_READ`), sandboxed (`TIER1_SANDBOX`), and human-approved (`TIER2_HUMAN_APPROVAL`) actions.
  - `ZeroResidueDockerContext` snapshots host Docker state before each run, labels every managed object, installs `SIGINT`/`SIGTERM` handlers, deletes only managed/new artifacts on teardown, and raises `DockerResidueError` if post-run state differs from baseline.
  - `scripts/ephemeral_run.sh` provides equivalent snapshot-and-verify guarantees for shell/compose runs.
  - `hiveward cleanup --verify` recovers from hard `SIGKILL` terminations without touching unrelated host resources.

## 4. Rollback & Auditability

- **Threat**: A faulty patch could degrade a target service or lack forensic traceability.
- **Mitigations**:
  - Every `PatchProposal` requires a non-empty `rollback_plan`.
  - `SandboxProof` binds a verification result to the run ID and a SHA-256 diff digest.
  - `hiveward.runtime.audit` provides append-only JSONL logging and SHA-256 `ArtifactManifest` generation.
