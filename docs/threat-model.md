# HiveWard Threat Model

Core security risks and controls across Phases 0–4 (`v0.1.0`).

## 1. Indirect Prompt Injection via Logs

- **Threat**: Hostile payloads in HTTP `User-Agent`, SSH logs, or SIEM alerts attempt to trick LLM agents into dismissing real attacks or proposing unsafe patches.
- **Mitigations**:
  - `hiveward.policy.sanitizer` wraps every event in `<untrusted_telemetry source="..." trust="untrusted">`, strips control chars, neutralizes closing tags, and flags `PI-001`–`PI-005`.
  - `hiveward.policy.quarantine` enforces a non-LLM invariant: any `PI-*`-flagged cluster is locked to at least `Severity.HIGH`, tagged `AML.T0051`, forced to `ActionTier.TIER2_HUMAN_APPROVAL`, and blocked from sandbox entry and live apply.
  - `src/hiveward/agents/` is AST-verified to never import `docker`, `subprocess`, `os.system`, `httpx`, `urllib`, `requests`, or `socket`.

## 2. Container Escape & LAN Exposure

- **Threat**: Vulnerable lab targets or sandbox clones could escape to the host or expose services on the LAN.
- **Mitigations**:
  - `lab/docker-compose.yml` enforces `internal: true` on `hiveward_lab_internal`, zero published `ports:`, and `mem_limit: 256m` per container.
  - Gatekeeper blocks `--privileged`, `docker.sock`, `--pid=host`, and `--net=host`, and restricts targets to the `hiveward-target-` prefix.

## 3. Unauthorized or Faulty Live Remediation

- **Threat**: An automated loop or stale approval modifies a live target or breaks availability.
- **Mitigations**:
  - Phase 3 `SandboxRunner` clones targets read-only and requires BOTH security re-test AND availability health checks (`Dual Verification Gate`) before producing `verified=True`.
  - Phase 4 `Remediator` verifies `ApprovalDecision.approved=True`, `quarantine_enforced=False`, `remediation_status=="sandbox_verified"`, `compute_proof_sha256(proof)` match, and `Gatekeeper` allowlisting before touching any live container.
  - Pre-apply configs are backed up with SHA-256 checksums; any syntax error, reload failure, or failed post-apply probe triggers **automatic rollback** to exact backup bytes.

## 4. Residual Artifacts & Auditability

- **Threat**: Crashed runs leak Docker images/containers/volumes/networks or leave untraceable changes.
- **Mitigations**:
  - `ZeroResidueDockerContext` and `scripts/ephemeral_run.sh` snapshot pre-run state, tag managed resources with `hiveward.managed=true`, tear down only managed/new objects, and fail if post-run state differs from baseline.
  - Every stage (triage, quarantine, sandbox proof, approval, backup, apply, rollback) writes to append-only JSONL `AuditLogger` with SHA-256 `ArtifactManifest` digests.

## 5. Scope & Limitations (`v0.1.0`)

- Remediation allowlist covers lab-scoped declarative config hardening (`sshd_harden_config`, `apache_restrict_root_directory`) rather than arbitrary OS/kernel package upgrades.
- Targets must carry the `hiveward-target-` prefix; this release is scoped for isolated cyber ranges and staging environments, not direct production host mutation.
- Wazuh MCP integration is read-only (`wazuh:read`) and verified via realistic alert fixtures; no heavy SIEM containers run in the `lite` profile.
