# HiveWard Threat Model

Core security risks and controls for HiveWard `v0.2.0`.

## 1. Indirect Prompt Injection via Logs (`AML.T0051`)

- **Threat**: Hostile payloads in HTTP `User-Agent`, SSH logs, or SIEM alerts attempt to trick LLM agents into suppressing real attacks or proposing unsafe patches.
- **Mitigations**:
  - `hiveward.policy.sanitizer` wraps every event in `<untrusted_telemetry source="..." trust="untrusted">`, strips control characters, neutralizes closing tags, and flags `PI-001`–`PI-005`.
  - `hiveward.policy.quarantine` enforces a non-LLM invariant: any `PI-*`-flagged cluster is locked to at least `Severity.HIGH`, tagged `AML.T0051`, forced to `ActionTier.TIER2_HUMAN_APPROVAL`, and hard-blocked from sandbox entry, runbook generation, and GitOps PR handoff.
  - `src/hiveward/agents/` is AST-verified to never import `docker`, `subprocess`, `os.system`, `httpx`, `urllib`, `requests`, `socket`, or `sqlite3`.

## 2. Container Escape, Egress & LAN Exposure

- **Threat**: Vulnerable lab targets or sandbox clones could escape to the host, leak secrets, or expose services on the LAN.
- **Mitigations**:
  - `lab/docker-compose.yml` enforces `internal: true` on `hiveward_lab_internal`, zero published `ports:`, and bounded `mem_limit` across all profiles (`lite`, `blind`, `cve`, `wazuh`).
  - Gatekeeper blocks `--privileged`, `docker.sock`, dangerous directives (`ProxyCommand`, `ForceCommand`, `ExecStart`, shell metacharacters, `curl`/`wget`), path traversal, and restricts targets to the `hiveward-target-` prefix.
  - **Sandbox-only package-repo egress**: Only when executing a Gatekeeper-approved `PackageUpgradeAction` inside a disposable clone (never on live targets) is the clone temporarily attached to Docker's default `bridge` network so `apk`/`apt`/`dnf` can fetch signed OS security updates; it is immediately detached and destroyed in `finally:`.

## 3. Unauthorized or Faulty Remediation Delivery

- **Threat**: An automated loop pushes unverified, unreviewed, or unsafe changes to production systems.
- **Mitigations**:
  - HiveWard is strictly **Zero-Privilege**: it never mutates live containers or hosts.
  - `SandboxRunner` clones targets read-only and requires BOTH security/Trivy re-test AND auto-derived availability checks (`Dual Verification Gate`) before marking `verified=True`.
  - Human operators apply changes via compiled `sudo` + Ansible runbooks or human-reviewed GitOps PRs (`hiveward open-pr`, `--dry-run` default), bound to `compute_proof_sha256(proof)`.
  - `GitOpsRefusedError` hard-blocks quarantined, unverified, or incomplete alert cards.

## 4. Daemon State, Budget Abuse & Residual Artifacts

- **Threat**: Repeated alert storms exhaust LLM budgets or crashed runs leak Docker artifacts.
- **Mitigations**:
  - `WatchStateStore` uses parameterized SQLite WAL queries only (zero string interpolation) for SHA-256 cooldown deduplication and trailing-3600s LLM budget caps.
  - `ZeroResidueDockerContext` and `scripts/ephemeral_run.sh` snapshot pre-run state, tear down managed/new resources, and assert relative baseline equality (`post == baseline`) with `0 hiveward.managed resources remaining`.
  - Trivy scans exported image tarballs without mounting `/var/run/docker.sock`.
