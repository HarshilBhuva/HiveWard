# HiveWard Architecture

High-level overview of the HiveWard `v0.2.0` **Zero-Privilege Defender** architecture and trust boundaries.

```mermaid
flowchart LR
    Sources["Event Sources (Docker Logs / Wazuh MCP)"] --> Watch["hiveward watch (SQLite Cooldown & LLM Budget)"]
    Watch --> Sanitizer["Sanitizer + PI Flags"]
    Sanitizer --> Agents["Pure AST-Isolated Agents (Monitor / Analyst / Patch)"]
    Agents --> Quarantine["Deterministic Quarantine (AML.T0051)"]
    Quarantine -->|"Blocked"| Outputs
    Quarantine -->|"TIER1_SANDBOX"| Gatekeeper["5-Primitive Allowlist Gatekeeper"]
    Target["Target Container (Read-Only)"] --> Inspector["Clone Inspector + Trivy CVE Scan"]
    Inspector --> Gatekeeper
    Gatekeeper --> Sandbox["Clone-Only SandboxRunner (Security + Trivy + Availability Gates)"]
    Sandbox --> Outputs["Zero-Privilege Outputs (HTML Dashboard / sudo+Ansible / OCSF 2004 / GitOps PR)"]
    Outputs --> Operator["Human SOC / SysOps Operator"]
```

## Layers

- **`contracts/`**: Strict Pydantic v2 schemas for telemetry, target profiles & CVEs, 5-primitive proposals, sandbox proofs, and SOC alert cards.
- **`policy/`**: Telemetry sanitizer, deterministic `AML.T0051` quarantine, and 5-primitive allowlist gatekeeper.
- **`agents/`**: Pure reasoning subagents isolated from Docker, shell, network, and SQLite imports.
- **`runtime/`**: Clone inspector, Trivy tarball scanner, clone-only `SandboxRunner`, `ZeroResidueDockerContext`, `Orchestrator`, `WatchStateStore`, and `HiveWardWatcher`.
- **`soc/`**: Runbook compiler, structured/webhook dispatchers, offline CSP-locked HTML report, OCSF `2004` exporter, and GitOps PR bundle/publisher.
- **`cli.py`**: Unified Typer CLI (`version`, `doctor`, `cleanup`, `inspect`, `collect-logs`, `analyze`, `verify-lab`, `hunt`, `watch`, `report`, `open-pr`).

## Trust Boundaries

1. Raw logs and config excerpts are tagged and scanned for `PI-*` markers before reaching agents.
2. Agents cannot import `docker`, `subprocess`, `os.system`, `httpx`, `urllib`, `requests`, `socket`, or `sqlite3`.
3. Tainted (`AML.T0051`) findings cannot enter the sandbox, retry loop, runbook compiler, or GitOps PR publisher.
4. Remediation runs strictly inside disposable clones and returns Docker to its exact pre-run baseline (`post == baseline`).
5. Trivy scans exported image tarballs without mounting `/var/run/docker.sock`.
