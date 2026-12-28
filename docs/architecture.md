# HiveWard Architecture

High-level overview of the HiveWard `v0.1.0` **Zero-Privilege Defender** architecture and trust boundaries.

```mermaid
flowchart LR
    Target["Target Container (Read-Only)"] --> Inspector["Clone Inspector + Trivy CVE Scan"]
    Logs["Untrusted Telemetry (Docker / Wazuh MCP)"] --> Sanitizer["Sanitizer + PI Flags"]
    Sanitizer --> Monitor["MonitorSubagent (TIER0_READ)"]
    Monitor --> Analyst["AnalystSubagent (TIER0_READ)"]
    Analyst --> Quarantine["Deterministic Quarantine (AML.T0051)"]
    Quarantine -->|"Blocked"| SOC["SOC Report (Read-Only Guidance)"]
    Quarantine -->|"Eligible (TIER1_SANDBOX)"| Loop["Bounded 2-Attempt Patch Loop"]
    Inspector --> Loop
    Loop --> Gatekeeper["Allowlist Gatekeeper (5 Primitives)"]
    Gatekeeper --> Sandbox["Clone-Only SandboxRunner (Config + Port/Health + Trivy Gate)"]
    Sandbox --> Runbook["Verified sudo / Ansible Runbook + HTML Dashboard"]
    Runbook --> Operator["Human SOC / SysOps Operator"]
```

## Layers

- **`contracts/`**: Strict Pydantic v2 models (`extra="forbid"`) for telemetry, target profiles & CVEs, 5-primitive proposals, attempt feedback, sandbox proofs, and SOC alert cards.
- **`policy/`**: Telemetry sanitizer, prompt-injection quarantine (`AML.T0051`), and allowlist gatekeeper enforcing the `hiveward-target-` prefix.
- **`agents/`**: Pure reasoning subagents (`MonitorSubagent`, `AnalystSubagent`, `PatchSubagent`) isolated from Docker, shell, and network imports.
- **`runtime/`**: Clone inspector (`TargetInspector`), Trivy CVE scanner (`TrivyScanner`), clone-only `SandboxRunner`, `ZeroResidueDockerContext`, bounded 2-attempt `Orchestrator`, JSONL `AuditLogger`, and provider-agnostic LLM adapter.
- **`soc/`**: Generic Ansible/`sudo` runbook compiler, structured JSON/Markdown dispatchers, and offline XSS-proof HTML SOC dashboard.
- **`cli.py`**: Unified Typer CLI (`version`, `doctor`, `cleanup`, `inspect`, `collect-logs`, `analyze`, `verify-lab`, `hunt`, `report`).

## Trust Boundaries

1. All raw logs and discovered config excerpts pass through boundary tagging and `PI-*` detection before reaching agents.
2. Agents cannot import `docker`, `subprocess`, `os.system`, `httpx`, `urllib`, `requests`, or `socket`.
3. Tainted (`PI-*`) findings are deterministically quarantined to `TIER2_HUMAN_APPROVAL` and cannot enter the sandbox or retry loop.
4. Remediation uses only the 5 generic primitives, runs exclusively in disposable clones, and leaves exact 0 Docker residue.
5. Trivy scans image tarballs without ever mounting `/var/run/docker.sock`.
