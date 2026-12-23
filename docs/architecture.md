# HiveWard Architecture

High-level overview of the HiveWard v0.1.0 architecture and trust boundaries.

```mermaid
flowchart LR
    Logs["Untrusted Telemetry (Docker / Wazuh MCP)"] --> Sanitizer["Sanitizer + PI Flags"]
    Sanitizer --> Monitor["MonitorSubagent (TIER0_READ)"]
    Monitor --> Analyst["AnalystSubagent (TIER0_READ)"]
    Analyst --> Quarantine["Deterministic Quarantine (AML.T0051)"]
    Quarantine -->|"Blocked"| SOC["SOC Alert / Case Report / Webhook"]
    Quarantine -->|"Eligible (TIER1_SANDBOX)"| Gatekeeper["Allowlist Gatekeeper"]
    Gatekeeper --> Patcher["PatchSubagent"]
    Patcher --> Sandbox["Clone-Only SandboxRunner (Dual Gate)"]
    Sandbox --> SOC
    SOC --> Approval["Human Approval (proof SHA-256)"]
    Approval --> Remediator["Remediator (Backup + Auto-Rollback)"]
    Remediator --> Ledger["Zero-Residue Docker + JSONL Audit"]
```

## Layers

- **`contracts/`**: Strict Pydantic v2 models (`extra="forbid"`) for telemetry, findings, proposals, sandbox proofs, approvals, apply/rollback records, and SOC alert cards.
- **`policy/`**: Telemetry sanitizer, prompt-injection quarantine, and allowlist gatekeeper enforcing the `hiveward-target-` prefix.
- **`agents/`**: Pure reasoning subagents (`MonitorSubagent`, `AnalystSubagent`, `PatchSubagent`) isolated from Docker, shell, and network imports.
- **`runtime/`**: Provider-agnostic LLM client, telemetry & Wazuh MCP adapters, clone-only `SandboxRunner`, `Remediator`, `ZeroResidueDockerContext`, JSONL `AuditLogger`, and `Orchestrator`.
- **`soc/`**: Structured JSON, Markdown case report, and Slack/Discord/generic webhook dispatchers.
- **`cli.py`**: Typer CLI (`version`, `doctor`, `cleanup`, `collect-logs`, `analyze`, `verify-lab`, `report`, `approve`, `rollback`).

## Trust Boundaries

1. All raw logs pass through boundary tagging and `PI-*` detection before reaching agents.
2. Agents cannot import `docker`, `subprocess`, `os.system`, `httpx`, `urllib`, `requests`, or `socket`.
3. Tainted (`PI-*`) findings are deterministically quarantined to `TIER2_HUMAN_APPROVAL` and cannot enter the sandbox.
4. Sandbox verification runs exclusively on disposable clones; live apply requires an explicit `ApprovalDecision` matching `compute_proof_sha256(proof)` with automatic rollback on failure.
