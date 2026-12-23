# HiveWard Architecture

High-level overview of the Phase 0 platform architecture.

```text
Telemetry -> [Sanitizer] -> [Monitor] -> [Analyst] -> [Patcher]
                                                           |
                                                           v
SOC Alerts <- [SOC Dispatcher] <- [Sandbox Proof] <- [Gatekeeper]
                                         |
                                         v
                             [ZeroResidueDockerContext]
```

## Layers

- **`contracts/`**: Strict Pydantic v2 schemas (`extra="forbid"`) defining events, findings, patch proposals, sandbox proofs, policy decisions, and SOC alert cards.
- **`policy/`**: Untrusted telemetry sanitizer (explicit boundary tags + prompt-injection flags) and allowlist gatekeeper enforcing target prefixes and safe action kinds.
- **`agents/`**: Provider-agnostic agent interfaces (`MonitorAgent`, `AnalystAgent`, `PatcherAgent`). Strictly isolated from `docker`, `subprocess`, and `os.system`.
- **`runtime/`**: Deterministic zero-residue Docker lifecycle manager (`ZeroResidueDockerContext`), append-only JSONL audit logger, SHA-256 artifact manifest, and stubs for sandbox and orchestrator.
- **`soc/`**: Structured JSON alert dispatcher interface and Phase 0 stub.
- **`cli.py`**: Typer CLI (`version`, `doctor`, `cleanup --verify`).

## Trust Boundaries

1. Untrusted telemetry is wrapped and flagged before reaching any agent.
2. Agents never execute shell commands or call Docker directly.
3. Every remediation action passes the allowlist gatekeeper before sandbox execution.
4. All Docker objects carry `hiveward.managed=true` and `hiveward.run_id=<id>` labels and are torn down against a pre-run snapshot.
