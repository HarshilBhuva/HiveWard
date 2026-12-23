# HiveWard

Autonomous multi-agent security monitoring, sandbox-verified patching/hardening, and SOC alerting platform.

## Phase 0 Scope

- Strict Pydantic v2 contracts (`src/hiveward/contracts/`)
- Untrusted telemetry sanitizer & prompt-injection detector (`src/hiveward/policy/sanitizer.py`)
- Allowlist remediation gatekeeper (`src/hiveward/policy/gatekeeper.py`)
- Execution-isolated agent interfaces (`src/hiveward/agents/`)
- Deterministic zero-residue Docker hygiene manager (`src/hiveward/runtime/docker_hygiene.py`)
- Append-only JSONL audit logger & SHA-256 artifact manifest (`src/hiveward/runtime/audit.py`)
- Structured JSON SOC alert dispatcher stub (`src/hiveward/soc/dispatcher.py`)
- Typer CLI (`hiveward version`, `hiveward doctor`, `hiveward cleanup --verify`)
- Ephemeral Docker shell wrapper (`scripts/ephemeral_run.sh`)

> No LLM vendor SDKs or vulnerable lab Dockerfiles are included in Phase 0.

## Quickstart

```bash
make setup
make check
```

Optional live Docker hygiene verification (when Docker daemon is running):

```bash
make test-docker-hygiene
```

## CLI

```bash
uv run hiveward version
uv run hiveward doctor
uv run hiveward cleanup --verify
```

## Docs

- [Architecture](docs/architecture.md)
- [Threat Model](docs/threat-model.md)
- [Lab Placeholder](lab/README.md)
