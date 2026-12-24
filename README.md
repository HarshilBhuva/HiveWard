# HiveWard

Autonomous multi-agent **Zero-Privilege Defender** platform (`v0.1.0`): HiveWard reads untrusted logs, spawns ephemeral subagents to investigate and prove fixes inside disposable Docker clones, and delivers verified `sudo`/Ansible runbooks to human SOC analysts.

## Operating Model

- **Zero host privileges**: HiveWard never modifies production hosts directly.
- **Clone-only proof**: Fixes are validated against disposable snapshots using the Dual Verification Gate (security re-test + service availability).
- **Human-executed runbooks**: Reports deliver copy-pasteable `sudo` backup, apply, validate/reload, verification, and rollback steps alongside Ansible `--check --diff` / `--become` commands. Quarantined (`AML.T0051`) alerts emit zero remediation commands.

## Quickstart

```bash
make setup
make check
```

## Live Ephemeral Lab Workflows

All lab targets run on an internal Docker network (`internal: true`, zero published ports, `mem_limit: 256m`) and tear down to **exact 0 Docker residue** via `scripts/ephemeral_run.sh`:

| Command | Purpose |
| --- | --- |
| `make check` | Runs `ruff check`, `ruff format --check`, `mypy --strict`, `bandit`, and unit tests |
| `make lab-run` | Boots `lite` range, executes 3 red-team scenarios, collects sanitized telemetry |
| `make lab-analyze` | Adds Monitor/Analyst triage, prompt-injection quarantine, and SOC alert cards |
| `make lab-verify` | Adds `PatchSubagent` + clone-only `SandboxRunner` Dual Verification Gate |
| `make lab-e2e` | Full lifecycle: attack → triage → sandbox verify → Markdown report → human approve/apply → SHA-256 rollback |
| `make test-docker-hygiene` | Runs all `@pytest.mark.docker` integration tests |

## CLI

```bash
uv run hiveward version
uv run hiveward doctor
uv run hiveward cleanup --verify
uv run hiveward collect-logs --audit-log artifacts/telemetry.jsonl
uv run hiveward analyze --input artifacts/events.jsonl --output artifacts/alerts.json
uv run hiveward verify-lab --input artifacts/events.jsonl --output artifacts/alerts.json
uv run hiveward report --input artifacts/alerts.json --output artifacts/report.md
uv run hiveward report --input artifacts/alerts.json --output artifacts/hiveward-report.html --format html --audit-log artifacts/audit.jsonl
uv run hiveward approve --alerts artifacts/alerts.json --alert-id <id> --approver <name> --reason <text> --backup-dir artifacts/backups
uv run hiveward rollback --apply-record artifacts/backups/apply-record.json
```

## Configuration

Copy `.env.example` to `.env` to configure an OpenAI-compatible LLM backend (`HIVEWARD_LLM_MODE=llm`), SOC webhooks (`generic` / `slack` / `discord`), or the read-only Wazuh MCP adapter. By default HiveWard runs offline using `DeterministicHeuristicLLMClient`.

## Scope & Limitations

- Targets must carry the `hiveward-target-` prefix; `v0.1.0` targets isolated cyber ranges and staging environments, not direct production hosts.
- Allowlisted remediation currently covers declarative config hardening (`sshd_harden_config`, `apache_restrict_root_directory`) rather than kernel or package upgrades.
- Wazuh MCP integration is read-only (`wazuh:read`) and tested against realistic JSON alert fixtures.

## Documentation

- [Architecture](docs/architecture.md)
- [Threat Model](docs/threat-model.md)
- [Lab Targets](lab/README.md)
