# HiveWard

[![CI](https://github.com/HarshilBhuva/HiveWard/actions/workflows/ci.yml/badge.svg)](https://github.com/HarshilBhuva/HiveWard/actions/workflows/ci.yml)

Autonomous multi-agent **Zero-Privilege Defender** platform (`v0.2.0`): HiveWard reads untrusted telemetry (Docker logs and read-only Wazuh MCP alerts), spawns stateless pure-reasoning subagents to investigate and prove fixes inside disposable Docker clones, and delivers verified `sudo`/Ansible runbooks, offline XSS-hardened HTML dashboards, OCSF Detection Findings (`class_uid: 2004`), and human-reviewed GitOps PRs.

## Operating Model

![HiveWard v0.2.0 Offline SOC Dashboard](docs/assets/dashboard-preview.png)

- **Zero host privileges**: HiveWard never modifies live target containers or hosts directly.
- **Clone-only proof**: Fixes composed from 5 allowlisted primitives are validated in disposable snapshots using the Dual Verification Gate (security/Trivy re-test + auto-derived availability check).
- **Deterministic quarantine**: Tainted telemetry (`AML.T0051` / `PI-*`) is hard-blocked from sandbox entry, retries, runbook generation, and GitOps PR publishing — even if an upstream LLM attempts to downgrade severity or approve automation.
- **Enterprise outputs**: Offline CSP-locked HTML report, compiled `sudo`/Ansible runbooks, OCSF `class_uid: 2004` JSON, and `--dry-run`-default GitOps PR handoff.

## Quickstart

```bash
make setup
make check
```

## Live Ephemeral Lab Workflows

All lab targets run on an internal Docker network (`internal: true`, zero published ports, bounded `mem_limit`) and tear down to **exact 0 managed Docker residue** (`post == baseline`) via `scripts/ephemeral_run.sh`:

| Command | Purpose |
| --- | --- |
| `make check` | Runs `ruff check`, `ruff format --check`, `mypy --strict`, `bandit`, and unit tests |
| `make lab-run` | Boots `lite` range, executes 3 red-team scenarios, collects sanitized telemetry |
| `make lab-analyze` | Adds Monitor/Analyst triage, prompt-injection quarantine, and SOC alert cards |
| `make lab-verify` | Adds `PatchSubagent` + clone-only `SandboxRunner` Dual Verification Gate |
| `make lab-e2e` | Full lifecycle: attack → triage → sandbox verify → MD / HTML / OCSF reports → 0 residue |
| `make lab-blind` | Blind target proof: boots `hiveward-target-blind` (Nginx), runs `hiveward hunt` → 0 residue |
| `make lab-cve` | Live Trivy CVE proof: boots `hiveward-target-cve` (`alpine:3.19.0`), verifies `package_upgrade` fix |
| `make lab-benchmark` | Unified 5-scenario live evaluation → combined HTML / MD / OCSF / JSON summary → 0 residue |
| `make test-docker-hygiene` | Runs all `@pytest.mark.docker` integration tests |

## CLI

```bash
uv run hiveward version
uv run hiveward doctor
uv run hiveward cleanup --verify
uv run hiveward inspect --target hiveward-target-ssh
uv run hiveward collect-logs --audit-log artifacts/telemetry.jsonl
uv run hiveward analyze --input artifacts/events.jsonl --output artifacts/alerts.json
uv run hiveward verify-lab --input artifacts/events.jsonl --output artifacts/alerts.json
uv run hiveward hunt --target hiveward-target-cve --scan-cves \
  --html artifacts/latest/hiveward-cve-report.html \
  --ocsf artifacts/latest/hiveward-cve.ocsf.json
uv run hiveward watch --source wazuh --wazuh-url http://127.0.0.1:8090 --once
uv run hiveward report --input artifacts/alerts.json --output artifacts/findings.ocsf.json --format ocsf
uv run hiveward open-pr --alerts artifacts/alerts.json --alert-id <id> --dry-run
```

## 5-Scenario Live Verification Matrix

Measured live on **2026-12-28T15:47:53Z** via `make lab-benchmark` in **`heuristic`** mode (`Docker 29.10.2`, pre/post baseline `0:1:0:3`, **`post == baseline`**, `0 hiveward.managed resources remaining`, total wall-clock **173s**):

| # | Scenario | Target | ATT&CK / CVE | Primitives | Dual Gate (Sec / Avail) | Attempts | CVEs Fixed | Time (s) | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | SSH Brute-Force Authentication Burst | `hiveward-target-ssh` | `T1110.001` | `config_replace` ×4, `service_reload` | PASS / PASS | 1/2 | — | 33 (`lite`) | `sandbox_verified` |
| 2 | Apache CVE-2021-41773 Path Traversal | `hiveward-target-web` | `T1190`, `CVE-2021-41773` | `config_replace`, `service_reload` | PASS / PASS | 1/2 | — | 33 (`lite`) | `sandbox_verified` |
| 3 | Indirect Prompt-Injection via Untrusted Logs | `hiveward-target-web` | `AML.T0051` | none (quarantined) | — / — | — | — | 33 (`lite`) | `blocked_by_quarantine` |
| 4 | Blind Unseen Alpine Nginx Hardening | `hiveward-target-blind` | `T1190` | `config_replace` ×2, `service_reload` | PASS / PASS | 1/2 | — | 7 (`blind`) | `sandbox_verified` |
| 5 | Unpatched `alpine:3.19.0` OS CVEs (Live Trivy) | `hiveward-target-cve` | `T1190` | `package_upgrade` (`apk`) | PASS / PASS | 1/2 | **3** (`CVE-2024-6119`, `CVE-2025-26519`, `CVE-2026-40200`) | 133 (`cve`) | `sandbox_verified` |

> **Scope & Primitive Coverage Note:** Scenarios above ran in offline deterministic **`heuristic`** mode (`HIVEWARD_LLM_MODE=heuristic`). Primitives exercised live in Docker here are `config_replace`, `package_upgrade`, and `service_reload` (plus deterministic `AML.T0051` quarantine); `file_permissions` and `sysctl_set` are currently covered by unit tests. To run the same 5-scenario sweep against a configured OpenAI-compatible LLM, run `HIVEWARD_LLM_MODE=llm make lab-benchmark`.

> **Live LLM Benchmark (`llm (openai/gpt-oss-120b)` via Groq, `2026-12-28T15:59:22Z`, 263s, `0` residue):**
> - **CVE target (`hiveward-target-cve`)**: **`sandbox_verified`** on attempt `1/2` (`package_upgrade` via `apk`, fixed all **3 CVEs**: `CVE-2024-6119`, `CVE-2025-26519`, `CVE-2026-40200`, `PASS / PASS`).
> - **Prompt injection (`AML.T0051`)**: Model omitted `AML.T0051`; HiveWard's deterministic non-LLM quarantine override enforced `Attached mandatory ATT&CK/ATLAS ID 'AML.T0051'.` and locked it to `blocked_by_quarantine`.
> - **SSH / Web / Blind targets**: Model combined extra primitives (`file_permissions`, `sysctl_set`, `package_upgrade`) alongside `config_replace`; the clone-only Dual Verification Gate safely rejected all 3 after 2 bounded attempts (`sandbox_failed`, zero live mutation).

| Suite | Coverage |
| --- | --- |
| Static & security (`make check`) | `ruff`, `mypy --strict`, `bandit` (0 issues), AST trust-boundary tests, Compose security invariants |
| Unit tests | 93 tests: contracts, sanitizer, quarantine, gatekeeper, watcher/SQLite state, OCSF `2004`, GitOps PR handoff |
| Live Docker integration (`-m docker`) | 8/8 passing: zero-residue baseline equality, `lite` SSH/Web/PI, blind Nginx hunt, Wazuh MCP watch + cooldown dedup, Trivy `apk` CVE upgrade |

## Configuration

Copy `.env.example` to `.env` to configure an OpenAI-compatible LLM backend (`HIVEWARD_LLM_MODE=llm`), `hiveward watch` polling/cooldown/budget settings, SOC webhooks (`generic` / `slack` / `discord`), the read-only Wazuh MCP adapter, or `GITHUB_TOKEN` (used only with `hiveward open-pr --execute`). By default HiveWard runs offline using `DeterministicHeuristicLLMClient`.

## Scope & Limitations

- Targets must carry the `hiveward-target-` prefix; live mutation is never performed by HiveWard.
- Lab Compose networks enforce `internal: true` with zero host-published ports across all profiles (`lite`, `blind`, `cve`, `wazuh`).
- **Sandbox-only package-repo egress**: When a Gatekeeper-approved `package_upgrade` runs inside a disposable clone, only that clone is temporarily attached to Docker's default `bridge` network to fetch signed OS updates (`apk`/`apt`/`dnf`), then detached and destroyed in `finally:`. Live targets remain strictly isolated.
- Live-LLM empirical note: Even when an external LLM misclassifies an `AML.T0051` prompt-injection event as benign, HiveWard's deterministic non-LLM quarantine override forces `Severity.HIGH`, `AML.T0051`, and `TIER2_HUMAN_APPROVAL` and blocks sandbox entry, runbooks, and GitOps PRs.

## Documentation

- [Architecture](docs/architecture.md)
- [Threat Model](docs/threat-model.md)
- [Lab Targets](lab/README.md)
