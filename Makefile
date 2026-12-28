.PHONY: setup lint typecheck security test test-docker-hygiene lab-run lab-analyze lab-verify lab-e2e lab-blind lab-cve lab-benchmark check

VENV_BIN := .venv/bin
PYTHON := $(if $(wildcard $(VENV_BIN)/python),$(VENV_BIN)/python,python3)
UV := uv

setup:
	$(UV) sync

lint:
	$(VENV_BIN)/ruff check src tests
	$(VENV_BIN)/ruff format --check src tests

typecheck:
	$(VENV_BIN)/mypy src tests

security:
	$(VENV_BIN)/bandit -r src -c pyproject.toml

test:
	$(VENV_BIN)/pytest tests/unit

test-docker-hygiene:
	$(VENV_BIN)/pytest -m docker -v

lab-run:
	./scripts/ephemeral_run.sh bash -euo pipefail -c '\
		OUT_DIR="$${HIVEWARD_LAB_OUT:-artifacts/lab-run}"; \
		mkdir -p "$${OUT_DIR}"; \
		docker compose -f lab/docker-compose.yml --profile lite build --no-cache; \
		docker compose -f lab/docker-compose.yml --profile lite up -d hiveward-target-ssh hiveward-target-web; \
		docker compose -f lab/docker-compose.yml --profile lite up --no-log-prefix --exit-code-from hiveward-redteam-runner hiveward-redteam-runner | tee "$${OUT_DIR}/scenarios.json"; \
		$(VENV_BIN)/hiveward collect-logs --audit-log "$${OUT_DIR}/telemetry.jsonl" --run-id "lab-lite" > "$${OUT_DIR}/events.jsonl" \
	'

lab-analyze:
	./scripts/ephemeral_run.sh bash -euo pipefail -c '\
		OUT_DIR="$${HIVEWARD_LAB_OUT:-artifacts/lab-analyze}"; \
		mkdir -p "$${OUT_DIR}"; \
		docker compose -f lab/docker-compose.yml --profile lite build --no-cache; \
		docker compose -f lab/docker-compose.yml --profile lite up -d hiveward-target-ssh hiveward-target-web; \
		docker compose -f lab/docker-compose.yml --profile lite up --no-log-prefix --exit-code-from hiveward-redteam-runner hiveward-redteam-runner | tee "$${OUT_DIR}/scenarios.json"; \
		$(VENV_BIN)/hiveward collect-logs --audit-log "$${OUT_DIR}/telemetry.jsonl" --run-id "lab-analyze" > "$${OUT_DIR}/events.jsonl"; \
		$(VENV_BIN)/hiveward analyze --input "$${OUT_DIR}/events.jsonl" --output "$${OUT_DIR}/alerts.json" --audit-log "$${OUT_DIR}/audit.jsonl" --mode "$${HIVEWARD_LLM_MODE:-heuristic}" --run-id "lab-analyze" \
	'

lab-verify:
	./scripts/ephemeral_run.sh bash -euo pipefail -c '\
		OUT_DIR="$${HIVEWARD_LAB_OUT:-artifacts/lab-verify}"; \
		mkdir -p "$${OUT_DIR}"; \
		docker compose -f lab/docker-compose.yml --profile lite build --no-cache; \
		docker compose -f lab/docker-compose.yml --profile lite up -d hiveward-target-ssh hiveward-target-web; \
		docker compose -f lab/docker-compose.yml --profile lite up --no-log-prefix --exit-code-from hiveward-redteam-runner hiveward-redteam-runner | tee "$${OUT_DIR}/scenarios.json"; \
		$(VENV_BIN)/hiveward collect-logs --audit-log "$${OUT_DIR}/telemetry.jsonl" --run-id "lab-verify" > "$${OUT_DIR}/events.jsonl"; \
		$(VENV_BIN)/hiveward verify-lab --input "$${OUT_DIR}/events.jsonl" --output "$${OUT_DIR}/alerts.json" --audit-log "$${OUT_DIR}/audit.jsonl" --mode "$${HIVEWARD_LLM_MODE:-heuristic}" --run-id "lab-verify" \
	'

lab-e2e:
	./scripts/ephemeral_run.sh bash -euo pipefail -c '\
		OUT_DIR="$${HIVEWARD_LAB_OUT:-artifacts/lab-e2e}"; \
		mkdir -p "$${OUT_DIR}" artifacts/latest; \
		rm -f "$${OUT_DIR}/audit.jsonl" "$${OUT_DIR}/telemetry.jsonl"; \
		docker compose -f lab/docker-compose.yml --profile lite build --no-cache; \
		docker compose -f lab/docker-compose.yml --profile lite up -d hiveward-target-ssh hiveward-target-web; \
		docker compose -f lab/docker-compose.yml --profile lite up --no-log-prefix --exit-code-from hiveward-redteam-runner hiveward-redteam-runner | tee "$${OUT_DIR}/scenarios.json"; \
		$(VENV_BIN)/hiveward collect-logs --audit-log "$${OUT_DIR}/telemetry.jsonl" --run-id "lab-e2e" > "$${OUT_DIR}/events.jsonl"; \
		$(VENV_BIN)/hiveward verify-lab --input "$${OUT_DIR}/events.jsonl" --output "$${OUT_DIR}/alerts.json" --audit-log "$${OUT_DIR}/audit.jsonl" --mode "$${HIVEWARD_LLM_MODE:-heuristic}" --run-id "lab-e2e"; \
		$(VENV_BIN)/hiveward report --input "$${OUT_DIR}/alerts.json" --output "$${OUT_DIR}/report.md"; \
		$(VENV_BIN)/hiveward report --input "$${OUT_DIR}/alerts.json" --output "$${OUT_DIR}/hiveward-report.html" --format html --audit-log "$${OUT_DIR}/audit.jsonl" --run-id "lab-e2e"; \
		$(VENV_BIN)/hiveward report --input "$${OUT_DIR}/alerts.json" --output "$${OUT_DIR}/hiveward-e2e.ocsf.json" --format ocsf; \
		cp "$${OUT_DIR}/hiveward-report.html" artifacts/latest/hiveward-report.html; \
		cp "$${OUT_DIR}/hiveward-e2e.ocsf.json" artifacts/latest/hiveward-e2e.ocsf.json; \
		echo "HTML dashboard saved to: artifacts/latest/hiveward-report.html" \
	'

lab-blind:
	./scripts/ephemeral_run.sh bash -euo pipefail -c '\
		OUT_DIR="$${HIVEWARD_LAB_OUT:-artifacts/lab-blind}"; \
		mkdir -p "$${OUT_DIR}" artifacts/latest; \
		rm -f "$${OUT_DIR}/audit.jsonl"; \
		docker compose -f lab/docker-compose.yml --profile blind build --no-cache; \
		docker compose -f lab/docker-compose.yml --profile blind up -d hiveward-target-blind; \
		$(VENV_BIN)/hiveward hunt --target hiveward-target-blind --output "$${OUT_DIR}/alerts.json" --markdown "$${OUT_DIR}/report.md" --html "$${OUT_DIR}/hiveward-blind-report.html" --ocsf "$${OUT_DIR}/hiveward-blind.ocsf.json" --audit-log "$${OUT_DIR}/audit.jsonl" --mode "$${HIVEWARD_LLM_MODE:-heuristic}" --run-id "lab-blind"; \
		cp "$${OUT_DIR}/hiveward-blind-report.html" artifacts/latest/hiveward-blind-report.html; \
		cp "$${OUT_DIR}/hiveward-blind.ocsf.json" artifacts/latest/hiveward-blind.ocsf.json; \
		echo "Blind target HTML dashboard saved to: artifacts/latest/hiveward-blind-report.html" \
	'

lab-cve:
	./scripts/ephemeral_run.sh bash -euo pipefail -c '\
		OUT_DIR="$${HIVEWARD_LAB_OUT:-artifacts/lab-cve}"; \
		mkdir -p "$${OUT_DIR}" artifacts/latest; \
		rm -f "$${OUT_DIR}/audit.jsonl"; \
		docker compose -f lab/docker-compose.yml --profile cve build --no-cache; \
		docker compose -f lab/docker-compose.yml --profile cve up -d hiveward-target-cve; \
		$(VENV_BIN)/hiveward hunt --target hiveward-target-cve --scan-cves --output "$${OUT_DIR}/alerts.json" --markdown "$${OUT_DIR}/report.md" --html "$${OUT_DIR}/hiveward-cve-report.html" --ocsf "$${OUT_DIR}/hiveward-cve.ocsf.json" --audit-log "$${OUT_DIR}/audit.jsonl" --mode "$${HIVEWARD_LLM_MODE:-heuristic}" --run-id "lab-cve"; \
		cp "$${OUT_DIR}/hiveward-cve-report.html" artifacts/latest/hiveward-cve-report.html; \
		cp "$${OUT_DIR}/hiveward-cve.ocsf.json" artifacts/latest/hiveward-cve.ocsf.json; \
		echo "CVE target HTML dashboard saved to: artifacts/latest/hiveward-cve-report.html" \
	'

lab-benchmark:
	./scripts/ephemeral_run.sh bash scripts/run_benchmark.sh

check: lint typecheck security test
