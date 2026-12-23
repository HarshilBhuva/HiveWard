.PHONY: setup lint typecheck security test test-docker-hygiene lab-run lab-analyze lab-verify check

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

check: lint typecheck security test
