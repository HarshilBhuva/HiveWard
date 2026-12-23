.PHONY: setup lint typecheck security test test-docker-hygiene check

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

check: lint typecheck security test
