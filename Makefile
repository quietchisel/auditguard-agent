# Cross-platform task runner for AuditGuard Agent (Linux / macOS / Windows GNU Make)

ifeq ($(OS),Windows_NT)
  VENV_PYTHON := .venv/Scripts/python.exe
  VENV_RUFF := .venv/Scripts/ruff.exe
else
  VENV_PYTHON := .venv/bin/python
  VENV_RUFF := .venv/bin/ruff
endif

PYTHON ?= $(if $(wildcard $(VENV_PYTHON)),$(VENV_PYTHON),python3)
RUFF ?= $(if $(wildcard $(VENV_RUFF)),$(VENV_RUFF),$(PYTHON) -m ruff)
PNPM ?= pnpm

.PHONY: help lint typecheck test eval-mock frontend-check check serve docker-up docker-down

help: ## Show available targets
	@echo "Available targets:"
	@echo "  make lint            - Run Ruff lint across src/, tests/, evals/, scripts/"
	@echo "  make typecheck       - Run Pyright static type check on src/"
	@echo "  make test            - Run full pytest suite"
	@echo "  make eval-mock       - Run 40-case compliance evaluation in offline Mock mode"
	@echo "  make frontend-check  - Run all 6 frontend quality gates (api:check, tsc, biome, vitest, build, security:scan)"
	@echo "  make check           - Run lint, typecheck, test, eval-mock, and frontend-check"
	@echo "  make serve           - Start local BFF server on 127.0.0.1:8000"
	@echo "  make docker-up       - Build and start PostgreSQL 16 + AuditGuard via Docker Compose"
	@echo "  make docker-down     - Stop Docker Compose stack"

lint: ## Run Ruff lint checks
	$(RUFF) check src/ tests/ evals/ scripts/

typecheck: ## Run Pyright static type check on src/
	$(PYTHON) -m pyright src/

test: ## Run Pytest unit and integration suite
	$(PYTHON) -m pytest -W default

eval-mock: ## Run 40-case offline Mock compliance evaluation
	$(PYTHON) evals/run_eval.py --mode mock

frontend-check: ## Run all 6 frontend quality gates
	$(PNPM) --dir frontend check

check: lint typecheck test eval-mock frontend-check ## Run all backend, eval, and frontend quality gates

serve: ## Start local loopback BFF server
	$(PYTHON) -m auditguard.web --host 127.0.0.1 --port 8000

docker-up: ## Start containerized PostgreSQL 16 + AuditGuard stack
	docker compose up -d --build

docker-down: ## Stop containerized stack
	docker compose down
