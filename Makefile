# EAIP — developer workflow targets
# `make help` lists everything.

SHELL := /bin/bash
PY    ?= python3
COMPOSE := docker compose

.DEFAULT_GOAL := help
.PHONY: help install install-frontend seed up down logs smoke test lint typecheck build-images clean check-env

help: ## Show this help
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z_-]+:.*?## / {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

check-env: ## Verify .env exists (copy from example if not)
	@test -f .env || (cp .env.example .env && echo "Created .env from .env.example")

install: ## Install Python deps for all services + dev tools
	$(PY) -m pip install -r requirements-dev.txt
	@for f in services/*/requirements.txt; do \
		echo "Installing $$f"; $(PY) -m pip install -r "$$f" || exit 1; done
	$(PY) -m pip install -e libs/eaip_core

install-frontend: ## Install frontend dependencies
	cd frontend/console && npm ci

seed: check-env ## Seed demo data (policies, customers, transactions, eval sets)
	$(PY) scripts/seed.py

up: check-env ## Start the full platform (docker compose)
	$(COMPOSE) up -d --build
	@echo "Console:    http://localhost:3000"
	@echo "Gateway:    http://localhost:8080/docs"
	@echo "Grafana:    http://localhost:3001 (admin/admin)"

down: ## Stop the platform
	$(COMPOSE) down -v

logs: ## Tail service logs
	$(COMPOSE) logs -f --tail=100

smoke: ## Run the zero-dependency offline smoke suite (no docker/keys needed)
	$(PY) scripts/demo_smoke.py

test: ## Run all unit tests
	$(PY) -m pytest tests/unit services -q

lint: ## Ruff over libs, services, scripts, tests
	$(PY) -m ruff check libs services scripts tests

typecheck: ## Mypy over libs and services
	$(PY) -m mypy libs services

build-images: ## Build all service images
	$(COMPOSE) build

clean: ## Remove caches and local artifacts
	rm -rf .pytest_cache .mypy_cache .ruff_cache htmlcov
	find . -name "__pycache__" -type d -prune -exec rm -rf {} \;