# secure-supply-chain — developer entrypoints. `make help` lists targets.
SHELL := bash
.SHELLFLAGS := -euo pipefail -c
.DEFAULT_GOAL := help

ROOT   := $(CURDIR)
BIN    := $(ROOT)/.bin
VENV   := $(ROOT)/.venv
SCAN   := $(ROOT)/.venv-scan
OUT    := $(ROOT)/out
export PATH := $(BIN):$(VENV)/bin:$(PATH)

PY_SRC := app scripts
IMAGE  ?= payments-ledger:local
BASE_URL ?= http://127.0.0.1:8080

# Optional: CA bundle for TLS-intercepting proxies, mounted as a BuildKit secret.
EXTRA_CA_BUNDLE ?=
BUILD_FLAGS := --build-arg VERSION=$(shell git describe --tags --always 2>/dev/null || echo dev) \
               --build-arg REVISION=$(shell git rev-parse HEAD 2>/dev/null || echo unknown)
ifneq ($(EXTRA_CA_BUNDLE),)
BUILD_FLAGS += --secret id=extra_ca,src=$(EXTRA_CA_BUNDLE) --network host --build-arg HTTPS_PROXY
endif

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk -F':.*?## ' '{printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

## ---------------------------------------------------------------- setup
.PHONY: setup tools venv
setup: tools venv ## Install pinned toolchain (.bin) and Python envs (.venv, .venv-scan)

tools: ## Install pinned, checksum-verified CLIs into .bin
	scripts/install-tools.sh

venv: $(VENV)/.ok $(SCAN)/.ok

$(VENV)/.ok: requirements-dev.txt app/requirements.txt
	python3 -m venv $(VENV)
	$(VENV)/bin/pip install -q --upgrade pip
	$(VENV)/bin/pip install -q -r requirements-dev.txt
	$(VENV)/bin/pip install -q --require-hashes -r app/requirements.txt
	touch $@

$(SCAN)/.ok: requirements-scanners.txt
	python3 -m venv $(SCAN)
	$(SCAN)/bin/pip install -q --upgrade pip
	$(SCAN)/bin/pip install -q -r requirements-scanners.txt
	touch $@

.PHONY: lock
lock: ## Re-resolve hash-pinned runtime deps (app/requirements.txt)
	uv pip compile app/requirements.in --generate-hashes --universal --python-version 3.13 \
	  -o app/requirements.txt -q --no-header

## ---------------------------------------------------------------- app
.PHONY: build up down env
env:
	@scripts/gen-env.sh

build: ## Build the container image
	DOCKER_BUILDKIT=1 docker build $(BUILD_FLAGS) -t $(IMAGE) app/

up: env build ## Start app + PostgreSQL with docker compose
	IMAGE=$(IMAGE) docker compose up -d --wait
	@echo "payments-ledger listening on $(BASE_URL)"

down: ## Stop the local stack and kind cluster (keeps nothing running)
	docker compose down -v --remove-orphans
	-kind delete cluster --name ssc 2>/dev/null

## ---------------------------------------------------------------- test
.PHONY: test test-unit test-integration
test: test-unit ## Run all offline tests

test-unit: ## App unit tests with coverage gate
	pytest --cov --cov-report=term --cov-report=xml --cov-fail-under=90

test-integration: ## Integration tests against the running stack (make up first)
	set -a; . ./.env; set +a; LEDGER_BASE_URL=$(BASE_URL) pytest -m integration

## ---------------------------------------------------------------- lint
.PHONY: lint lint-py lint-sh
lint: lint-py lint-sh ## Run all linters

lint-py:
	ruff check $(PY_SRC)
	ruff format --check $(PY_SRC)

lint-sh:
	shellcheck scripts/*.sh
