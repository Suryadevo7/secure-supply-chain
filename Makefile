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

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk -F':.*?## ' '{printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

## ---------------------------------------------------------------- setup
.PHONY: setup tools venv
setup: tools venv ## Install pinned toolchain (.bin) and Python envs (.venv, .venv-scan)

tools: ## Install pinned, checksum-verified CLIs into .bin
	scripts/install-tools.sh

venv: $(VENV)/.ok $(SCAN)/.ok

$(VENV)/.ok: requirements-dev.txt
	python3 -m venv $(VENV)
	$(VENV)/bin/pip install -q --upgrade pip
	$(VENV)/bin/pip install -q -r requirements-dev.txt
	touch $@

$(SCAN)/.ok: requirements-scanners.txt
	python3 -m venv $(SCAN)
	$(SCAN)/bin/pip install -q --upgrade pip
	$(SCAN)/bin/pip install -q -r requirements-scanners.txt
	touch $@

## ---------------------------------------------------------------- lint
.PHONY: lint lint-sh
lint: lint-sh ## Run all linters

lint-sh:
	shellcheck scripts/*.sh
