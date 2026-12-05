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

PY_SRC := app scripts tests
TF      := terraform
TF_DIRS := infra/terraform/bootstrap infra/terraform/aws
# Use a verified local provider mirror only when registry.terraform.io is unreachable.
TF_MIRROR = eval "$$(scripts/tf-mirror.sh)"
# Offline plans need syntactically valid credentials but never call AWS.
OFFLINE_AWS_ENV := AWS_ACCESS_KEY_ID=offline-plan AWS_SECRET_ACCESS_KEY=offline-plan AWS_EC2_METADATA_DISABLED=true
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
.PHONY: setup tools venv hooks
setup: tools venv ## Install pinned toolchain (.bin) and Python envs (.venv, .venv-scan)

hooks: venv ## Install git pre-commit hooks (gitleaks, ruff, bandit, ...)
	pre-commit install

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

down: ## Stop compose stack, kind cluster and local registry
	docker compose down -v --remove-orphans
	-kind delete cluster --name ssc 2>/dev/null
	-docker container rm --force kind-registry >/dev/null 2>&1

## ---------------------------------------------------------------- demos
.PHONY: demo demo-attack kind-up dast
demo: up ## End-to-end: stack up, API smoke, live integration tests, IaC policy gate
	scripts/smoke.sh
	$(MAKE) --no-print-directory test-integration
	$(MAKE) --no-print-directory policy-check

dast: ## OWASP ZAP baseline against the running stack (start with: LEDGER_ENABLE_DOCS=true make up)
	scripts/dast.sh

kind-up: ## kind + local registry + Kyverno with this repo's admission policies
	scripts/kind-up.sh

demo-attack: build kind-up ## Unsigned/attacker-signed/privileged deploys + insecure Terraform: all must be blocked
	IMAGE=$(IMAGE) scripts/demo-attack.sh

## ---------------------------------------------------------------- aws (optional, costs money)
.PHONY: aws-bootstrap aws-apply destroy
AWS_VARS ?= terraform.tfvars
aws-bootstrap: tf-init ## Create GitHub OIDC provider + deploy role (needs admin AWS creds)
	$(TF) -chdir=infra/terraform/bootstrap apply -var-file=$(AWS_VARS)

aws-apply: tf-init policy-check ## Deploy the AWS stack (see docs/aws-cost.md); gated by policy-check
	$(TF) -chdir=infra/terraform/aws apply -var-file=$(AWS_VARS)

destroy: ## Destroy AWS stacks (if any state exists) and all local resources
	@for d in infra/terraform/aws infra/terraform/bootstrap; do \
	  if [ "$$($(TF) -chdir=$$d state list 2>/dev/null | wc -l)" -gt 0 ]; then \
	    echo "destroying $$d"; $(TF) -chdir=$$d destroy -var-file=$(AWS_VARS) $${AUTO_APPROVE:+-auto-approve}; \
	  else echo "no AWS resources in $$d state"; fi; done
	$(MAKE) --no-print-directory down

## ---------------------------------------------------------------- test
.PHONY: test test-unit test-integration test-gitleaks test-semgrep test-policy test-kyverno
test: test-unit test-gitleaks test-semgrep test-policy test-kyverno ## Run all offline tests

test-kyverno: ## Offline Kyverno policy tests (Pod Security baseline)
	kyverno test k8s/kyverno/tests

test-policy: ## Conftest: pass/fail fixtures per policy + Rego unit tests
	tests/policy/run.sh

test-gitleaks: ## Prove gitleaks catches planted secrets and passes clean files
	tests/gitleaks/run.sh

test-semgrep: venv ## Unit-test the custom Semgrep rules
	$(SCAN)/bin/semgrep --metrics=off --test security/semgrep

test-unit: ## App unit tests with coverage gate
	pytest --cov --cov-report=term --cov-report=xml --cov-fail-under=90

test-integration: ## Integration tests against the running stack (make up first)
	set -a; . ./.env; set +a; LEDGER_BASE_URL=$(BASE_URL) pytest -m integration

## ---------------------------------------------------------------- lint
.PHONY: lint lint-py lint-sh lint-tf lint-ci
lint: lint-py lint-sh lint-tf lint-ci ## Run all linters

lint-py:
	ruff check $(PY_SRC)
	ruff format --check $(PY_SRC)

lint-sh:
	shellcheck scripts/*.sh tests/*/*.sh

lint-ci: ## Pinning check (actions SHAs, image digests), actionlint, zizmor
	python3 scripts/check_pinning.py
	actionlint
	zizmor --offline --min-severity medium -q .github

lint-tf: tf-init ## terraform fmt + validate
	$(TF) fmt -check -recursive infra tests/terraform
	for d in $(TF_DIRS); do $(TF) -chdir=$$d validate -no-color; done

## ---------------------------------------------------------------- iac
.PHONY: tf-init plan-offline policy-check scan-iac
tf-init:
	@$(TF_MIRROR); for d in $(TF_DIRS) tests/terraform/insecure; do \
	  $(TF) -chdir=$$d init -backend=false -input=false -no-color -lockfile=readonly >/dev/null; done

plan-offline: tf-init ## Plan the AWS stack without credentials -> out/aws.plan.json
	@mkdir -p $(OUT)
	$(OFFLINE_AWS_ENV) $(TF) -chdir=infra/terraform/aws plan -input=false -no-color -refresh=false \
	  -var offline_plan=true -out=$(OUT)/aws.tfplan >/dev/null
	$(TF) -chdir=infra/terraform/aws show -json $(OUT)/aws.tfplan > $(OUT)/aws.plan.json
	@echo "plan: $$(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1]))["resource_changes"]))' $(OUT)/aws.plan.json) resources -> out/aws.plan.json"

policy-check: plan-offline ## Gate: Conftest policies against the real plan (fails on violation)
	conftest test --all-namespaces -p policy/terraform $(OUT)/aws.plan.json

scan-iac: venv ## Checkov + tfsec over infra/terraform (SARIF in out/)
	@mkdir -p $(OUT)
	$(SCAN)/bin/checkov -d infra/terraform --framework terraform --quiet --compact --skip-download \
	  -o cli -o sarif --output-file-path console,$(OUT)/checkov.sarif
	scripts/tfsec.sh

## ---------------------------------------------------------------- scan
.PHONY: scan scan-secrets scan-sast scan-deps scan-image
scan: scan-secrets scan-sast scan-deps scan-iac policy-check scan-image ## Run all security scanners (SARIF in out/)

scan-image: build ## Syft SBOMs (SPDX + CycloneDX), Trivy + Grype gate with allowlist
	scripts/scan-image.sh $(IMAGE)

scan-secrets: ## gitleaks over full git history + working tree
	@mkdir -p $(OUT)
	gitleaks git --no-banner -c .gitleaks.toml --report-format sarif --report-path $(OUT)/gitleaks.sarif .
	gitleaks dir --no-banner -c .gitleaks.toml .

scan-sast: venv ## Semgrep (OWASP Top 10 + custom rules) and Bandit
	@mkdir -p $(OUT)
	PATH=$(SCAN)/bin:$$PATH scripts/semgrep.sh
	bandit -q -r app/payments_ledger scripts -f sarif -o $(OUT)/bandit.sarif || \
	  { bandit -q -r app/payments_ledger scripts; exit 1; }

scan-deps: venv ## pip-audit against hash-pinned runtime deps
	pip-audit -r app/requirements.txt --require-hashes --disable-pip --progress-spinner off
