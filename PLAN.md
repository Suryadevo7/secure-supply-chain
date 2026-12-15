# PLAN — secure-supply-chain

A reference DevSecOps pipeline for a small payments service: keyless cloud auth,
signed images with attestations, and policy-as-code gates at every stage
(commit → build → IaC → admission).

Ground rules for every phase:

1. Implement the phase.
2. Run `make test` and `make lint` (or the phase's subset); fix every failure.
3. Make one small Conventional Commit (`feat:`, `ci:`, `docs:`, `test:` …).

Constraints: Terraform only for infra; everything runs free locally
(docker compose + kind); AWS deploy is optional with a cost estimate and
`make destroy`; no secrets committed; every GitHub Action pinned by full commit SHA.

## Phase 0 — Scaffold
- `PLAN.md`, `.gitignore`, `LICENSE` (MIT), `Makefile` skeleton
  (`setup up test lint demo down destroy`).
- `scripts/install-tools.sh`: pinned versions, checksum-verified downloads into `./.bin`.

## Phase 1 — Application
- FastAPI `payments-ledger` (accounts, double-entry transfers, idempotency keys,
  balances) on PostgreSQL via SQLAlchemy.
- Multi-stage Dockerfile → `gcr.io/distroless/python3-debian13:nonroot`, UID 65532,
  read-only root FS friendly, no shell.
- `docker-compose.yml` (app + Postgres, healthchecks, read-only, cap_drop ALL).
- Unit tests with pytest (SQLite in-memory for speed) + an integration smoke test
  against compose.

## Phase 2 — Secrets hygiene & code/dependency scanning
- gitleaks: `.gitleaks.toml`, pre-commit hook, CI job.
- `.pre-commit-config.yaml` (gitleaks, ruff, bandit, terraform fmt, whitespace).
- Semgrep (`p/owasp-top-ten`, `p/python`), Bandit, pip-audit (hash-pinned requirements).
- Dependabot for `pip`, `docker`, `github-actions`, `terraform`.

## Phase 3 — Infrastructure as code & policy-as-code
- `infra/terraform/bootstrap`: GitHub OIDC provider + IAM role whose trust policy
  is restricted to `repo:<owner>/secure-supply-chain:ref:refs/heads/main`. Zero access keys.
- `infra/terraform/aws`: KMS, VPC (public/private subnets), ECR (immutable tags,
  scan on push, KMS), ECS Fargate, ALB (HTTPS-ready, drop invalid headers),
  WAFv2 (AWS managed rule groups), RDS PostgreSQL in private subnets (encrypted, KMS).
- Checkov + tfsec scans (SARIF), with documented, justified skips only.
- OPA/Conftest policies on `terraform show -json` plans:
  1. no public S3 buckets, 2. RDS must be encrypted, 3. no 0.0.0.0/0 on port 22.
  Each has a passing and a failing fixture plus Rego unit tests (`conftest verify`).
- Cost estimate in `docs/aws-cost.md`; `make destroy`.

## Phase 4 — SBOM, vulnerability gates, signing
- Syft SBOM in SPDX-JSON and CycloneDX-JSON.
- Trivy + Grype; fail on HIGH/CRITICAL; allowlist in `security/` with
  justification + expiry per entry.
- Cosign keyless signing (GitHub OIDC → Fulcio → Rekor); attach SBOM attestations
  and SLSA provenance; `cosign verify` / `verify-attestation` gate in the deploy job,
  pinned to this repo's workflow identity.

## Phase 5 — Admission control (kind + Kyverno)
- `scripts/kind-up.sh`: kind cluster + local registry + Kyverno.
- ClusterPolicies: `verifyImages` (keyless, subject = this repo's release workflow on
  main, issuer = GitHub OIDC; Rekor required) and Pod Security Standards **baseline**
  (enforce) for the app namespace.
- `make demo`: compose up, smoke the API, run the policy tests.
- `make demo-attack`: (a) push an unsigned image and an attacker-signed image → both
  denied by Kyverno; (b) a misconfigured Terraform plan → denied by Conftest.

## Phase 6 — CI/CD
- `ci.yml`: lint, unit tests, gitleaks, Semgrep/Bandit/pip-audit, Terraform validate +
  Checkov + tfsec + Conftest, image build + SBOM + Trivy/Grype, ZAP baseline DAST,
  all SARIF → GitHub code scanning. Least-privilege `permissions:` per job.
- `release.yml` (main only): build → push GHCR → sign → attest SBOM + SLSA provenance
  → verify → (optional) deploy to AWS via OIDC.
- `scorecard.yml`: OpenSSF Scorecard with published results.
- Every action pinned by commit SHA (verified with a CI check), actionlint + zizmor.

## Phase 7 — Documentation & publishing
- README (problem, Mermaid diagram, ≤5-command quickstart, trade-offs, badges).
- `docs/threat-model.md` (STRIDE), `docs/security-controls.md` (control → risk),
  `docs/adr/*.md`.
- Verify from a clean clone (`make setup test lint demo-attack`).
- `gh repo create secure-supply-chain --public --source=. --push`; description + topics.
- Summary with metrics measured in this repo only.
