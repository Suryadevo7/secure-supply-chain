# Security controls → risk mitigated

Each control is listed with where it runs, what it blocks, and how the repo
proves it works. Threat IDs refer to [threat-model.md](threat-model.md).

## Source and dependencies

| Control | Where | Risk mitigated | Evidence it works |
|---|---|---|---|
| gitleaks (custom rules + allowlist) | pre-commit, CI `secrets` (full history), SARIF | I-1 secrets committed to git | `tests/gitleaks/run.sh`: 4 planted secrets caught, 2 clean files pass (6 cases) |
| Semgrep: OWASP Top 10 + 4 repo rules | CI `sast`, SARIF | Injection, money as float, non-constant-time secret compare, raw SQL via `text()`, debug mode | `semgrep --test security/semgrep` (4 rule tests) |
| Bandit | CI `sast`, pre-commit, SARIF | Python security anti-patterns | `make scan-sast` |
| CodeQL (python, actions; security-extended) | `codeql.yml` | Data-flow vulnerabilities, workflow injection | GitHub code scanning |
| pip-audit on a hash-locked lock file | CI `sast` | T-2 known-vulnerable dependencies | `make scan-deps` |
| `--require-hashes` lock file | Docker build, venv | T-2 dependency substitution on the index | pip refuses unhashed packages |
| Dependabot (pip ×2, docker, compose, actions, terraform), 7-day cooldown | GitHub | Stale pins; adopting a just-published malicious release | `.github/dependabot.yml` |

## CI/CD integrity

| Control | Where | Risk mitigated | Evidence it works |
|---|---|---|---|
| All actions SHA-pinned; images digest-pinned | `check_pinning.py` in `make lint` / CI | T-1, T-3 upstream tag or tag-rewrite compromise | Unit tests incl. composite actions; prints `0 unpinned reference(s)` |
| actionlint + zizmor | `make lint` / CI | E-2 workflow injection, over-broad permissions, dangerous triggers | Zero medium+ findings (2 justified, documented ignores) |
| `permissions: {}` + per-job least privilege, `persist-credentials: false` | All workflows | E-2 stolen `GITHUB_TOKEN` abuse | Visible in YAML; zizmor `excessive-permissions` |
| harden-runner (audit) | All CI jobs | E-2 exfiltration from runner (detect) | Step Security insights per run |
| OpenSSF Scorecard | `scorecard.yml`, badge, SARIF | Repo-level supply-chain hygiene drift | Published score |

## Build and artifact

| Control | Where | Risk mitigated | Evidence it works |
|---|---|---|---|
| Multi-stage build → distroless, UID 65532, no shell | `app/Dockerfile` | E-1 post-exploitation tooling, root in container | `docker inspect` user; image has no `/bin/sh` |
| Syft SBOM (SPDX 2.3 + CycloneDX 1.7) | `scan-image.sh` | Unknown contents, slow CVE response | 56 packages catalogued |
| Trivy (image) + Grype (SBOM): fail on fixable HIGH/CRITICAL | CI `image`, release (before signing) | Shipping known-exploitable packages | Failed a clean-clone run on a newly fixable glibc CVE; fixed by a base-digest bump |
| Expiring, owned allowlist | `security/vuln-allowlist.yaml` | Permanent "temporary" exceptions | Validator unit tests; expired entry fails the build |
| Cosign keyless signature | `release.yml` | S-1 image spoofing | `verify-image.sh` in release and deploy |
| Signed SPDX, CycloneDX, SLSA v1 attestations | `release.yml` | R-1 unknown origin, S-2 forged provenance | `verify-attestation` + `policy/attestations/slsa.rego` |
| Provenance policy (repo, workflow, ref, subject digest) | Conftest in `verify-image.sh` | S-2 provenance from another repo or branch, or for another image | Rego tests + cross-repo denial fixture |

## Infrastructure as code

| Control | Where | Risk mitigated | Evidence it works |
|---|---|---|---|
| Conftest S3-001..004 (no public S3) | CI `iac`, `make policy-check`, `aws-apply` prerequisite | Public data exposure | Pass/fail fixtures; T1 |
| Conftest RDS-001/002 (encrypted, not public) | same | I-3 plaintext data at rest; public DB | Pass/fail/null fixtures; T1 |
| Conftest NET-001 (no 22 from `0.0.0.0/0` or `::/0`) | same | Internet SSH brute force | Pass/fail fixtures; T1 |
| Checkov + tfsec | CI `iac`, SARIF | Broad AWS misconfiguration | 0 failed checks, skips justified inline |
| Terraform provider lock (h1, 4 platforms), `-lockfile=readonly` | `make tf-init` | Provider substitution | `terraform init` fails on mismatch |

## Cloud runtime (AWS, optional)

| Control | Where | Risk mitigated |
|---|---|---|
| GitHub OIDC role, `sub` pinned to repo + `main` | `infra/terraform/bootstrap` | S-3 long-lived key theft; deploys from forks or branches |
| Least-privilege deploy policy | bootstrap | E-3 role abuse beyond deploy |
| RDS in private subnets, SG only from app SG, KMS CMK, managed master secret, Multi-AZ default | `rds.tf` | I-2, I-3, availability |
| ALB HTTPS-only (TLS 1.2+/1.3 policy), drop invalid headers, strictest desync mitigation, access logs | `alb.tf` | Downgrade, request smuggling, forensics |
| WAF: rate limit + 5 AWS managed rule groups, logged | `waf.tf` | D-1, common web attacks |
| Single KMS CMK with rotation for RDS, PI, Secrets, Logs, ECR | `main.tf` | I-3 |
| VPC flow logs, 365-day log retention | `network.tf` | Forensics / R-1 |
| Default SG locked down; no SSH anywhere | `network.tf` | Lateral movement |
| API key in Secrets Manager via `ephemeral` + write-only attribute | `secrets.tf` | I-2 secret in Terraform state |

## Runtime admission (kind lab)

| Control | Where | Risk mitigated | Evidence it works |
|---|---|---|---|
| Kyverno `ImageValidatingPolicy` (identity + provenance) | `k8s/kyverno/verify-images.yaml.tpl` | S-1, S-2 | `demo-attack` A1, A2 |
| Pod Security baseline: PSA label + Kyverno `ValidatingPolicy` | `k8s/app/namespace.yaml`, `k8s/kyverno/pod-security-baseline.yaml` | E-1 privileged/hostPath/hostNetwork pods | `demo-attack` A3; 6 `kyverno test` cases |
| Fail-closed webhooks | both policies | Bypass during a Sigstore or Kyverno outage | Observed when TUF was unreachable |

## Application

| Control | Where | Risk mitigated | Evidence it works |
|---|---|---|---|
| Constant-time API-key check on all `/v1` routes | `main.py` | S-4 | Unit tests (missing/wrong key → 401) |
| Strict schemas (integer minor units, no coercion, bounded lengths) | `schemas.py` | Injection, float rounding, `"100"` coercion | Unit tests |
| Row locks + overdraft check + idempotency with request hash | `service.py` | T-6 double spend, replay with a changed body | Concurrency integration tests |
| Security headers, no `Server` header, docs off by default | `main.py`, `__main__.py` | I-5 | ZAP baseline: 0 WARN/FAIL |
