# secure-supply-chain

[![CI](https://github.com/Suryadevo7/secure-supply-chain/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Suryadevo7/secure-supply-chain/actions/workflows/ci.yml)
[![Release](https://github.com/Suryadevo7/secure-supply-chain/actions/workflows/release.yml/badge.svg)](https://github.com/Suryadevo7/secure-supply-chain/actions/workflows/release.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Suryadevo7/secure-supply-chain/badge)](https://scorecard.dev/viewer/?uri=github.com/Suryadevo7/secure-supply-chain)
[![CodeQL](https://github.com/Suryadevo7/secure-supply-chain/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/Suryadevo7/secure-supply-chain/actions/workflows/codeql.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A reference DevSecOps pipeline for a small **payments-ledger** API. It has:

- keyless cloud auth;
- signed images with SBOM and SLSA provenance;
- policy-as-code gates that block bad changes at every stage: commit, build,
  infrastructure and admission.

Everything runs for free on a laptop (docker compose + kind). A real AWS deploy
is optional.

## The problem

Most breaches of the software supply chain don't exploit your code. They
exploit what surrounds it:

- a cloud access key copied out of CI secrets;
- a GitHub Action whose tag was rewritten (tj-actions, 2025);
- an image pushed to the registry by someone who isn't your build system;
- a Terraform change that opens a database or an S3 bucket to the internet.

The fix isn't one scanner. It is a chain where every hop is verified:

1. **No long-lived credentials.** GitHub OIDC is exchanged for a 1-hour AWS
   role that only this repo's `main` branch can assume. Cosign signs keyless,
   using Sigstore certificates.
2. **Every input pinned.** Actions are pinned to commit SHAs. Images, base
   images and tools are pinned by digest or checksum. Python is hash-locked.
3. **Gates fail closed.**
   - Secrets are scanned with gitleaks.
   - Static analysis runs Semgrep, Bandit and CodeQL.
   - Dependencies are audited with pip-audit.
   - Infrastructure is scanned with Checkov and tfsec, and three Conftest
     policies run against the real Terraform plan.
   - CVEs are gated with Trivy and Grype.
   - ZAP runs DAST against the live app.
4. **Only provably-ours artifacts run.** An image is admitted only if it is
   signed by *this repo's release workflow on main* and carries SLSA
   provenance that says so. Kyverno enforces this at admission and
   `verify-image.sh` enforces it before deploy.

## Pipeline

```mermaid
flowchart LR
  subgraph dev[Developer]
    C[commit] --> PC["pre-commit<br/>gitleaks · ruff · bandit · shellcheck"]
  end
  PC --> PR[pull request / push]

  subgraph ci["CI (ci.yml) — every PR & push"]
    L["lint<br/>pinning check · actionlint · zizmor · terraform validate"]
    T["test<br/>pytest · Conftest fixtures · kyverno test · Semgrep rule tests"]
    S["secrets · SAST · deps<br/>gitleaks · Semgrep OWASP · Bandit · pip-audit · CodeQL"]
    I["IaC<br/>Checkov · tfsec · <b>Conftest on terraform plan</b>"]
    B["image<br/>build → Syft SBOM (SPDX+CDX) → <b>Trivy + Grype gate</b>"]
    D["DAST<br/>compose up → <b>ZAP baseline</b>"]
    A["demo-attack<br/>kind + Kyverno: unsigned / forged / privileged / bad plan"]
  end
  PR --> L & T & S & I & B & D & A
  L & T & S & I & B & D & A -->|all SARIF| CS[(GitHub code scanning)]

  subgraph rel["Release (release.yml) — after CI passes on main"]
    R1[build & push GHCR by digest] --> R2[Trivy + Grype gate] --> R3["cosign sign + attest<br/>SPDX · CycloneDX · SLSA v1<br/>(keyless, GitHub OIDC → Fulcio, Rekor)"] --> R4[verify-image.sh]
  end
  A -->|CI green on main| R1

  R4 --> K["kind + Kyverno<br/>admit only signed-by-release.yml@main<br/>+ Pod Security baseline"]
  R4 --> V{"deploy gate<br/>re-verify signature,<br/>attestations, provenance"}
  V -->|"GitHub OIDC → STS<br/>(repo:…:ref:refs/heads/main)"| AWS["ECR → ECS Fargate<br/>ALB + WAF · RDS (private, KMS)"]
```

## Quickstart (local, free)

Prerequisites: Docker, GNU make, Python 3.11+, git. Linux or macOS, amd64 or arm64.

```bash
git clone https://github.com/Suryadevo7/secure-supply-chain && cd secure-supply-chain
make setup        # pinned, checksum-verified CLIs into ./.bin + Python venvs
make demo         # compose up (FastAPI + PostgreSQL), API smoke, live tests, Terraform policy gate
make demo-attack  # kind + Kyverno: 4 attacks, every one must be BLOCKED
make down         # remove containers, kind cluster and registry
```

`make help` lists every target. The ones used most:

| Target | What it does |
|---|---|
| `make test` | Unit tests (coverage gate 90%), gitleaks detection cases, Semgrep rule tests, Conftest fixtures + Rego tests, Kyverno tests |
| `make lint` | ruff, shellcheck, terraform fmt/validate, SHA/digest pinning check, actionlint, zizmor |
| `make scan` | gitleaks, Semgrep, Bandit, pip-audit, Checkov, tfsec, Conftest on the plan, SBOM + Trivy/Grype. SARIF goes to `out/` |
| `LEDGER_ENABLE_DOCS=true make up && make dast` | OWASP ZAP baseline over every OpenAPI operation |
| `make aws-bootstrap` / `make aws-apply` / `make destroy` | Optional AWS deploy. See [docs/aws-cost.md](docs/aws-cost.md) (≈ $0.15/h) |

### What `make demo-attack` shows

| Attack | Expected result |
|---|---|
| A1 Unsigned image (pushed from a laptop or a compromised runner) | BLOCKED by Kyverno: not signed by `release.yml@main` |
| A2 Attacker-signed image with forged "built on main" provenance | BLOCKED by Kyverno: wrong signer identity |
| A3 Privileged pod | BLOCKED by Pod Security baseline |
| T1 Terraform plan with public S3, unencrypted RDS and SSH from `0.0.0.0/0` | BLOCKED by Conftest: 4 violations across 3 policies |

The script ends with `Result: 4 attacks blocked, 0 escaped`, and exits non-zero if anything escapes.

## What's in the box

| Area | Implementation |
|---|---|
| App | FastAPI double-entry ledger on PostgreSQL 17. Idempotency keys, row locks, strict integer money. Multi-stage build to distroless `python3-debian13:nonroot` (UID 65532, read-only rootfs) |
| Secrets | gitleaks in pre-commit and CI (full history) with repo-specific rules |
| SAST / deps | Semgrep (OWASP Top 10 + 4 custom rules with tests), Bandit, CodeQL, pip-audit, Dependabot (pip, docker, compose, actions, terraform) with a 7-day cooldown |
| IaC | Terraform for ECR, ECS Fargate, ALB, WAF, private-subnet RDS, KMS, Secrets Manager. Checkov + tfsec. **Conftest**: no public S3, RDS encrypted, no `0.0.0.0/0` on 22. Each policy has pass and fail fixtures |
| Cloud auth | `infra/terraform/bootstrap`: GitHub OIDC provider + role restricted to `repo:<owner>/secure-supply-chain:ref:refs/heads/main`. **Zero access keys** |
| SBOM / CVEs | Syft (SPDX 2.3 + CycloneDX 1.7), Trivy on the image, Grype on the SBOM. Fail on fixable HIGH/CRITICAL. [Expiring, owned allowlist](security/vuln-allowlist.yaml) |
| Signing | Cosign keyless signature + SPDX, CycloneDX and SLSA v1 provenance attestations. Verified in the release job and in the deploy job |
| Admission | kind + Kyverno 1.20 `ImageValidatingPolicy` (signer identity + provenance) and Pod Security baseline (PSA + Kyverno) |
| DAST | OWASP ZAP baseline rules over the OpenAPI spec, authenticated, SARIF |
| CI hygiene | Every action SHA-pinned (enforced), `permissions: {}` + per-job least privilege, harden-runner, actionlint, zizmor, OpenSSF Scorecard |

## Trade-offs

- **SLSA Build L2, not L3.** Provenance is generated and signed with cosign
  inside the release job. The isolated `slsa-github-generator` reaches L3, but
  it can only be referenced by tag, which breaks the "pin every action by SHA"
  rule. See [ADR 0003](docs/adr/0003-signing-and-provenance.md).
- **Fail-closed admission.** If Sigstore is unreachable, Kyverno denies pods
  instead of admitting unverified ones. Availability is traded for integrity
  ([ADR 0002](docs/adr/0002-admission-control-with-kyverno.md)).
- **Gating only on *fixable* HIGH/CRITICAL.** Unfixable CVEs are reported to
  code scanning but don't block. Exceptions expire, at most 90 days out
  ([ADR 0006](docs/adr/0006-vulnerability-gate.md)).
- **NAT egress instead of VPC endpoints.** The app security group allows
  `0.0.0.0/0:443` egress through the NAT. Interface endpoints would remove it,
  at about 2× the NAT cost (threat model I-4).
- **Kyverno, not Sigstore policy-controller or Gatekeeper.** One controller
  handles both signature verification and Pod Security, and it has offline
  tests. In exchange, Kyverno 1.20's new CEL policy CRDs are newer and less
  battle-tested.
- **tfsec is in maintenance mode.** It is kept because it was asked for.
  Checkov plus Conftest carry the weight
  ([ADR 0005](docs/adr/0005-iac-scanners.md)).
- **Offline Terraform plan for the policy gate.** The plan runs with dummy
  credentials and `skip_*` flags, so data sources that call AWS are replaced by
  variables. This keeps CI free and fast. A real `terraform plan` against an
  account is still gated by the same policies (`make aws-apply`).
- **One shared API key.** It is fine for a reference service. Real tenants
  need per-client identity (OAuth2 or mTLS).

## Docs

- [Threat model (STRIDE)](docs/threat-model.md)
- [Security controls → risk mitigated](docs/security-controls.md)
- [AWS cost estimate](docs/aws-cost.md)
- ADRs:
  - [0001 No long-lived credentials](docs/adr/0001-no-long-lived-credentials.md)
  - [0002 Kyverno admission](docs/adr/0002-admission-control-with-kyverno.md)
  - [0003 Signing & provenance](docs/adr/0003-signing-and-provenance.md)
  - [0004 Pin everything](docs/adr/0004-pin-everything.md)
  - [0005 IaC scanners](docs/adr/0005-iac-scanners.md)
  - [0006 Vulnerability gate](docs/adr/0006-vulnerability-gate.md)
- [PLAN.md](PLAN.md): the phased build plan this repo was executed from.

## Optional: deploy to AWS

1. With admin credentials, once: `make aws-bootstrap`. This uses
   `infra/terraform/bootstrap/terraform.tfvars`, created from the example.
   It creates the OIDC provider and the deploy role.
2. `make aws-apply`. This is gated by `make policy-check`.
3. Set these repository **variables** (not secrets) from the Terraform outputs:
   - `AWS_DEPLOY_ROLE_ARN`
   - `AWS_REGION`
   - `ECR_REPOSITORY_URL`
   - `ECS_CLUSTER`
   - `ECS_SERVICE`

   The next release then verifies the signed digest and rolls ECS onto it.
4. `AUTO_APPROVE=1 make destroy` removes everything.

## License

[MIT](LICENSE)
