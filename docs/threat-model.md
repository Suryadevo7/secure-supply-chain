# Threat model (STRIDE)

## Scope

This covers the path from a developer's commit to a running `payments-ledger`
container, plus the AWS runtime defined in `infra/terraform/aws`.

**Assets**
- the ledger data (balances, transfers);
- the API key;
- the database credentials;
- the AWS account;
- the integrity of the published image and of the signer identity.

**Trust boundaries**
1. Developer workstation → GitHub (commit and pull request).
2. GitHub Actions runner → registries (PyPI, Docker Hub, GHCR, GitHub releases).
3. Release workflow → Sigstore (Fulcio and Rekor) and GHCR.
4. Release workflow → AWS (OIDC `AssumeRoleWithWebIdentity`).
5. Registry → Kubernetes admission (Kyverno) or ECS.
6. Internet → ALB and WAF → ECS task → RDS in private subnets.

```mermaid
flowchart LR
  dev[Developer] -->|"TB1: push/PR"| gh[GitHub repo]
  gh -->|"TB2: deps, base images, actions"| ci[CI runner]
  ci -->|"TB3: OIDC → Fulcio cert, Rekor"| sig[Sigstore]
  ci -->|push by digest| reg[GHCR]
  ci -->|"TB4: OIDC → STS"| aws[AWS IAM role]
  reg -->|"TB5: verify signature + provenance"| k8s[Kyverno / deploy gate]
  user[Internet] -->|"TB6: HTTPS"| waf[WAF + ALB] --> ecs[ECS Fargate] --> rds[(RDS, private)]
```

## STRIDE table

Status key: ✅ mitigated and tested here · 🟡 partially mitigated, or mitigated but not tested · ⚠️ accepted residual risk.

| ID | STRIDE | Threat | Mitigation in this repo | Status |
|---|---|---|---|---|
| S-1 | Spoofing | Attacker pushes their own image to the registry and gets it run | Kyverno `ImageValidatingPolicy` admits only images keyless-signed by `release.yml@refs/heads/main` of this repo. The deploy gate re-runs `cosign verify`. | ✅ `demo-attack` A1 |
| S-2 | Spoofing | Attacker signs with their own key and forges "built on main" provenance | The trusted identity is a Fulcio certificate subject plus OIDC issuer, not "any valid signature". Provenance must be signed by the same identity. | ✅ `demo-attack` A2 |
| S-3 | Spoofing | Fork, pull request or another branch assumes the AWS deploy role | Trust policy uses `StringEquals` on `sub = repo:<owner>/<repo>:ref:refs/heads/main` and on `aud`. No wildcards. | 🟡 Reviewed in Terraform, not exercised against AWS here |
| S-4 | Spoofing | API caller without a key moves money | Bearer API key compared with `hmac.compare_digest`. Every `/v1` route requires it. | ✅ unit tests |
| T-1 | Tampering | Compromised upstream action or tag rewrite (tj-actions class) | Every action is pinned to a 40-hex SHA. `check_pinning.py` and zizmor run in CI. Dependabot has a 7-day cooldown. | ✅ CI check |
| T-2 | Tampering | Malicious or typosquatted Python dependency | Hash-locked `requirements.txt` with `--require-hashes`, pip-audit, Dependabot. | 🟡 Catches known CVEs, not novel malware |
| T-3 | Tampering | Base image swapped under a tag | Every `FROM` and compose image is pinned by digest and enforced by `check_pinning.py`. | ✅ |
| T-4 | Tampering | Insecure infrastructure change merged (public S3, unencrypted RDS, SSH open to the world) | Conftest policies run on the real plan JSON and fail CI. Checkov and tfsec cover breadth. | ✅ `demo-attack` T1, fixtures |
| T-5 | Tampering | Image changed between verification and deploy | Deploy works by digest only. `deploy-ecs.sh` checks that the copied ECR digest equals the verified digest. | 🟡 Logic reviewed; AWS path not run here |
| T-6 | Tampering | Double-spend through concurrent or replayed transfer requests | Row locks (`SELECT … FOR UPDATE`) in a fixed order and an overdraft check inside the transaction. A DB `CHECK` requires positive amounts. Idempotency keys are bound to a request hash, and a unique constraint resolves races. | ✅ integration concurrency tests |
| R-1 | Repudiation | "Who built and shipped this image?" | Rekor transparency-log entry, SLSA v1 provenance (commit, workflow, run ID), signed SBOMs. | ✅ |
| R-2 | Repudiation | Money movement without an audit trail | Double-entry ledger: transfers are immutable rows and there is no update or delete API. | ✅ unit tests |
| I-1 | Info disclosure | Secret committed to git | gitleaks in pre-commit and in CI over full history, with custom rules for the ledger key format. | ✅ 6 detection cases |
| I-2 | Info disclosure | Database or API credentials leak from IaC or state | RDS-managed master password (Secrets Manager). API key is `ephemeral` + `secret_string_wo`, so it never lands in Terraform state. | ✅ Checkov |
| I-3 | Info disclosure | Data at rest readable from snapshots or logs | One KMS CMK (with rotation) for RDS, Performance Insights, Secrets Manager, CloudWatch Logs and ECR. RDS-001 policy. | ✅ |
| I-4 | Info disclosure | Compromised task exfiltrates data over HTTPS egress | The app security group allows egress only to the DB SG on 5432 and to 443. HTTPS egress goes through the NAT to `0.0.0.0/0`, because ECR, Logs and Secrets Manager are reached through the NAT. | ⚠️ Accepted for cost. VPC endpoints would allow a CIDR-only rule at about 2× NAT cost; see [aws-cost.md](aws-cost.md). |
| I-5 | Info disclosure | Error pages or headers reveal stack details | No `Server` header, security-headers middleware, no debug mode (unhandled errors return a bare 500 without a traceback), OpenAPI docs off by default. | ✅ ZAP baseline |
| D-1 | Denial of service | Request floods or bad bots | WAF rate limit per IP plus AWS managed rule groups (Common, KnownBadInputs, SQLi, IP reputation, anonymous IPs). | 🟡 Configured, not load-tested |
| D-2 | Denial of service | Sigstore outage blocks deploys | Admission is fail-closed by design; a deploy waits rather than running unverified code. | ⚠️ Accepted (ADR 0002) |
| E-1 | Elevation | Container breakout or privileged pod | Distroless image without a shell, UID 65532, read-only root filesystem. Pod Security baseline is enforced by PSA and by Kyverno. | ✅ `demo-attack` A3, 6 Kyverno tests |
| E-2 | Elevation | CI token abuse by a compromised step | Top-level `permissions: {}`, per-job least privilege, `persist-credentials: false`, harden-runner audit. `id-token: write` is granted only where signing or deploying happens. | ✅ actionlint, zizmor |
| E-3 | Elevation | Deploy role used beyond deployment | ECR push to one repository, ECS update of one service, `iam:PassRole` for 2 roles to `ecs-tasks` only. | 🟡 Reviewed, not exercised against AWS here |

## Residual risks and out of scope

- **SLSA level.** Provenance is SLSA Build L2, not L3. See ADR 0003.
- **No network policies in the kind lab.** The lab demonstrates admission, not
  in-cluster segmentation.
- **Single shared API key.** There is no per-client identity or authorisation.
  A real system would use OAuth2 or mTLS with per-tenant scopes.
- **Account-level controls are out of scope.** The AWS account baseline
  (CloudTrail, GuardDuty, SCPs) is assumed to be provided by the landing zone.
