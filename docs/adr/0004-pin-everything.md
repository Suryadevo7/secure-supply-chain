# ADR 0004: Pin every third-party input immutably

- Status: accepted
- Date: 2026-12-05

## Context

A supply-chain pipeline that pulls `@v4` tags, `:latest` images or `curl | sh`
installers can be compromised upstream without any change in this repo. The
tj-actions/changed-files incident in 2025 rewrote tags to exfiltrate CI secrets.

## Decision

Each input is pinned as follows:

| Input | Pinned by | Enforced by |
|---|---|---|
| GitHub Actions (workflows *and* composite actions) | 40-hex commit SHA, version in a comment | `scripts/check_pinning.py` (`make lint`, CI), zizmor |
| Dockerfile `FROM`, compose `image:`, ZAP, kind node, registry | `@sha256:` digest | `check_pinning.py` for Dockerfile and compose; review for scripts |
| CLI tools (terraform, cosign, trivy, …) | exact version + SHA-256 from the release's checksum file | `scripts/install-tools.sh` refuses mismatches |
| Kyverno install manifest | SHA-256 of the file | `scripts/kind-up.sh` |
| App Python deps | `--require-hashes` lock (`uv pip compile --generate-hashes`) | pip, pip-audit |
| Terraform providers | `.terraform.lock.hcl` with h1 hashes for 4 platforms | `terraform init -lockfile=readonly` |
| Semgrep rules (offline fallback) | git commit SHA of semgrep-rules | `scripts/semgrep.sh` |

Dependabot bumps actions, Docker images, compose images, pip and Terraform
weekly, with a 7-day cooldown. That gives a bad release time to be noticed and
yanked before we adopt it.

## Consequences

- Updates arrive as reviewable PRs instead of silently.
- CLI tool bumps are manual: edit the version in `install-tools.sh`. Dependabot
  does not track them.
- The CI cache key includes the installer's hash, so a version bump invalidates
  the cache.
