# ADR 0005: Checkov + tfsec for breadth, Conftest for non-negotiable rules

- Status: accepted
- Date: 2026-12-05

## Context

Generic IaC scanners have hundreds of rules. Their findings are often accepted
with inline skips, and they are tuned per tool. Some rules, though, must
**never** be skipped by a developer adding a comment.

## Decision

- **Breadth.** Checkov and tfsec scan `infra/terraform` on every PR. Each skip
  is inline, next to the resource, and carries a written justification.
  - Example: ALB access-log bucket *access logging* is skipped, because logging
    the log bucket would recurse.
  - The NAT-egress rule is a documented trade-off (threat model I-4).
- **Hard gates.** Three Conftest (OPA/Rego v1) policies run against the JSON of
  a **real `terraform plan`**, not the HCL. That way, values computed from
  variables, modules and defaults are evaluated as they will be applied.
  - `S3-001..004`: no public canned ACL, all four public-access-block flags
    true, every bucket covered by a public-access-block, no `Principal: "*"`
    bucket policy without a `Condition`.
  - `RDS-001/002`: `storage_encrypted = true` on primaries (replicas inherit
    encryption) and `publicly_accessible = false`.
  - `NET-001`: no `0.0.0.0/0` or `::/0` ingress on port 22, across inline
    rules, `aws_security_group_rule` and `aws_vpc_security_group_ingress_rule`.
- **No inline exceptions for policies.** There is no inline exception mechanism
  for the policies. Changing one requires a reviewed change to `policy/`.
- **Testing.** Every policy has Rego unit tests plus pass and fail plan
  fixtures.
- **tfsec workaround.** tfsec cannot parse Terraform 1.10+ `ephemeral` blocks,
  so `scripts/tfsec.sh` scans a sanitised copy with those blocks removed.
- **Offline plans.** The plan used by `make policy-check` is generated offline:
  dummy credentials, `skip_*` provider flags and no refresh.

## Consequences

- tfsec is in maintenance mode (its checks live on in Trivy). We keep it because
  the brief asks for it. Trivy already runs here for images.
- Running the hard gate on the plan found a real bug during development. Plan
  JSON renders unset attributes as `null`, and `not null` is false in Rego, so
  `RDS-001` silently passed. `is_replica()` now handles it, with regression
  fixtures.
