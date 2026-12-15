# AWS cost estimate (optional deploy)

Everything in this repo runs for free locally with `make up`, `make demo` and
`make demo-attack`. The AWS stack is optional.

These figures are **approximate eu-west-1 on-demand list prices**. They were
not measured on a bill. Check them with the
[AWS Pricing Calculator](https://calculator.aws/) before you deploy. They
assume the demo `terraform.tfvars.example` (`db_multi_az = false`), one Fargate
task and almost no traffic.

| Resource (from `infra/terraform/aws`) | Sizing | ≈ USD / hour | ≈ USD / 30 days |
|---|---|---:|---:|
| NAT gateway (1) + its public IPv4 | 1 AZ | 0.053 | 38 |
| Application Load Balancer + 2 public IPv4 | ~1 LCU | 0.043 | 31 |
| WAF web ACL + 6 rules | < 1M requests | 0.015 | 11 |
| RDS PostgreSQL `db.t4g.micro`, single-AZ | 20 GB gp3, 7-day backups, PI 7 days | 0.021 | 15 |
| ECS Fargate | 0.25 vCPU / 0.5 GB, x86, 1 task | 0.012 | 9 |
| KMS CMK (1) + Secrets Manager (2 secrets) | | 0.002 | 2 |
| CloudWatch Logs, VPC flow logs, enhanced monitoring, ECR storage, S3 ALB logs | low volume | ~0.005 | ~4 |
| **Total (demo settings)** | | **≈ 0.15** | **≈ 110** |

Notes:

- With the secure defaults (`db_multi_az = true`), RDS roughly doubles, adding
  about $15 a month.
- The biggest fixed costs are the NAT gateway and the ALB. Replacing NAT egress
  with interface VPC endpoints would let the app security group drop
  `0.0.0.0/0:443` egress (threat model I-4). That needs:
  - five endpoints across two AZs: `ecr.api`, `ecr.dkr`, `logs`,
    `secretsmanager`, `kms`;
  - plus an S3 gateway endpoint.

  At about $0.011 per hour per endpoint per AZ, that is roughly $80 a month,
  about twice the NAT. This is the documented trade-off.
- Data transfer, NAT processing ($0.048/GB) and WAF requests ($0.60 per
  million) are extra and depend on traffic.

## Keep it cheap

```bash
cp infra/terraform/aws/terraform.tfvars.example infra/terraform/aws/terraform.tfvars
make aws-apply            # gated by `make policy-check`
# ... try it ...
AUTO_APPROVE=1 make destroy
```

A two-hour demo costs well under $1. `make destroy` destroys the
application stack first and then the bootstrap (OIDC provider and role), and
skips any stack that has no state. Demo tfvars set
`deletion_protection = false` so that destroy succeeds. The default is
`true`.
