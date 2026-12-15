# ADR 0001: No long-lived credentials (GitHub OIDC to AWS, keyless signing)

- Status: accepted
- Date: 2026-12-05

## Context

Pipelines that deploy to the cloud traditionally store an `AWS_ACCESS_KEY_ID` and
`AWS_SECRET_ACCESS_KEY` as repository secrets, and teams that sign images keep a
private signing key in the same place. Both are bearer credentials. Anyone who
gets them can use them from anywhere until somebody notices and rotates them.
They leak through logs, forks, compromised actions and laptops.

## Decision

1. **Cloud access uses GitHub OIDC.** `infra/terraform/bootstrap` creates the
   `token.actions.githubusercontent.com` identity provider and one role. The
   role's trust policy uses `StringEquals` on two claims:
   - `aud = sts.amazonaws.com`
   - `sub = repo:<owner>/<repo>:ref:refs/heads/main`

   No wildcard is allowed, so pull requests, other branches, forks, tags and
   GitHub environments cannot assume the role.
2. **The role is least-privilege.**
   - It can push to one ECR repository.
   - It can register task definitions and update one ECS service.
   - It can `iam:PassRole` only the two task roles, and only to `ecs-tasks.amazonaws.com`.
3. **Signing is keyless (Sigstore).** cosign gets a short-lived Fulcio certificate
   for the workflow's OIDC identity and records the signature in Rekor. There is
   no private key to store, rotate or leak.
4. The release workflow asks for `id-token: write` only in the jobs that sign or
   deploy. Every workflow sets top-level `permissions: {}`.

## Consequences

- The repository holds zero cloud secrets. `AWS_DEPLOY_ROLE_ARN` is stored as a
  repository *variable*, because a role ARN is not a secret.
- The repository and branch are part of the trust boundary. Renaming the repo
  or the default branch means re-applying the bootstrap stack.
- Using GitHub `environment:` protection would change the `sub` claim to
  `repo:o/r:environment:<name>`. The trust policy would then have to change.
  We use branch protection on `main` instead.
- Rekor entries are public and include the repository and workflow identity.
  That is acceptable for an open-source reference project. A private
  organisation might run its own Sigstore instance.
