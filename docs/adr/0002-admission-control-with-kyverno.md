# ADR 0002: Admission control with Kyverno CEL policies on kind

- Status: accepted
- Date: 2026-12-05

## Context

Signing an image is pointless if the runtime will run anything it is given. We
want the cluster to make the final check. That check has to be reproducible
for free on a laptop and in CI, not only on a managed cluster.

Options considered:

| Option | Verdict |
|---|---|
| Sigstore policy-controller | Signature verification only; Pod Security would need a second tool. |
| OPA Gatekeeper + external data provider | Image verification needs an extra provider service. |
| Kyverno 1.20 | One controller covers image signature and attestation checks (`ImageValidatingPolicy`) and CEL validation (`ValidatingPolicy`). Offline unit testing comes from `kyverno test`. |

## Decision

- **Image verification policy.** Kyverno's `ImageValidatingPolicy` with
  `verifyImageSignatures` and `verifyAttestationSignatures` checks the
  following on every Pod in namespaces labelled `ssc.dev/enforce=true`:
  - a keyless signature from exactly
    `https://github.com/<repo>/.github/workflows/release.yml@refs/heads/main`;
  - a SLSA v1 provenance attestation signed by that same identity;
  - a provenance payload whose `workflow.repository` and `workflow.ref` are this
    repository and `refs/heads/main`.

  The SBOM attestations are checked by the deploy gate (`verify-image.sh`), not
  at admission.
- **Pod Security.** Pod Security *baseline* is enforced twice:
  - by the built-in Pod Security Admission label on the namespace;
  - by a Kyverno `ValidatingPolicy`.

  The Kyverno copy is unit-tested (6 cases) and reports through PolicyReports.
- **Failure policy.** `failurePolicy: Fail` is used everywhere. If Sigstore
  (TUF root, Rekor) is unreachable, Pods are **denied**, not admitted.
- **Lab cluster.** The lab runs on kind:
  - the node image is pinned by digest;
  - Kyverno's install manifest is checksum-verified;
  - images go to a local registry;
  - compatibility shims are applied only when the host needs them (cgroup v1,
    restricted `oom_score_adj`).

## Consequences

- Kyverno 1.20 removed the legacy `ClusterPolicy` `verifyImages` rule, so
  these policies use the newer `policies.kyverno.io/v1beta1` CRDs.
- Because the policy fails closed, a Sigstore outage blocks deploys. We accept
  this: the alternative is silently running unverified code.
- `make demo-attack` exercises three admission attacks (A1–A3) and one
  Terraform attack (T1). It exits non-zero if any of them is admitted.
