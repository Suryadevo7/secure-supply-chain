# Only admit images signed (keyless, Sigstore) by THIS repository's release
# workflow running on main, carrying a SLSA v1 provenance attestation from the
# same identity that says it was built from this repo's refs/heads/main.
# __GITHUB_REPOSITORY__ is rendered by scripts/kind-up.sh (owner/repo).
apiVersion: policies.kyverno.io/v1beta1
kind: ImageValidatingPolicy
metadata:
  name: verify-image-signatures
  annotations:
    policies.kyverno.io/title: Signed images from the release workflow only
    policies.kyverno.io/severity: critical
spec:
  validationActions: [Deny]
  failurePolicy: Fail
  webhookConfiguration:
    timeoutSeconds: 30
  evaluation:
    background:
      enabled: false
  matchConstraints:
    namespaceSelector:
      matchLabels:
        ssc.dev/enforce: "true"
    resourceRules:
      - apiGroups: [""]
        apiVersions: [v1]
        operations: [CREATE, UPDATE]
        resources: [pods]
  # Every image in an enforced namespace is in scope: there is no unsigned escape hatch.
  matchImageReferences:
    - glob: "*"
  attestors:
    - name: release
      cosign:
        keyless:
          identities:
            - subject: "https://github.com/__GITHUB_REPOSITORY__/.github/workflows/release.yml@refs/heads/main"
              issuer: "https://token.actions.githubusercontent.com"
        ctlog:
          url: https://rekor.sigstore.dev
  attestations:
    - name: provenance
      intoto:
        type: https://slsa.dev/provenance/v1
  validations:
    - message: "image is not signed by __GITHUB_REPOSITORY__ release workflow on main"
      expression: >-
        images.containers.map(image, verifyImageSignatures(image, [attestors.release])).all(n, n > 0)
    - message: "image has no SLSA v1 provenance attestation signed by the release workflow"
      expression: >-
        images.containers.map(image,
          verifyAttestationSignatures(image, attestations.provenance, [attestors.release])).all(n, n > 0)
    - message: "provenance does not show a build of this repository's main branch"
      expression: >-
        images.containers.map(image, extractPayload(image, attestations.provenance))
          .all(p,
            p.predicate.buildDefinition.externalParameters.workflow.ref == 'refs/heads/main' &&
            p.predicate.buildDefinition.externalParameters.workflow.repository == 'https://github.com/__GITHUB_REPOSITORY__')
