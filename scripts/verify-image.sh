#!/usr/bin/env bash
# Deploy gate: refuse any image that was not signed by THIS repo's release
# workflow on main, or that lacks SBOM / SLSA provenance attestations.
#
# Usage: scripts/verify-image.sh <registry/repo@sha256:digest> <owner/repo>
# Env:   WORKFLOW (default .github/workflows/release.yml), REF (default refs/heads/main)
set -euo pipefail
IMAGE="${1:?usage: verify-image.sh <image@sha256:...> <owner/repo>}"
REPO="${2:?usage: verify-image.sh <image@sha256:...> <owner/repo>}"
WORKFLOW="${WORKFLOW:-.github/workflows/release.yml}"
REF="${REF:-refs/heads/main}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${ROOT}/out/verify"; mkdir -p "${OUT}"

case "${IMAGE}" in
  *@sha256:*) DIGEST="${IMAGE##*@sha256:}" ;;
  *) echo "refusing to verify a mutable tag; pass image@sha256:<digest>" >&2; exit 1 ;;
esac

IDENTITY="https://github.com/${REPO}/${WORKFLOW}@${REF}"
ISSUER="https://token.actions.githubusercontent.com"
ID_FLAGS=(--certificate-identity "${IDENTITY}" --certificate-oidc-issuer "${ISSUER}")

echo "== signature: ${IDENTITY}"
cosign verify "${ID_FLAGS[@]}" "${IMAGE}" > "${OUT}/signature.json"

for type in spdxjson cyclonedx slsaprovenance1; do
  echo "== attestation: ${type}"
  cosign verify-attestation "${ID_FLAGS[@]}" --type "${type}" "${IMAGE}" > "${OUT}/${type}.jsonl"
done

# Decode the verified provenance statement and check WHAT it claims.
python3 - "${OUT}/slsaprovenance1.jsonl" "${OUT}/provenance.statement.json" <<'PY'
import base64, json, sys
for line in open(sys.argv[1]):
    line = line.strip()
    if not line:
        continue
    env = json.loads(line)
    env = env.get("dsseEnvelope", env)
    stmt = json.loads(base64.b64decode(env["payload"]))
    if stmt.get("predicateType") == "https://slsa.dev/provenance/v1":
        json.dump(stmt, open(sys.argv[2], "w"), indent=2)
        break
else:
    sys.exit("no SLSA v1 provenance statement found")
PY
cat > "${OUT}/expected.json" <<EOT
{"expected": {"repository": "https://github.com/${REPO}", "workflow_path": "${WORKFLOW}", "ref": "${REF}", "digest": "${DIGEST}"}}
EOT
echo "== provenance policy"
conftest test --no-color --namespace attestation.slsa -p "${ROOT}/policy/attestations" \
  --data "${OUT}/expected.json" "${OUT}/provenance.statement.json"
echo "verified: ${IMAGE}"
