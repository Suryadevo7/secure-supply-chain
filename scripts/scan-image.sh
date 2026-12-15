#!/usr/bin/env bash
# SBOM + vulnerability gate for a container image.
#   1. Syft  -> SPDX 2.3 JSON + CycloneDX 1.7 JSON SBOMs
#   2. Trivy -> scans the image
#   3. Grype -> scans the CycloneDX SBOM (proves the SBOM is complete enough to act on)
# Both fail on HIGH/CRITICAL with an available fix, minus the reviewed allowlist.
#
# Usage: scripts/scan-image.sh <image-ref>
set -euo pipefail
IMAGE="${1:?usage: scan-image.sh <image>}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${ROOT}/out"; mkdir -p "${OUT}"
# Use the local Docker daemon when the image only exists there.
SRC="${IMAGE}"; docker image inspect "${IMAGE}" >/dev/null 2>&1 && SRC="docker:${IMAGE}"

python3 "${ROOT}/scripts/vuln_allowlist.py" "${ROOT}/security/vuln-allowlist.yaml" --out "${OUT}"

echo "== syft: SBOMs"
syft scan "${SRC}" -q \
  -o "spdx-json=${OUT}/sbom.spdx.json" \
  -o "cyclonedx-json=${OUT}/sbom.cdx.json"
python3 - "${OUT}" <<'PY'
import json, sys
spdx = json.load(open(f"{sys.argv[1]}/sbom.spdx.json"))
cdx = json.load(open(f"{sys.argv[1]}/sbom.cdx.json"))
print(f"   SPDX {spdx['spdxVersion']}: {len(spdx['packages'])} packages | "
      f"CycloneDX {cdx['specVersion']}: {sum(c.get('type') != 'file' for c in cdx['components'])} package components")
PY

status=0
echo "== trivy: image (HIGH/CRITICAL, fixable)"
trivy image --quiet --scanners vuln --severity HIGH,CRITICAL \
  --format sarif --output "${OUT}/trivy.sarif" "${IMAGE}"
trivy image --quiet --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed \
  --ignorefile "${OUT}/trivyignore.yaml" --exit-code 1 "${IMAGE}" || status=1

echo "== grype: SBOM (HIGH/CRITICAL, fixable)"
if grype db status >/dev/null 2>&1 || grype db update >/dev/null 2>&1; then
  grype "sbom:${OUT}/sbom.cdx.json" -q -c "${OUT}/grype.yaml" -o "sarif=${OUT}/grype.sarif" >/dev/null || true
  grype "sbom:${OUT}/sbom.cdx.json" -q -c "${OUT}/grype.yaml" --only-fixed --fail-on high -o table || status=1
elif [ -n "${CI:-}" ]; then
  echo "grype vulnerability DB unavailable in CI" >&2; status=1
else
  echo "   SKIPPED locally: grype DB unreachable from this network (CI enforces it)" >&2
fi

[ "${status}" -eq 0 ] && echo "image gate: PASS" || echo "image gate: FAIL" >&2
exit "${status}"
