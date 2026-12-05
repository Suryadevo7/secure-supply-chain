#!/usr/bin/env bash
# DAST: OWASP ZAP passive baseline rules against every endpoint in the OpenAPI
# spec (zap-api-scan.py in safe mode, -S = baseline/passive only, no attacks).
# An Authorization header is injected so authenticated routes are exercised.
# Fails on any WARN or FAIL alert not listed in security/zap-rules.tsv.
#
# Requires the stack running with docs enabled: LEDGER_ENABLE_DOCS=true make up
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${ROOT}/out/zap"; mkdir -p "${OUT}"; chmod 777 "${OUT}"
TARGET="${TARGET:-http://127.0.0.1:8080}"
ZAP_IMAGE="ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c" # stable

set -a
# shellcheck disable=SC1091
. "${ROOT}/.env"
set +a
[ -n "${GITHUB_ACTIONS:-}" ] && echo "::add-mask::${LEDGER_API_KEY}"

curl -fsS -o /dev/null "${TARGET}/openapi.json" \
  || { echo "OpenAPI not served: start the stack with LEDGER_ENABLE_DOCS=true" >&2; exit 2; }
cp "${ROOT}/security/zap-rules.tsv" "${OUT}/rules.tsv"

replacer="-config replacer.full_list(0).description=auth \
-config replacer.full_list(0).enabled=true \
-config replacer.full_list(0).matchtype=REQ_HEADER \
-config replacer.full_list(0).matchstr=Authorization \
-config replacer.full_list(0).regex=false \
-config replacer.full_list(0).replacement=Bearer\\ ${LEDGER_API_KEY}"

rc=0
docker run --rm --network host -v "${OUT}:/zap/wrk:rw" "${ZAP_IMAGE}" \
  zap-api-scan.py -t "${TARGET}/openapi.json" -f openapi -S \
  -c rules.tsv -J zap.json -r zap.html -z "${replacer}" || rc=$?

python3 "${ROOT}/scripts/zap_to_sarif.py" "${OUT}/zap.json" "${OUT}/zap.sarif" "${OUT}/rules.tsv"
# zap exit codes: 0 pass, 1 FAIL alerts, 2 WARN alerts, 3 other error
case "${rc}" in
  0) echo "DAST: PASS" ;;
  1 | 2) echo "DAST: alerts raised (see out/zap/zap.html)" >&2; exit 1 ;;
  *) echo "DAST: ZAP error rc=${rc}" >&2; exit "${rc}" ;;
esac
