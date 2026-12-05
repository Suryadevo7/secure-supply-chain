#!/usr/bin/env bash
# Policy tests: every pass fixture must pass, every fail fixture must be denied
# with exactly the expected set of violations. Then run the Rego unit tests.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
POLICY="${ROOT}/policy/terraform"
FIX="${ROOT}/policy/fixtures"
command -v conftest >/dev/null || { echo "conftest not on PATH (run make tools)" >&2; exit 2; }
fail=0

for dir in "${FIX}"/*/; do
  name="$(basename "${dir}")"
  if conftest test --no-color --all-namespaces -p "${POLICY}" "${dir}pass.json" >/dev/null; then
    echo "ok   ${name}/pass.json  allowed"
  else
    echo "FAIL ${name}/pass.json  was denied:"; conftest test --no-color --all-namespaces -p "${POLICY}" "${dir}pass.json" || true
    fail=1
  fi

  out="$(conftest test --no-color --all-namespaces -p "${POLICY}" "${dir}fail.json" 2>&1)" && rc=0 || rc=$?
  got="$(grep -c '^FAIL' <<<"${out}" || true)"
  want="$(grep -c . "${dir}expected-denials.txt")"
  missing=0
  while IFS= read -r frag; do
    grep -qF -- "${frag}" <<<"${out}" || { echo "     missing denial: ${frag}"; missing=1; }
  done < "${dir}expected-denials.txt"
  if [ "${rc}" -ne 0 ] && [ "${missing}" -eq 0 ] && [ "${got}" -eq "${want}" ]; then
    echo "ok   ${name}/fail.json  denied (${got} violations)"
  else
    echo "FAIL ${name}/fail.json  rc=${rc} violations=${got} expected=${want}"; echo "${out}"
    fail=1
  fi
done

echo "--- provenance: generator output must satisfy the deploy policy"
TMP="$(mktemp -d)"; trap 'rm -rf "${TMP}"' EXIT
DIGEST="$(printf 'e%.0s' {1..64})"
GITHUB_SERVER_URL=https://github.com GITHUB_REPOSITORY=acme/secure-supply-chain \
GITHUB_WORKFLOW_REF=acme/secure-supply-chain/.github/workflows/release.yml@refs/heads/main \
GITHUB_REF=refs/heads/main GITHUB_SHA="$(printf 'a%.0s' {1..40})" GITHUB_RUN_ID=1 GITHUB_RUN_ATTEMPT=1 \
GITHUB_EVENT_NAME=push python3 "${ROOT}/scripts/slsa_provenance.py" --dockerfile "${ROOT}/app/Dockerfile" -o "${TMP}/pred.json"
python3 - "${TMP}" "${DIGEST}" <<'PY'
import json, sys
d, digest = sys.argv[1], sys.argv[2]
stmt = {"_type": "https://in-toto.io/Statement/v1", "predicateType": "https://slsa.dev/provenance/v1",
        "subject": [{"name": "ghcr.io/acme/payments-ledger", "digest": {"sha256": digest}}],
        "predicate": json.load(open(f"{d}/pred.json"))}
json.dump(stmt, open(f"{d}/stmt.json", "w"))
for name, repo in (("ok", "acme"), ("fork", "evil")):
    json.dump({"expected": {"repository": f"https://github.com/{repo}/secure-supply-chain",
               "workflow_path": ".github/workflows/release.yml", "ref": "refs/heads/main", "digest": digest}},
              open(f"{d}/expected-{name}.json", "w"))
PY
if conftest test --no-color --namespace attestation.slsa -p "${ROOT}/policy/attestations" \
     --data "${TMP}/expected-ok.json" "${TMP}/stmt.json" >/dev/null; then
  echo "ok   provenance from this repo: allowed"
else echo "FAIL provenance from this repo was denied"; fail=1; fi
if conftest test --no-color --namespace attestation.slsa -p "${ROOT}/policy/attestations" \
     --data "${TMP}/expected-fork.json" "${TMP}/stmt.json" >/dev/null; then
  echo "FAIL provenance checked against another repo was allowed"; fail=1
else echo "ok   provenance checked against another repo: denied"; fi

echo "--- rego unit tests"
vout="$(conftest verify --no-color -p "${POLICY}" -p "${ROOT}/policy/attestations" 2>&1)" && vrc=0 || vrc=$?
echo "${vout}" | tail -1
if [ "${vrc}" -ne 0 ] || grep -q "^0 tests" <<<"$(echo "${vout}" | tail -1)"; then echo "${vout}"; fail=1; fi
exit "${fail}"
