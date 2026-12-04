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

echo "--- rego unit tests"
vout="$(conftest verify --no-color -p "${POLICY}" 2>&1)" && vrc=0 || vrc=$?
echo "${vout}" | tail -1
if [ "${vrc}" -ne 0 ] || grep -q "^0 tests" <<<"$(echo "${vout}" | tail -1)"; then echo "${vout}"; fail=1; fi
exit "${fail}"
