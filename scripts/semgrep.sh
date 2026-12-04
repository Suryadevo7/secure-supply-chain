#!/usr/bin/env bash
# Run Semgrep: OWASP Top 10 + Python registry rulesets plus repo rules.
# Falls back to a pinned checkout of semgrep/semgrep-rules when the registry
# (semgrep.dev) is unreachable, e.g. in air-gapped or proxied networks.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${ROOT}/out"; mkdir -p "${OUT}"
RULES_SHA="a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
CACHE="${ROOT}/.cache/semgrep-rules"

configs=(--config "${ROOT}/security/semgrep/ledger.yml")
if curl -fsS -o /dev/null --max-time 10 https://semgrep.dev/c/p/owasp-top-ten 2>/dev/null; then
  configs+=(--config p/owasp-top-ten --config p/python)
else
  echo "semgrep.dev unreachable: using pinned semgrep-rules@${RULES_SHA:0:12} (python/)" >&2
  if [ ! -d "${CACHE}/.git" ] || [ "$(git -C "${CACHE}" rev-parse HEAD)" != "${RULES_SHA}" ]; then
    rm -rf "${CACHE}"
    git init -q "${CACHE}"
    git -C "${CACHE}" remote add origin https://github.com/semgrep/semgrep-rules
    git -C "${CACHE}" sparse-checkout set python
    git -C "${CACHE}" fetch -q --depth 1 origin "${RULES_SHA}"
    git -C "${CACHE}" checkout -q FETCH_HEAD
  fi
  configs+=(--config "${CACHE}/python")
fi

exec semgrep scan --metrics=off --error --oss-only \
  "${configs[@]}" \
  --exclude security/semgrep --exclude 'app/tests' \
  --sarif-output="${OUT}/semgrep.sarif" --text \
  "${ROOT}/app" "${ROOT}/scripts"
