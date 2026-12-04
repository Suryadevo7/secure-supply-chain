#!/usr/bin/env bash
# Prove the secret scanner works: planted secrets MUST be caught, clean files MUST pass.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TMP="$(mktemp -d)"; trap 'rm -rf "${TMP}"' EXIT
CFG="${ROOT}/.gitleaks.toml"
fail=0
command -v gitleaks >/dev/null || { echo "gitleaks not on PATH (run make tools)" >&2; exit 2; }

expect() { # expect <caught|clean> <name> <content>
  local want="$1" name="$2"
  mkdir -p "${TMP}/${name}"
  printf '%s\n' "$3" > "${TMP}/${name}/file.txt"
  # --exit-code 3 distinguishes "leak found" from tool errors (which abort).
  local rc=0
  gitleaks dir --no-banner --log-level error --exit-code 3 -c "${CFG}" "${TMP}/${name}" >/dev/null || rc=$?
  case "${rc}" in
    0) got=clean ;;
    3) got=caught ;;
    *) echo "gitleaks error (rc=${rc})" >&2; exit 2 ;;
  esac
  if [ "${got}" = "${want}" ]; then echo "ok   ${name}: ${got}"; else echo "FAIL ${name}: want ${want}, got ${got}"; fail=1; fi
}

# Fake credentials are assembled at runtime so this file itself stays clean.
AKID="AKIA$(printf 'Q%.0s' {1..4})7EXAMPLEZ2Y4"
GHP="ghp_$(printf 'a1B2c3D4e5%.0s' {1..3})x9Y8z7"
expect caught aws-access-key   "aws_access_key_id = ${AKID}"
expect caught github-pat       "token: ${GHP}"
expect caught ledger-api-key   "LEDGER_API_KEY=$(printf 'k%.0s' {1..8})Zq81vL0pX3nM"
PW="Sup3r$(printf S3cret)Pw"
expect caught postgres-url     "DATABASE_URL=postgresql+psycopg://ledger:${PW}@db:5432/ledger"
# shellcheck disable=SC2016  # literal ${VAR} reference is the point of this case
expect clean  env-reference    'DATABASE_URL: postgresql+psycopg://ledger:${POSTGRES_PASSWORD}@db:5432/ledger'
expect clean  fstring-template 'url = f"postgresql+psycopg://{user}:{password}@{host}:5432/db"'
expect clean  plain-code       'def transfer(amount_minor: int) -> None: ...'

exit "${fail}"
