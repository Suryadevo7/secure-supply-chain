#!/usr/bin/env bash
# Walk through the API like a client would (reads the local .env API key).
set -euo pipefail
BASE_URL="${BASE_URL:-http://127.0.0.1:8080}"
set -a
# shellcheck disable=SC1091
. ./.env
set +a
AUTH=(-H "Authorization: Bearer ${LEDGER_API_KEY}" -H "Content-Type: application/json")
j() { python3 -c "import json,sys; print(json.load(sys.stdin)$1)"; }

echo "GET  /healthz                -> $(curl -fsS "${BASE_URL}/healthz")"
echo "POST /v1/accounts (no key)   -> HTTP $(curl -s -o /dev/null -w '%{http_code}' -X POST "${BASE_URL}/v1/accounts")"
alice=$(curl -fsS "${AUTH[@]}" -d '{"name":"alice","currency":"EUR"}' "${BASE_URL}/v1/accounts" | j "['id']")
bob=$(curl -fsS "${AUTH[@]}" -d '{"name":"bob","currency":"EUR"}' "${BASE_URL}/v1/accounts" | j "['id']")
echo "created accounts alice=${alice:0:8}... bob=${bob:0:8}..."
curl -fsS "${AUTH[@]}" -H "Idempotency-Key: dep-$(date +%s%N)" \
  -d "{\"account_id\":\"${alice}\",\"amount_minor\":10000}" "${BASE_URL}/v1/deposits" >/dev/null
KEY="tx-$(date +%s%N)"
body="{\"from_account_id\":\"${alice}\",\"to_account_id\":\"${bob}\",\"amount_minor\":2500,\"currency\":\"EUR\"}"
code() { curl -s -o /dev/null -w '%{http_code}' "${AUTH[@]}" -H "Idempotency-Key: ${KEY}" -d "${body}" "${BASE_URL}/v1/transfers"; }
echo "POST /v1/transfers           -> HTTP $(code)"
echo "POST /v1/transfers (replay)  -> HTTP $(code) (idempotent: booked once)"
bal() { curl -fsS "${AUTH[@]}" "${BASE_URL}/v1/accounts/$1" | j "['balance_minor']"; }
echo "balances (minor units): alice=$(bal "${alice}") bob=$(bal "${bob}")"
echo "security headers:"
curl -fsS -D - -o /dev/null "${BASE_URL}/healthz" | grep -iE "content-security|x-frame|strict-transport|x-content-type" | sed 's/^/  /'
