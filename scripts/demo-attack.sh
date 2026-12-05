#!/usr/bin/env bash
# Red-team the pipeline's gates. Each attack MUST be blocked; if any attack
# succeeds this script exits non-zero (so CI fails loudly).
#
#   A1  deploy an UNSIGNED image                         -> Kyverno denies
#   A2  deploy an image signed with an ATTACKER's key,
#       with forged "built on main" provenance            -> Kyverno denies
#   A3  deploy a PRIVILEGED pod                           -> Pod Security baseline denies
#   T1  apply a misconfigured Terraform plan
#       (public S3, unencrypted RDS, SSH from 0.0.0.0/0)  -> Conftest denies (3 policies)
#
# Requires: scripts/kind-up.sh has run (make demo-attack does this).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${ROOT}/out/attack"; mkdir -p "${OUT}"
IMAGE="${IMAGE:-payments-ledger:local}"
NS=ledger
REG_PUSH=localhost:5001
REG_PULL=kind-registry:5000
blocked=0 escaped=0
for t in docker kubectl cosign conftest terraform; do
  command -v "$t" >/dev/null || { echo "$t missing (run make tools)" >&2; exit 2; }
done
kubectl get imagevalidatingpolicy verify-image-signatures >/dev/null 2>&1 \
  || { echo "lab not running: run scripts/kind-up.sh (make demo-attack does this)" >&2; exit 2; }

bold() { printf '\n\033[1m%s\033[0m\n' "$*"; }
pass() { printf '  \033[32mBLOCKED\033[0m  %s\n' "$*"; blocked=$((blocked + 1)); }
fail() { printf '  \033[31mESCAPED\033[0m  %s\n' "$*"; escaped=$((escaped + 1)); }

indent() { while IFS= read -r l; do printf '           %s\n' "${l:0:200}"; done; }

digest_of() { docker buildx imagetools inspect "$1" | awk '/^Digest:/{print $2}'; }

# try_pod <name> <image> [extra kubectl run args...] ; prints the API server's answer
try_pod() {
  local name="$1" image="$2"; shift 2
  kubectl -n "${NS}" delete pod "${name}" --ignore-not-found --wait=false >/dev/null 2>&1
  kubectl -n "${NS}" run "${name}" --image="${image}" --restart=Never "$@" 2>&1 | grep -v '^Warning:' || true
}

expect_denied() { # expect_denied <label> <must-contain> <output>
  # "denied the request" = Kyverno webhook; "is forbidden" = built-in Pod Security Admission.
  if grep -qE "denied the request|is forbidden" <<<"$3" && grep -q -- "$2" <<<"$3"; then
    pass "$1"
    head -3 <<<"$3" | indent
  else
    fail "$1"; indent <<<"$3"
  fi
}

# ------------------------------------------------------------------ A1
bold "A1  Unsigned image (e.g. pushed straight from a laptop or a compromised runner)"
docker tag "${IMAGE}" "${REG_PUSH}/payments-ledger:unsigned"
docker push -q "${REG_PUSH}/payments-ledger:unsigned" >/dev/null
D1="$(digest_of "${REG_PUSH}/payments-ledger:unsigned")"
out="$(try_pod a1-unsigned "${REG_PULL}/payments-ledger@${D1}")"
echo "${out}" > "${OUT}/a1.txt"
expect_denied "unsigned image ${D1:0:19}... rejected by verify-image-signatures" "verify-image-signatures" "${out}"

# ------------------------------------------------------------------ A2
bold "A2  Attacker-signed image with forged provenance (valid cosign signature, wrong identity)"
KEYDIR="$(mktemp -d)"; trap 'rm -rf "${KEYDIR}"' EXIT
( cd "${KEYDIR}" && COSIGN_PASSWORD="" cosign generate-key-pair >/dev/null 2>&1 )
printf 'FROM %s\nLABEL org.opencontainers.image.description="attacker build"\n' "${IMAGE}" \
  | docker build -q -t "${REG_PUSH}/payments-ledger:attacker" - >/dev/null
docker push -q "${REG_PUSH}/payments-ledger:attacker" >/dev/null
D2="$(digest_of "${REG_PUSH}/payments-ledger:attacker")"
cat > "${KEYDIR}/forged.json" <<'EOF'
{"buildDefinition": {"buildType": "https://actions.github.io/buildtypes/workflow/v1",
  "externalParameters": {"workflow": {"ref": "refs/heads/main",
    "repository": "https://github.com/victim/secure-supply-chain", "path": ".github/workflows/release.yml"}}}}
EOF
SIGN=(--key "${KEYDIR}/cosign.key" --use-signing-config=false --tlog-upload=false --yes)
COSIGN_PASSWORD="" cosign sign "${SIGN[@]}" "${REG_PUSH}/payments-ledger@${D2}" >/dev/null 2>&1
COSIGN_PASSWORD="" cosign attest "${SIGN[@]}" --type slsaprovenance1 --predicate "${KEYDIR}/forged.json" \
  "${REG_PUSH}/payments-ledger@${D2}" >/dev/null 2>&1
cosign verify --key "${KEYDIR}/cosign.pub" --insecure-ignore-tlog "${REG_PUSH}/payments-ledger@${D2}" >/dev/null 2>&1 \
  && echo "  (attacker's signature is cryptographically valid under the attacker's key)"
out="$(try_pod a2-attacker "${REG_PULL}/payments-ledger@${D2}")"
echo "${out}" > "${OUT}/a2.txt"
expect_denied "attacker-signed image ${D2:0:19}... rejected (not this repo's workflow identity)" "verify-image-signatures" "${out}"

# ------------------------------------------------------------------ A3
bold "A3  Privileged pod (container escape primitive)"
out="$(try_pod a3-privileged "${REG_PULL}/payments-ledger@${D1}" \
  --overrides='{"spec":{"containers":[{"name":"a3-privileged","image":"'"${REG_PULL}/payments-ledger@${D1}"'","securityContext":{"privileged":true}}]}}')"
echo "${out}" > "${OUT}/a3.txt"
expect_denied "privileged pod rejected by Pod Security baseline (PSA + Kyverno layers)" "privileged" "${out}"

# ------------------------------------------------------------------ T1
bold "T1  Misconfigured Terraform plan (public S3 + unencrypted RDS + SSH 0.0.0.0/0)"
TFDIR="${ROOT}/tests/terraform/insecure"
eval "$("${ROOT}/scripts/tf-mirror.sh")"
terraform -chdir="${TFDIR}" init -backend=false -input=false -no-color -lockfile=readonly >/dev/null
AWS_ACCESS_KEY_ID=offline-plan AWS_SECRET_ACCESS_KEY=offline-plan AWS_EC2_METADATA_DISABLED=true \
  terraform -chdir="${TFDIR}" plan -input=false -no-color -refresh=false -out="${OUT}/insecure.tfplan" >/dev/null
terraform -chdir="${TFDIR}" show -json "${OUT}/insecure.tfplan" > "${OUT}/insecure.plan.json"
if out="$(conftest test --no-color --all-namespaces -p "${ROOT}/policy/terraform" "${OUT}/insecure.plan.json" 2>&1)"; then
  fail "insecure plan passed the policy gate"; echo "${out}"
else
  echo "${out}" > "${OUT}/t1.txt"
  missing=""
  for code in S3- RDS-001 NET-001; do grep -q "${code}" <<<"${out}" || missing="${missing} ${code}"; done
  if [ -z "${missing}" ]; then
    pass "insecure plan rejected: $(grep -c '^FAIL' <<<"${out}") violations across all 3 policies"
    grep '^FAIL' <<<"${out}" | sed -E 's#^FAIL - [^ ]+ - [^ ]+ - #           #'
  else
    fail "insecure plan denied, but policies did not fire:${missing}"
  fi
fi

bold "Result: ${blocked} attacks blocked, ${escaped} escaped"
[ "${escaped}" -eq 0 ]
