#!/usr/bin/env bash
# Fallback for networks where registry.terraform.io is unreachable but
# releases.hashicorp.com is not: build a local filesystem mirror of the pinned
# providers and print a CLI config that uses it.
#
# Integrity: each zip is checked against HashiCorp's SHA256SUMS, and Terraform
# re-verifies every package against the committed .terraform.lock.hcl hashes.
#
# Usage: eval "$(scripts/tf-mirror.sh)"   # exports TF_CLI_CONFIG_FILE
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MIRROR="${ROOT}/.cache/tf-mirror"
PLATFORMS="${TF_MIRROR_PLATFORMS:-$(uname -s | tr '[:upper:]' '[:lower:]')_$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')}"

# Keep in sync with required_providers in infra/terraform/*/versions.tf
PROVIDERS=(
  "aws 6.75.0"
  "random 3.9.1"
  "tls 4.4.2"
)

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | awk '{print $1}'; }

if curl -fsS -o /dev/null --max-time 10 https://registry.terraform.io/.well-known/terraform.json 2>/dev/null; then
  echo "# registry.terraform.io reachable; no mirror needed"
  exit 0
fi

for entry in "${PROVIDERS[@]}"; do
  read -r name version <<<"${entry}"
  dir="${MIRROR}/registry.terraform.io/hashicorp/${name}"
  mkdir -p "${dir}"
  base="https://releases.hashicorp.com/terraform-provider-${name}/${version}"
  sums="$(curl -fsSL --retry 3 "${base}/terraform-provider-${name}_${version}_SHA256SUMS")"
  for platform in ${PLATFORMS}; do
    zip="terraform-provider-${name}_${version}_${platform}.zip"
    want="$(awk -v f="${zip}" '$2==f {print $1}' <<<"${sums}")"
    [ -n "${want}" ] || { echo "no checksum for ${zip}" >&2; exit 1; }
    if [ ! -f "${dir}/${zip}" ] || [ "$(sha256 "${dir}/${zip}")" != "${want}" ]; then
      curl -fsSL --retry 3 -o "${dir}/${zip}.tmp" "${base}/${zip}"
      [ "$(sha256 "${dir}/${zip}.tmp")" = "${want}" ] || { echo "checksum mismatch: ${zip}" >&2; exit 1; }
      mv "${dir}/${zip}.tmp" "${dir}/${zip}"
    fi
  done
done

cat > "${ROOT}/.cache/terraformrc" <<EOT
provider_installation {
  filesystem_mirror {
    path    = "${MIRROR}"
    include = ["registry.terraform.io/hashicorp/*"]
  }
}
EOT
echo "export TF_CLI_CONFIG_FILE='${ROOT}/.cache/terraformrc'"
