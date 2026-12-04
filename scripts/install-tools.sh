#!/usr/bin/env bash
# Install pinned, checksum-verified CLI tools into ./.bin (no sudo, no global state).
# Usage: scripts/install-tools.sh [tool ...]   (default: all)
#
# Every download is verified against the SHA-256 checksum file published in the
# same pinned release. Versions are bumped deliberately (see docs/adr/0004).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT}/.bin"
mkdir -p "${BIN}"

TERRAFORM_VERSION="1.17.3"
CONFTEST_VERSION="0.71.1"
KIND_VERSION="0.33.0"
KUBECTL_VERSION="1.34.13"
TRIVY_VERSION="0.77.0"
GRYPE_VERSION="0.122.1"
SYFT_VERSION="1.57.2"
COSIGN_VERSION="3.1.6"
GITLEAKS_VERSION="8.30.1"
TFSEC_VERSION="1.28.14"
KYVERNO_VERSION="1.20.0"
ACTIONLINT_VERSION="1.7.12"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"   # linux | darwin
case "$(uname -m)" in
  x86_64 | amd64) ARCH=amd64 ;;
  aarch64 | arm64) ARCH=arm64 ;;
  *) echo "unsupported arch $(uname -m)" >&2; exit 1 ;;
esac
# Some projects use x86_64 / Linux naming.
ARCH_X86=$([ "${ARCH}" = amd64 ] && echo x86_64 || echo arm64)
OS_CAP=$([ "${OS}" = linux ] && echo Linux || echo Darwin)

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | awk '{print $1}'; }

# fetch <url> <checksums-url> [name-in-checksums]
fetch() {
  local url="$1" sums_url="$2" name="${3:-$(basename "$1")}"
  local file; file="${TMP}/$(basename "$url")"
  curl -fsSL --retry 3 -o "${file}" "${url}"
  curl -fsSL --retry 3 -o "${TMP}/sums" "${sums_url}"
  local want
  if [ "$(wc -w < "${TMP}/sums")" -eq 1 ]; then
    want="$(tr -d '[:space:]' < "${TMP}/sums")"            # bare-hash file (kubectl)
  else
    want="$(awk -v n="${name}" '{f=$2; sub(/^\*/,"",f)} f==n {print $1}' "${TMP}/sums")"
  fi
  local got; got="$(sha256 "${file}")"
  if [ -z "${want}" ] || [ "${want}" != "${got}" ]; then
    echo "CHECKSUM MISMATCH for ${name}: want='${want}' got='${got}'" >&2
    exit 1
  fi
  echo "${file}"
}

untar() { tar -xzf "$1" -C "${TMP}" "$2" && install -m 0755 "${TMP}/$2" "${BIN}/$(basename "$2")"; }

# have <tool> <version>: true if this exact version was installed by this script.
STAMP="${BIN}/.versions"
have() { [ -x "${BIN}/$1" ] && grep -qx "$1=$2" "${STAMP}" 2>/dev/null; }
stamp() { { grep -v "^$1=" "${STAMP}" 2>/dev/null || true; echo "$1=$2"; } > "${STAMP}.tmp" && mv "${STAMP}.tmp" "${STAMP}"; }

gh_rel() { echo "https://github.com/$1/releases/download/$2"; }

install_terraform() {
  have terraform "${TERRAFORM_VERSION}" && return
  local base="https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}"
  local f; f="$(fetch "${base}/terraform_${TERRAFORM_VERSION}_${OS}_${ARCH}.zip" "${base}/terraform_${TERRAFORM_VERSION}_SHA256SUMS")"
  python3 -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extract('terraform', sys.argv[2])" "${f}" "${TMP}"
  install -m 0755 "${TMP}/terraform" "${BIN}/terraform"
}
install_conftest() {
  have conftest "${CONFTEST_VERSION}" && return
  local base; base="$(gh_rel open-policy-agent/conftest "v${CONFTEST_VERSION}")"
  local f; f="$(fetch "${base}/conftest_${CONFTEST_VERSION}_${OS_CAP}_${ARCH_X86}.tar.gz" "${base}/checksums.txt")"
  untar "${f}" conftest
}
install_kind() {
  have kind "${KIND_VERSION}" && return
  local base; base="$(gh_rel kubernetes-sigs/kind "v${KIND_VERSION}")"
  local f; f="$(fetch "${base}/kind-${OS}-${ARCH}" "${base}/kind-${OS}-${ARCH}.sha256sum")"
  install -m 0755 "${f}" "${BIN}/kind"
}
install_kubectl() {
  have kubectl "${KUBECTL_VERSION}" && return
  local base="https://dl.k8s.io/release/v${KUBECTL_VERSION}/bin/${OS}/${ARCH}"
  local f; f="$(fetch "${base}/kubectl" "${base}/kubectl.sha256")"
  install -m 0755 "${f}" "${BIN}/kubectl"
}
install_trivy() {
  have trivy "${TRIVY_VERSION}" && return
  local base; base="$(gh_rel aquasecurity/trivy "v${TRIVY_VERSION}")"
  local os_t; os_t=$([ "${OS}" = linux ] && echo Linux || echo macOS)
  local a_t; a_t=$([ "${ARCH}" = amd64 ] && echo 64bit || echo ARM64)
  local f; f="$(fetch "${base}/trivy_${TRIVY_VERSION}_${os_t}-${a_t}.tar.gz" "${base}/trivy_${TRIVY_VERSION}_checksums.txt")"
  untar "${f}" trivy
}
install_anchore() { # grype | syft
  local tool="$1" ver="$2"
  have "${tool}" "${ver}" && return
  local base; base="$(gh_rel "anchore/${tool}" "v${ver}")"
  local f; f="$(fetch "${base}/${tool}_${ver}_${OS}_${ARCH}.tar.gz" "${base}/${tool}_${ver}_checksums.txt")"
  untar "${f}" "${tool}"
}
install_cosign() {
  have cosign "${COSIGN_VERSION}" && return
  local base; base="$(gh_rel sigstore/cosign "v${COSIGN_VERSION}")"
  local f; f="$(fetch "${base}/cosign-${OS}-${ARCH}" "${base}/cosign_checksums.txt")"
  install -m 0755 "${f}" "${BIN}/cosign"
}
install_gitleaks() {
  have gitleaks "${GITLEAKS_VERSION}" && return
  local base; base="$(gh_rel gitleaks/gitleaks "v${GITLEAKS_VERSION}")"
  local a; a=$([ "${ARCH}" = amd64 ] && echo x64 || echo arm64)
  local f; f="$(fetch "${base}/gitleaks_${GITLEAKS_VERSION}_${OS}_${a}.tar.gz" "${base}/gitleaks_${GITLEAKS_VERSION}_checksums.txt")"
  untar "${f}" gitleaks
}
install_tfsec() {
  have tfsec "${TFSEC_VERSION}" && return
  local base; base="$(gh_rel aquasecurity/tfsec "v${TFSEC_VERSION}")"
  local f; f="$(fetch "${base}/tfsec-${OS}-${ARCH}" "${base}/tfsec_checksums.txt")"
  install -m 0755 "${f}" "${BIN}/tfsec"
}
install_kyverno() {
  have kyverno "${KYVERNO_VERSION}" && return
  local base; base="$(gh_rel kyverno/kyverno "v${KYVERNO_VERSION}")"
  local f; f="$(fetch "${base}/kyverno-cli_v${KYVERNO_VERSION}_${OS}_${ARCH_X86}.tar.gz" "${base}/checksums.txt")"
  untar "${f}" kyverno
}
install_actionlint() {
  have actionlint "${ACTIONLINT_VERSION}" && return
  local base; base="$(gh_rel rhysd/actionlint "v${ACTIONLINT_VERSION}")"
  local f; f="$(fetch "${base}/actionlint_${ACTIONLINT_VERSION}_${OS}_${ARCH}.tar.gz" "${base}/actionlint_${ACTIONLINT_VERSION}_checksums.txt")"
  untar "${f}" actionlint
}

ALL=(terraform conftest kind kubectl trivy grype syft cosign gitleaks tfsec kyverno actionlint)
TOOLS=("$@"); [ ${#TOOLS[@]} -eq 0 ] && TOOLS=("${ALL[@]}")
for t in "${TOOLS[@]}"; do
  case "$t" in
    grype) install_anchore grype "${GRYPE_VERSION}" ;;
    syft) install_anchore syft "${SYFT_VERSION}" ;;
    *) "install_${t}" ;;
  esac
  ver_var="$(echo "${t}" | tr '[:lower:]' '[:upper:]')_VERSION"
  stamp "${t}" "${!ver_var}"
  echo "ok  ${t}"
done
