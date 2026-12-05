#!/usr/bin/env bash
# Local admission-control lab: kind cluster + local OCI registry + Kyverno with
# this repo's policies. Idempotent; `make down` removes everything.
#
# Env:
#   GITHUB_REPOSITORY  owner/repo whose release workflow identity is trusted
#                      (default: derived from `git remote get-url origin`)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${ROOT}/out/kind"; mkdir -p "${OUT}"
CACHE="${ROOT}/.cache"; mkdir -p "${CACHE}"
CLUSTER=ssc
REGISTRY=kind-registry
REGISTRY_IMAGE="registry:3@sha256:29172d09b5bc18e830ee72cb587f969766f6305b479daacab52575e1bbc27469"
KYVERNO_VERSION=1.20.0
KYVERNO_SHA256=a93cbe980ce77142f6a5b2c0fdee72a2aaa7b1d0434116d2adbed1909dc9483e

for t in docker kind kubectl; do command -v "$t" >/dev/null || { echo "$t missing (make tools)" >&2; exit 2; }; done

repo_from_git() {
  git -C "${ROOT}" remote get-url origin 2>/dev/null | sed -E 's#(git@|https://)github.com[:/]##; s#\.git$##'
}
GITHUB_REPOSITORY="${GITHUB_REPOSITORY:-$(repo_from_git || true)}"
GITHUB_REPOSITORY="${GITHUB_REPOSITORY:-OWNER/secure-supply-chain}"
echo "trusted signer: https://github.com/${GITHUB_REPOSITORY}/.github/workflows/release.yml@refs/heads/main"

# ---------------------------------------------------------------- registry
if [ "$(docker inspect -f '{{.State.Running}}' "${REGISTRY}" 2>/dev/null)" != "true" ]; then
  docker rm -f "${REGISTRY}" >/dev/null 2>&1 || true
  docker run -d --restart=unless-stopped --name "${REGISTRY}" -p 127.0.0.1:5001:5000 "${REGISTRY_IMAGE}" >/dev/null
fi

# ---------------------------------------------------------------- cluster
cp "${ROOT}/k8s/kind/cluster.yaml" "${OUT}/cluster.yaml"
if [ "$(stat -fc %T /sys/fs/cgroup 2>/dev/null)" = "tmpfs" ]; then
  echo "compat: cgroup v1 host -> kubelet failCgroupV1=false"
  cat >> "${OUT}/cluster.yaml" <<'EOT'
    kubeadmConfigPatches:
      - |
        kind: KubeletConfiguration
        failCgroupV1: false
EOT
fi
if ! docker run --rm --oom-score-adj -1 --entrypoint /bin/true "${REGISTRY_IMAGE}" >/dev/null 2>&1; then
  echo "compat: negative oom_score_adj forbidden -> runc-oom-clamp wrapper"
  cat >> "${OUT}/cluster.yaml" <<EOT
    extraMounts:
      - hostPath: ${ROOT}/scripts/kind-compat/runc-oom-clamp
        containerPath: /usr/local/bin/runc-oom-clamp
        readOnly: true
EOT
  cat >> "${OUT}/cluster.yaml" <<'EOT'
containerdConfigPatches:
  - |-
    [plugins."io.containerd.grpc.v1.cri".registry.mirrors."kind-registry:5000"]
      endpoint = ["http://kind-registry:5000"]
  - |-
    [plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runc.options]
      BinaryName = "/usr/local/bin/runc-oom-clamp"
EOT
  # The appended containerdConfigPatches supersedes the original key.
  python3 - "${OUT}/cluster.yaml" <<'PY'
import sys, yaml
p = sys.argv[1]
docs = list(yaml.safe_load_all(open(p)))
assert len(docs) == 1
yaml.safe_dump(docs[0], open(p, "w"), sort_keys=False)
PY
fi

if ! kind get clusters 2>/dev/null | grep -qx "${CLUSTER}"; then
  kind create cluster --config "${OUT}/cluster.yaml" --wait 120s
fi
docker network connect kind "${REGISTRY}" 2>/dev/null || true
kubectl config use-context "kind-${CLUSTER}" >/dev/null

# ---------------------------------------------------------------- kyverno
MANIFEST="${CACHE}/kyverno-${KYVERNO_VERSION}-install.yaml"
if [ ! -f "${MANIFEST}" ]; then
  curl -fsSL --retry 3 -o "${MANIFEST}.tmp" \
    "https://github.com/kyverno/kyverno/releases/download/v${KYVERNO_VERSION}/install.yaml"
  mv "${MANIFEST}.tmp" "${MANIFEST}"
fi
echo "${KYVERNO_SHA256}  ${MANIFEST}" | sha256sum -c --quiet - || { rm -f "${MANIFEST}"; echo "kyverno manifest checksum mismatch" >&2; exit 1; }

# Pre-load Kyverno images from the host (faster, and works where nodes have no
# direct registry egress). reg.kyverno.io is a vanity front for ghcr.io/kyverno.
grep -oE 'reg\.kyverno\.io/[a-z/-]+:v[0-9.]+' "${MANIFEST}" | sort -u | while read -r img; do
  if ! docker image inspect "${img}" >/dev/null 2>&1; then
    docker pull -q "${img}" >/dev/null 2>&1 || { docker pull -q "${img/reg.kyverno.io/ghcr.io}" >/dev/null && docker tag "${img/reg.kyverno.io/ghcr.io}" "${img}"; }
  fi
  docker save --platform "linux/$(docker version -f '{{.Server.Arch}}')" "${img}" -o "${OUT}/img.tar"
  kind load image-archive --name "${CLUSTER}" "${OUT}/img.tar" >/dev/null
done
rm -f "${OUT}/img.tar"

kubectl apply --server-side --force-conflicts -f "${MANIFEST}" >/dev/null
kubectl -n kyverno rollout status deploy --timeout=300s >/dev/null
echo "kyverno ${KYVERNO_VERSION} ready"

# ---------------------------------------------------------------- policies
python3 - "${ROOT}/k8s/kyverno/verify-images.yaml.tpl" "${OUT}/verify-images.yaml" "${GITHUB_REPOSITORY}" <<'PY'
import sys, yaml
src, dst, repo = sys.argv[1:4]
doc = yaml.safe_load(open(src).read().replace("__GITHUB_REPOSITORY__", repo))
# Local lab only: kind-registry:5000 speaks plain HTTP.
doc["spec"]["credentials"] = {"allowInsecureRegistry": True}
yaml.safe_dump(doc, open(dst, "w"), sort_keys=False)
PY
kubectl apply -f "${ROOT}/k8s/app/namespace.yaml" >/dev/null
# The admission webhook may need a few seconds after rollout before it accepts policies.
for _ in $(seq 1 30); do
  kubectl apply -f "${ROOT}/k8s/kyverno/pod-security-baseline.yaml" -f "${OUT}/verify-images.yaml" >/dev/null 2>&1 && break
  sleep 2
done
kubectl apply -f "${ROOT}/k8s/kyverno/pod-security-baseline.yaml" -f "${OUT}/verify-images.yaml"
kubectl wait --for=jsonpath='{.status.conditionStatus.ready}'=true \
  validatingpolicy/pod-security-baseline imagevalidatingpolicy/verify-image-signatures --timeout=120s
echo "lab ready: push images to localhost:5001/<name>, run them as kind-registry:5000/<name>"
