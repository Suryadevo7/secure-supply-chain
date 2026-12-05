#!/usr/bin/env bash
# Promote an already-verified image digest from GHCR to ECR and roll ECS onto it.
#
# The image is deployed by digest only. The digest that reaches ECS must be the
# exact digest verify-image.sh accepted, so a tag swap between verify and
# deploy cannot slip a different image in.
#
# Usage: scripts/deploy-ecs.sh <ghcr.io/owner/repo@sha256:...>
# Env:   ECR_REPOSITORY_URL, ECS_CLUSTER, ECS_SERVICE (Terraform outputs), AWS creds via OIDC
set -euo pipefail
SRC="${1:?usage: deploy-ecs.sh <image@sha256:...>}"
: "${ECR_REPOSITORY_URL:?}" "${ECS_CLUSTER:?}" "${ECS_SERVICE:?}"

case "${SRC}" in
  *@sha256:*) DIGEST="sha256:${SRC##*@sha256:}" ;;
  *) echo "refusing to deploy a mutable tag" >&2; exit 1 ;;
esac

# imagetools copies the manifest byte-for-byte, so the digest is preserved.
docker buildx imagetools create --tag "${ECR_REPOSITORY_URL}:${DIGEST#sha256:}" "${SRC}"
copied="$(docker buildx imagetools inspect "${ECR_REPOSITORY_URL}:${DIGEST#sha256:}" --format '{{json .Manifest.Digest}}' | tr -d '"')"
if [ "${copied}" != "${DIGEST}" ]; then
  echo "digest changed during copy: ${copied} != ${DIGEST}" >&2
  exit 1
fi
TARGET="${ECR_REPOSITORY_URL}@${DIGEST}"
echo "deploying ${TARGET}"

family="$(aws ecs describe-services --cluster "${ECS_CLUSTER}" --services "${ECS_SERVICE}" \
  --query 'services[0].taskDefinition' --output text)"
aws ecs describe-task-definition --task-definition "${family}" --query taskDefinition --output json \
  | python3 -c '
import json, sys
td = json.load(sys.stdin)
for c in td["containerDefinitions"]:
    if c["name"] == "app":
        c["image"] = sys.argv[1]
keep = ("family", "taskRoleArn", "executionRoleArn", "networkMode", "containerDefinitions",
        "volumes", "placementConstraints", "requiresCompatibilities", "cpu", "memory",
        "runtimePlatform", "ephemeralStorage")
json.dump({k: td[k] for k in keep if k in td}, sys.stdout)
' "${TARGET}" > td.json

new_td="$(aws ecs register-task-definition --cli-input-json file://td.json \
  --query 'taskDefinition.taskDefinitionArn' --output text)"
rm -f td.json
aws ecs update-service --cluster "${ECS_CLUSTER}" --service "${ECS_SERVICE}" \
  --task-definition "${new_td}" --query 'service.deployments[0].id' --output text
aws ecs wait services-stable --cluster "${ECS_CLUSTER}" --services "${ECS_SERVICE}"
echo "deployed ${new_td}"
