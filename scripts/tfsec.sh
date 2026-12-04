#!/usr/bin/env bash
# Run tfsec over infra/terraform.
#
# tfsec is in maintenance mode and its HCL parser predates Terraform 1.10
# `ephemeral` blocks, so it aborts on them. We scan a temporary copy in which
# each `ephemeral` block is removed and its references are replaced with a
# placeholder string. Nothing else is changed, so every other resource is
# scanned exactly as written. (Trivy `config`, tfsec's successor, parses the
# real files; see docs/adr/0005-iac-scanners.md.)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${ROOT}/out"; mkdir -p "${OUT}"
TMP="$(mktemp -d)"; trap 'rm -rf "${TMP}"' EXIT

cp -R "${ROOT}/infra/terraform/." "${TMP}/"
find "${TMP}" -name .terraform -type d -prune -exec rm -rf {} +
python3 - "${TMP}" <<'PY'
import pathlib, re, sys
for tf in pathlib.Path(sys.argv[1]).rglob("*.tf"):
    src = tf.read_text()
    out, i = [], 0
    for m in re.finditer(r'^ephemeral\s+"[^"]+"\s+"[^"]+"\s*\{', src, re.M):
        if m.start() < i:
            continue
        depth, j = 0, m.end() - 1
        while True:
            depth += {"{": 1, "}": -1}.get(src[j], 0)
            j += 1
            if depth == 0:
                break
        out.append(src[i:m.start()])
        i = j
    out.append(src[i:])
    new = re.sub(r'\bephemeral\.[\w-]+\.[\w-]+\.[\w-]+', '"tfsec-placeholder"', "".join(out))
    if new != src:
        tf.write_text(new)
        print(f"tfsec.sh: stubbed ephemeral blocks in {tf.relative_to(sys.argv[1])}", file=sys.stderr)
PY

cd "${TMP}"
tfsec . --no-colour --no-module-downloads --format sarif --out "${OUT}/tfsec.sarif" --soft-fail >/dev/null 2>&1 || true
# Rewrite temp paths so SARIF locations point at the real files.
sed -i.bak "s#${TMP}/#infra/terraform/#g" "${OUT}/tfsec.sarif" && rm -f "${OUT}/tfsec.sarif.bak"
exec tfsec . --no-colour --no-module-downloads --concise-output
