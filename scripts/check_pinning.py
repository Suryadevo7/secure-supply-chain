#!/usr/bin/env python3
"""Fail if any third-party dependency reference is mutable.

* GitHub Actions `uses:` (workflows and composite actions) must be `owner/repo[/path]@<40-hex commit SHA>`
  (local `./` actions and reusable workflows are exempt).
* `docker://` actions, Dockerfile `FROM` and compose `image:` must be pinned
  by `@sha256:<digest>` (build-stage aliases and ${VARS} are resolved/exempt).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

SHA_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
USES_RE = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^'\"\s#]+)")
FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", re.I)
IMAGE_RE = re.compile(r"^\s*image:\s*['\"]?([^'\"\s#]+)")


def check_workflow(path: Path) -> list[str]:
    errors = []
    for n, line in enumerate(path.read_text().splitlines(), 1):
        m = USES_RE.match(line)
        if not m:
            continue
        ref = m.group(1)
        if ref.startswith("./"):
            continue
        if ref.startswith("docker://"):
            if not DIGEST_RE.search(ref):
                errors.append(f"{path}:{n}: docker action not pinned by digest: {ref}")
        elif not SHA_RE.match(ref):
            errors.append(f"{path}:{n}: action not pinned to a full commit SHA: {ref}")
    return errors


def check_dockerfile(path: Path) -> list[str]:
    errors, stages = [], set()
    for n, line in enumerate(path.read_text().splitlines(), 1):
        m = FROM_RE.match(line)
        if not m:
            continue
        image, alias = m.group(1), m.group(2)
        if image not in stages and image != "scratch" and not DIGEST_RE.search(image):
            errors.append(f"{path}:{n}: base image not pinned by digest: {image}")
        if alias:
            stages.add(alias)
    return errors


def check_compose(path: Path) -> list[str]:
    errors = []
    for n, line in enumerate(path.read_text().splitlines(), 1):
        m = IMAGE_RE.match(line)
        if m and not m.group(1).startswith("${") and not DIGEST_RE.search(m.group(1)):
            errors.append(f"{path}:{n}: compose image not pinned by digest: {m.group(1)}")
    return errors


def run(root: Path) -> list[str]:
    errors: list[str] = []
    gh = root / ".github"
    for wf in sorted(gh.glob("workflows/*.y*ml")) + sorted(gh.glob("actions/**/action.y*ml")):
        errors += check_workflow(wf)
    for df in sorted(root.rglob("Dockerfile*")):
        if not any(part.startswith(".") for part in df.relative_to(root).parts):
            errors += check_dockerfile(df)
    for compose in sorted(root.glob("docker-compose*.y*ml")) + sorted(root.glob("compose*.y*ml")):
        errors += check_compose(compose)
    return errors


def main(argv: list[str]) -> int:
    root = Path(argv[1]) if len(argv) > 1 else Path.cwd()
    errors = run(root)
    for e in errors:
        print(e, file=sys.stderr)
    print(f"pinning: {'FAIL' if errors else 'ok'} ({len(errors)} unpinned reference(s))")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
