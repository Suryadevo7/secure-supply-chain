#!/usr/bin/env python3
"""Emit a SLSA v1.0 provenance predicate for a container built in GitHub Actions.

The predicate is signed by `cosign attest --type slsaprovenance1` with the
workflow's keyless (OIDC) identity, so the attestation is bound to:
  * the image digest (in-toto subject, added by cosign),
  * the exact repository / workflow / ref / commit that built it.

buildType follows https://actions.github.io/buildtypes/workflow/v1.
See docs/adr/0003-signing-and-provenance.md for the SLSA level discussion.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
from collections.abc import Mapping

BUILD_TYPE = "https://actions.github.io/buildtypes/workflow/v1"
REQUIRED_ENV = (
    "GITHUB_SERVER_URL",
    "GITHUB_REPOSITORY",
    "GITHUB_WORKFLOW_REF",
    "GITHUB_REF",
    "GITHUB_SHA",
    "GITHUB_RUN_ID",
    "GITHUB_RUN_ATTEMPT",
    "GITHUB_EVENT_NAME",
)


def build_predicate(
    env: Mapping[str, str],
    started_on: str,
    dockerfile: str,
    base_images: list[str],
    source_sha: str | None = None,
) -> dict:
    missing = [k for k in REQUIRED_ENV if not env.get(k)]
    if missing:
        raise ValueError(f"missing GitHub context: {', '.join(missing)}")

    server, repo = env["GITHUB_SERVER_URL"], env["GITHUB_REPOSITORY"]
    # workflow_run builds the commit CI tested, which may lag GITHUB_SHA.
    commit = source_sha or env["GITHUB_SHA"]
    if len(commit) != 40 or any(c not in "0123456789abcdef" for c in commit):
        raise ValueError(f"source commit is not a full SHA-1: {commit!r}")
    # GITHUB_WORKFLOW_REF = "<owner>/<repo>/.github/workflows/<file>@<ref>"
    workflow_path_ref = env["GITHUB_WORKFLOW_REF"].removeprefix(f"{repo}/")
    workflow_path, _, workflow_ref = workflow_path_ref.partition("@")

    return {
        "buildDefinition": {
            "buildType": BUILD_TYPE,
            "externalParameters": {
                "workflow": {
                    "ref": workflow_ref or env["GITHUB_REF"],
                    "repository": f"{server}/{repo}",
                    "path": workflow_path,
                },
                "dockerfile": dockerfile,
            },
            "internalParameters": {
                "github": {
                    "event_name": env["GITHUB_EVENT_NAME"],
                    "repository_id": env.get("GITHUB_REPOSITORY_ID", ""),
                    "repository_owner_id": env.get("GITHUB_REPOSITORY_OWNER_ID", ""),
                    "runner_environment": env.get("RUNNER_ENVIRONMENT", ""),
                }
            },
            "resolvedDependencies": [
                {
                    "uri": f"git+{server}/{repo}@{env['GITHUB_REF']}",
                    "digest": {"gitCommit": commit},
                },
                *(
                    {"uri": f"oci://{ref.split('@')[0]}", "digest": {"sha256": ref.split("@sha256:")[1]}}
                    for ref in base_images
                    if "@sha256:" in ref
                ),
            ],
        },
        "runDetails": {
            "builder": {"id": f"{server}/{env['GITHUB_WORKFLOW_REF']}"},
            "metadata": {
                "invocationId": f"{server}/{repo}/actions/runs/{env['GITHUB_RUN_ID']}"
                f"/attempts/{env['GITHUB_RUN_ATTEMPT']}",
                "startedOn": started_on,
            },
        },
    }


def base_images_from_dockerfile(path: str) -> list[str]:
    refs = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) >= 2 and parts[0].upper() == "FROM":
                refs.append(parts[1])
    return refs


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dockerfile", default="app/Dockerfile")
    ap.add_argument("--started-on", default=dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"))
    ap.add_argument("--source-sha", help="commit that was built (defaults to GITHUB_SHA)")
    ap.add_argument("-o", "--output", default="-")
    args = ap.parse_args(argv)
    try:
        predicate = build_predicate(
            os.environ,
            args.started_on,
            args.dockerfile,
            base_images_from_dockerfile(args.dockerfile),
            args.source_sha,
        )
    except ValueError as exc:
        print(f"slsa_provenance: {exc}", file=sys.stderr)
        return 1
    text = json.dumps(predicate, indent=2, sort_keys=True) + "\n"
    if args.output == "-":
        sys.stdout.write(text)
    else:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
