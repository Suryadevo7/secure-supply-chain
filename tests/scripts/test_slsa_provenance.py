from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("slsa_provenance", ROOT / "scripts" / "slsa_provenance.py")
sp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sp)

ENV = {
    "GITHUB_SERVER_URL": "https://github.com",
    "GITHUB_REPOSITORY": "acme/secure-supply-chain",
    "GITHUB_WORKFLOW_REF": "acme/secure-supply-chain/.github/workflows/release.yml@refs/heads/main",
    "GITHUB_REF": "refs/heads/main",
    "GITHUB_SHA": "a" * 40,
    "GITHUB_RUN_ID": "42",
    "GITHUB_RUN_ATTEMPT": "1",
    "GITHUB_EVENT_NAME": "push",
    "RUNNER_ENVIRONMENT": "github-hosted",
}
BASES = ["python:3.13-slim@sha256:" + "b" * 64, "gcr.io/distroless/python3:nonroot@sha256:" + "c" * 64]


def test_predicate_binds_repo_workflow_ref_and_commit():
    p = sp.build_predicate(ENV, "2026-12-04T00:00:00Z", "app/Dockerfile", BASES)
    bd = p["buildDefinition"]
    assert bd["buildType"] == "https://actions.github.io/buildtypes/workflow/v1"
    assert bd["externalParameters"]["workflow"] == {
        "ref": "refs/heads/main",
        "repository": "https://github.com/acme/secure-supply-chain",
        "path": ".github/workflows/release.yml",
    }
    src = bd["resolvedDependencies"][0]
    assert src == {
        "uri": "git+https://github.com/acme/secure-supply-chain@refs/heads/main",
        "digest": {"gitCommit": "a" * 40},
    }
    assert p["runDetails"]["builder"]["id"] == (
        "https://github.com/acme/secure-supply-chain/.github/workflows/release.yml@refs/heads/main"
    )
    assert p["runDetails"]["metadata"]["invocationId"].endswith("/actions/runs/42/attempts/1")


def test_base_images_recorded_by_digest():
    deps = sp.build_predicate(ENV, "t", "app/Dockerfile", [*BASES, "scratch"])["buildDefinition"][
        "resolvedDependencies"
    ]
    assert {"uri": "oci://gcr.io/distroless/python3:nonroot", "digest": {"sha256": "c" * 64}} in deps
    assert len(deps) == 3  # source + 2 digest-pinned bases; unpinned refs are not claimed


def test_real_dockerfile_bases_are_digest_pinned():
    bases = sp.base_images_from_dockerfile(str(ROOT / "app" / "Dockerfile"))
    assert len(bases) == 2
    assert all("@sha256:" in b for b in bases)


@pytest.mark.parametrize("key", ["GITHUB_SHA", "GITHUB_WORKFLOW_REF", "GITHUB_REPOSITORY"])
def test_missing_context_fails(key):
    env = {k: v for k, v in ENV.items() if k != key}
    with pytest.raises(ValueError, match=key):
        sp.build_predicate(env, "t", "app/Dockerfile", [])


def test_cli_writes_json(tmp_path, monkeypatch):
    for k, v in ENV.items():
        monkeypatch.setenv(k, v)
    out = tmp_path / "p.json"
    assert sp.main(["--dockerfile", str(ROOT / "app" / "Dockerfile"), "-o", str(out)]) == 0
    assert json.loads(out.read_text())["buildDefinition"]["externalParameters"]["dockerfile"].endswith(
        "Dockerfile"
    )


def test_source_sha_override_for_workflow_run():
    p = sp.build_predicate(ENV, "t", "app/Dockerfile", [], source_sha="b" * 40)
    assert p["buildDefinition"]["resolvedDependencies"][0]["digest"] == {"gitCommit": "b" * 40}


@pytest.mark.parametrize("bad", ["abc123", "Z" * 40, "a" * 41])
def test_source_sha_must_be_full(bad):
    with pytest.raises(ValueError, match="full SHA-1"):
        sp.build_predicate(ENV, "t", "app/Dockerfile", [], source_sha=bad)
