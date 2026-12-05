from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("check_pinning", ROOT / "scripts" / "check_pinning.py")
cp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)

SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"
DIGEST = "sha256:" + "a" * 64


def test_repository_is_fully_pinned():
    assert cp.run(ROOT) == []


@pytest.mark.parametrize(
    ("line", "ok"),
    [
        (f"      - uses: actions/checkout@{SHA} # v7.0.1", True),
        (f"    uses: github/codeql-action/upload-sarif@{SHA}", True),
        ("      - uses: ./.github/actions/setup", True),
        ("      - uses: actions/checkout@v7", False),
        ("      - uses: actions/checkout@main", False),
        ("      - uses: actions/checkout@3d3c42e", False),  # short SHA is mutable-ish
        ("      - uses: docker://alpine:3", False),
        (f"      - uses: docker://alpine@{DIGEST}", True),
    ],
)
def test_workflow_uses(tmp_path, line, ok):
    wf = tmp_path / "wf.yml"
    wf.write_text(f"jobs:\n  a:\n    steps:\n{line}\n")
    assert (cp.check_workflow(wf) == []) is ok


def test_dockerfile_stage_alias_is_not_an_image(tmp_path):
    df = tmp_path / "Dockerfile"
    df.write_text(f"FROM python:3.13@{DIGEST} AS build\nFROM build\nFROM scratch\n")
    assert cp.check_dockerfile(df) == []


def test_dockerfile_tag_only_is_rejected(tmp_path):
    df = tmp_path / "Dockerfile"
    df.write_text("FROM --platform=linux/amd64 python:3.13-slim\n")
    assert len(cp.check_dockerfile(df)) == 1


def test_compose_images(tmp_path):
    c = tmp_path / "docker-compose.yml"
    c.write_text(
        f"services:\n  db:\n    image: postgres:17\n  app:\n    image: ${{IMAGE:-x}}\n  ok:\n    image: r@{DIGEST}\n"
    )
    errors = cp.check_compose(c)
    assert len(errors) == 1
    assert "postgres:17" in errors[0]


def test_composite_actions_are_checked(tmp_path):
    action = tmp_path / ".github" / "actions" / "setup" / "action.yml"
    action.parent.mkdir(parents=True)
    action.write_text("runs:\n  using: composite\n  steps:\n    - uses: actions/cache@v6\n")
    assert len(cp.run(tmp_path)) == 1
