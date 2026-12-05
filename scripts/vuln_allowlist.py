#!/usr/bin/env python3
"""Render security/vuln-allowlist.yaml into Trivy and Grype ignore files.

Fails (exit 1) if any entry is malformed, expired, or expires too far ahead,
so exceptions cannot silently outlive their review.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path

import yaml

MAX_DAYS = 90
REQUIRED = ("id", "package", "reason", "owner", "expires")
ID_RE = re.compile(r"^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3})$")


class AllowlistError(ValueError):
    pass


def load(path: Path) -> list[dict[str, str]]:
    try:
        doc = yaml.safe_load(path.read_text()) or {}
    except yaml.YAMLError as exc:
        raise AllowlistError(f"invalid YAML: {exc}") from exc
    entries = doc.get("entries") or []
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        raise AllowlistError("'entries' must be a list of mappings")
    # YAML parses bare dates; normalise everything to strings for validation.
    return [{k: str(v).strip() for k, v in e.items()} for e in entries]


def validate(entries: list[dict[str, str]], today: dt.date) -> list[dict[str, str]]:
    seen: set[tuple[str, str]] = set()
    for e in entries:
        missing = [k for k in REQUIRED if not e.get(k)]
        if missing:
            raise AllowlistError(f"{e.get('id', '?')}: missing {', '.join(missing)}")
        if not ID_RE.match(e["id"]):
            raise AllowlistError(f"{e['id']}: not a CVE/GHSA identifier")
        try:
            expires = dt.date.fromisoformat(e["expires"])
        except ValueError as exc:
            raise AllowlistError(f"{e['id']}: bad expires date {e['expires']!r}") from exc
        if expires < today:
            raise AllowlistError(f"{e['id']}: allowlist entry EXPIRED on {expires} - re-review or remove")
        if (expires - today).days > MAX_DAYS:
            raise AllowlistError(f"{e['id']}: expires more than {MAX_DAYS} days ahead ({expires})")
        if len(e["reason"]) < 40:
            raise AllowlistError(f"{e['id']}: reason too short to be a real justification")
        key = (e["id"], e["package"])
        if key in seen:
            raise AllowlistError(f"{e['id']}: duplicate entry for {e['package']}")
        seen.add(key)
    return entries


def render_trivy(entries: list[dict[str, str]]) -> str:
    lines = ["# GENERATED from security/vuln-allowlist.yaml - do not edit", "vulnerabilities:"]
    for e in entries:
        lines += [
            f"  - id: {e['id']}",
            f"    statement: {json.dumps(e['package'] + ': ' + e['reason'])}",
            f"    expired_at: {e['expires']}",
        ]
    return "\n".join(lines) + "\n"


def render_grype(entries: list[dict[str, str]]) -> str:
    lines = ["# GENERATED from security/vuln-allowlist.yaml - do not edit", "ignore:"]
    for e in entries:
        lines += [
            f"  - vulnerability: {e['id']}",
            "    package:",
            f"      name: {e['package']}",
        ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("allowlist", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--today", type=dt.date.fromisoformat, default=dt.date.today())
    args = ap.parse_args(argv)
    try:
        entries = validate(load(args.allowlist), args.today)
    except AllowlistError as exc:
        print(f"vuln-allowlist: {exc}", file=sys.stderr)
        return 1
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "trivyignore.yaml").write_text(render_trivy(entries))
    (args.out / "grype.yaml").write_text(render_grype(entries))
    print(f"vuln-allowlist: {len(entries)} active exception(s) rendered to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
