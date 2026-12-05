from __future__ import annotations

import datetime as dt
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("vuln_allowlist", ROOT / "scripts" / "vuln_allowlist.py")
va = importlib.util.module_from_spec(spec)
spec.loader.exec_module(va)

TODAY = dt.date(2026, 12, 4)
REASON = "Not reachable: the vulnerable QUIC code path is never used by this service."


def entry(**over):
    e = {
        "id": "CVE-2026-0001",
        "package": "libfoo",
        "reason": REASON,
        "owner": "sec",
        "expires": "2027-01-01",
    }
    e.update(over)
    return e


def write(tmp_path: Path, body: str) -> Path:
    p = tmp_path / "allow.yaml"
    p.write_text(body)
    return p


def test_repository_allowlist_is_valid_today():
    entries = va.validate(va.load(ROOT / "security" / "vuln-allowlist.yaml"), dt.date.today())
    assert all(e["id"].startswith(("CVE-", "GHSA-")) for e in entries)


def test_valid_entry_renders_for_both_scanners(tmp_path):
    rc = va.main(
        [
            str(
                write(
                    tmp_path,
                    f"entries:\n  - id: CVE-2026-0001\n    package: libfoo\n"
                    f"    reason: '{REASON}'\n    owner: sec\n    expires: 2027-01-01\n",
                )
            ),
            "--out",
            str(tmp_path / "o"),
            "--today",
            TODAY.isoformat(),
        ]
    )
    assert rc == 0
    assert "id: CVE-2026-0001" in (tmp_path / "o" / "trivyignore.yaml").read_text()
    assert "expired_at: 2027-01-01" in (tmp_path / "o" / "trivyignore.yaml").read_text()
    assert "vulnerability: CVE-2026-0001" in (tmp_path / "o" / "grype.yaml").read_text()


def test_empty_allowlist_is_fine(tmp_path):
    assert va.main([str(write(tmp_path, "entries: []\n")), "--out", str(tmp_path / "o")]) == 0


@pytest.mark.parametrize(
    ("override", "message"),
    [
        ({"expires": "2026-12-03"}, "EXPIRED"),
        ({"expires": "2027-06-01"}, "more than 90 days"),
        ({"expires": "soon"}, "bad expires"),
        ({"reason": "trust me"}, "too short"),
        ({"owner": ""}, "missing owner"),
        ({"id": "CVE-26-1"}, "not a CVE/GHSA"),
    ],
)
def test_invalid_entries_rejected(override, message):
    with pytest.raises(va.AllowlistError, match=message):
        va.validate([entry(**override)], TODAY)


def test_malformed_yaml_is_a_clean_error(tmp_path, capsys):
    assert va.main([str(write(tmp_path, "entries: [\n")), "--out", str(tmp_path / "o")]) == 1
    assert "invalid YAML" in capsys.readouterr().err


def test_duplicates_rejected():
    with pytest.raises(va.AllowlistError, match="duplicate"):
        va.validate([entry(), entry()], TODAY)


def test_expired_entry_fails_cli(tmp_path, capsys):
    body = (
        f"entries:\n  - id: CVE-2026-0001\n    package: libfoo\n    reason: '{REASON}'\n"
        "    owner: sec\n    expires: 2026-01-01\n"
    )
    assert (
        va.main([str(write(tmp_path, body)), "--out", str(tmp_path / "o"), "--today", TODAY.isoformat()]) == 1
    )
    assert "EXPIRED" in capsys.readouterr().err
    assert not (tmp_path / "o" / "trivyignore.yaml").exists()
