#!/usr/bin/env python3
"""Convert a ZAP traditional-json report to SARIF 2.1.0 for GitHub code scanning.

DAST findings have no source line; they are anchored to the HTTP layer
(app/payments_ledger/main.py) with the affected URLs in the message.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ANCHOR = "app/payments_ledger/main.py"
# ZAP riskcode: 0 info, 1 low, 2 medium, 3 high
LEVEL = {"3": "error", "2": "error", "1": "warning", "0": "note"}
SECURITY_SEVERITY = {"3": "8.0", "2": "5.5", "1": "3.0", "0": "0.0"}


def ignored_ids(rules_tsv: Path | None) -> set[str]:
    """Plugin IDs marked IGNORE in a ZAP rules.tsv (same file the scan used)."""
    if rules_tsv is None or not rules_tsv.exists():
        return set()
    ids = set()
    for line in rules_tsv.read_text().splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and parts[1].strip() == "IGNORE":
            ids.add(parts[0].strip())
    return ids


def convert(report: dict, ignore: set[str] | None = None) -> dict:
    rules: dict[str, dict] = {}
    results: list[dict] = []
    for site in report.get("site", []):
        for alert in site.get("alerts", []):
            if str(alert.get("pluginid")) in (ignore or set()):
                continue
            rule_id = f"ZAP-{alert['pluginid']}"
            risk = str(alert.get("riskcode", "0"))
            rules.setdefault(
                rule_id,
                {
                    "id": rule_id,
                    "name": alert.get("alert") or alert.get("name", rule_id),
                    "shortDescription": {"text": alert.get("name", rule_id)},
                    "fullDescription": {"text": _strip(alert.get("desc", ""))},
                    "help": {"text": _strip(alert.get("solution", ""))},
                    "properties": {
                        "tags": ["security", "dast", f"CWE-{alert.get('cweid', '0')}"],
                        "security-severity": SECURITY_SEVERITY.get(risk, "0.0"),
                    },
                },
            )
            urls = sorted({i.get("uri", "") for i in alert.get("instances", [])})
            results.append(
                {
                    "ruleId": rule_id,
                    "level": LEVEL.get(risk, "note"),
                    "message": {"text": f"{alert.get('name')} on {len(urls)} URL(s): {', '.join(urls[:10])}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": ANCHOR},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                    "partialFingerprints": {"zapAlert": f"{rule_id}:{'|'.join(urls[:10])}"},
                }
            )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "OWASP ZAP",
                        "informationUri": "https://www.zaproxy.org/",
                        "version": str(report.get("@version", "unknown")),
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def _strip(html: str) -> str:
    return html.replace("<p>", "").replace("</p>", "\n").strip()


def main(argv: list[str]) -> int:
    if len(argv) not in (3, 4):
        print("usage: zap_to_sarif.py <zap.json> <out.sarif> [rules.tsv]", file=sys.stderr)
        return 2
    report = json.loads(Path(argv[1]).read_text())
    ignore = ignored_ids(Path(argv[3]) if len(argv) == 4 else None)
    Path(argv[2]).write_text(json.dumps(convert(report, ignore), indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
