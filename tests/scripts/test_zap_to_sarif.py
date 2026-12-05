from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("zap_to_sarif", ROOT / "scripts" / "zap_to_sarif.py")
z = importlib.util.module_from_spec(spec)
spec.loader.exec_module(z)

REPORT = {
    "@version": "2.17.1",
    "site": [
        {
            "@name": "http://127.0.0.1:8080",
            "alerts": [
                {
                    "pluginid": "10038",
                    "alert": "Content Security Policy (CSP) Header Not Set",
                    "name": "Content Security Policy (CSP) Header Not Set",
                    "riskcode": "2",
                    "desc": "<p>CSP missing</p>",
                    "solution": "<p>Set it</p>",
                    "cweid": "693",
                    "instances": [{"uri": "http://127.0.0.1:8080/a"}, {"uri": "http://127.0.0.1:8080/b"}],
                },
                {"pluginid": "10049", "name": "Storable", "riskcode": "0", "instances": []},
            ],
        }
    ],
}


def test_converts_alerts_to_sarif_results():
    sarif = z.convert(REPORT)
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0"
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == {"ZAP-10038", "ZAP-10049"}
    csp = next(r for r in run["results"] if r["ruleId"] == "ZAP-10038")
    assert csp["level"] == "error"
    assert "2 URL(s)" in csp["message"]["text"]
    assert csp["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app/payments_ledger/main.py"
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["properties"]["security-severity"] == "5.5"
    assert "CWE-693" in rule["properties"]["tags"]


def test_info_alert_is_note():
    run = z.convert(REPORT)["runs"][0]
    assert next(r for r in run["results"] if r["ruleId"] == "ZAP-10049")["level"] == "note"


def test_empty_report_is_valid(tmp_path):
    src, dst = tmp_path / "z.json", tmp_path / "z.sarif"
    src.write_text(json.dumps({"site": []}))
    assert z.main(["x", str(src), str(dst)]) == 0
    assert json.loads(dst.read_text())["runs"][0]["results"] == []


def test_ignored_rules_are_dropped(tmp_path):
    rules = tmp_path / "rules.tsv"
    rules.write_text("10049\tIGNORE\t(Storable)\n10038\tFAIL\t(CSP)\n")
    run = z.convert(REPORT, z.ignored_ids(rules))["runs"][0]
    assert [r["ruleId"] for r in run["results"]] == ["ZAP-10038"]
