"""PAIF output: every command's results, schema-valid, with family exit codes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pyapicheck import paif_report
from pyapicheck.cli import main

ROOT = Path(__file__).resolve().parent.parent
SPEC = str(ROOT / "examples" / "sample-openapi.yaml")
SCHEMA = json.loads((Path(__file__).parent / "paif-1.0.schema.json").read_text())


def _validate(doc: dict) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    jsonschema.validate(doc, SCHEMA)


def _run(capsys, *argv: str) -> tuple[int, dict]:
    code = main(list(argv))
    out = capsys.readouterr().out
    return code, json.loads(out) if out.strip() else {}


def test_discover_exports_every_risk_factor(capsys):
    code, doc = _run(capsys, "discover", SPEC, "--paif", "--fail-on", "never")
    assert code == 0
    _validate(doc)
    assert doc["tool"]["name"] == "PyAPICheck"
    assert doc["scope"]["key"].endswith("sample-openapi.yaml")
    critical = [
        f for f in doc["findings"] if f["rule_id"] == "API.RISK.UNAUTHENTICATED_SENSITIVE_DATA"
    ]
    assert critical and critical[0]["severity"] == "critical"
    assert critical[0]["privacy"]["personal_data"] is True
    assert critical[0]["resource"]["id"].startswith("api.endpoint:")
    assert {"id": "api:Commerce API", "relation": "part_of"} in critical[0]["related_resources"]
    # same factor count as SARIF: nothing is dropped
    code = main(["discover", SPEC, "--sarif"])
    results = json.loads(capsys.readouterr().out)["runs"][0]["results"]
    assert len(results) == len(doc["findings"])


def test_discover_fail_on_and_missing_spec(capsys, tmp_path):
    assert main(["discover", SPEC, "--paif", "--output", str(tmp_path / "a.json")]) == 1
    assert main(["discover", str(tmp_path / "nope.yaml"), "--paif"]) == 2
    assert "nope.yaml" in capsys.readouterr().err
    # without --paif, the existing exit codes are unchanged
    assert main(["discover", str(tmp_path / "nope.yaml")]) == 1


def test_diff_marks_removals_as_breaking(capsys, tmp_path):
    new = tmp_path / "v2.yaml"
    new.write_text(Path(SPEC).read_text().replace("/api/v1/refunds:", "/api/v2/refunds:"))
    code, doc = _run(capsys, "diff", SPEC, str(new), "--paif")
    _validate(doc)
    rules = {(f["rule_id"], f["resource"]["id"]) for f in doc["findings"]}
    removed = [r for r in rules if r[0] == "API.DRIFT.ENDPOINT_REMOVED"]
    assert removed and all("/api/v1/refunds" in r[1] for r in removed)
    assert code == 1  # a removal is high


def test_report_shadow_and_zombie_endpoints(capsys, tmp_path):
    log = tmp_path / "access.ndjson"
    log.write_text(
        "\n".join(
            json.dumps(r)
            for r in [
                {
                    "time": "2026-12-14T10:00:00Z",
                    "method": "GET",
                    "path": "/api/v1/orders/7",
                    "status": 200,
                },
                {
                    "time": "2026-12-14T10:00:01Z",
                    "method": "GET",
                    "path": "/internal/export",
                    "status": 200,
                },
            ]
        )
    )
    _, doc = _run(capsys, "report", SPEC, str(log), "--paif", "--fail-on", "never")
    _validate(doc)
    shadow = [f for f in doc["findings"] if f["rule_id"] == "API.LIFECYCLE.SHADOW"]
    assert [f["resource"]["id"] for f in shadow] == ["api.endpoint:GET /internal/export"]
    assert any(f["rule_id"] == "API.LIFECYCLE.ZOMBIE" for f in doc["findings"])
    assert any(c["stage"] == "input" for c in doc["counts"])


def test_lint_and_active_mappings():
    doc = paif_report.new_document(["pyapicheck"], [])
    paif_report.add_lint(
        doc,
        {
            "tool": "spectral",
            "findings": [
                {
                    "code": "operation-tags",
                    "message": "Operation must have tags",
                    "severity": 1,
                    "path": ["paths", "/a", "get"],
                    "range": {"start": {"line": 9}},
                },
                {"code": "oas3-schema", "message": "bad", "severity": 0, "path": ["info"]},
            ],
        },
        spec="api.yaml",
    )
    paif_report.add_active(
        doc,
        [{"method": "GET", "path": "/a", "check": "not_a_server_error", "message": "500"}],
        [{"label": "POST /b", "message": "timeout"}],
        base_url="http://localhost:8000",
    )
    found = {(f["rule_id"], f["severity"]) for f in doc.findings}
    assert ("API.LINT.OPERATION_TAGS", "medium") in found
    assert ("API.LINT.OAS3_SCHEMA", "high") in found
    assert ("API.ACTIVE.FAILURE", "high") in found
    assert ("API.ACTIVE.ERROR", "medium") in found
    lint = next(f for f in doc.findings if f["rule_id"] == "API.LINT.OPERATION_TAGS")
    assert lint["resource"]["location"]["line"] == 10
    _validate(doc.to_dict())
