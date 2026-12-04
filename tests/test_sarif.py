import json
from pathlib import Path

import jsonschema
import pytest

from scram.models import Finding
from scram.sarif import exit_code, to_sarif

SCHEMA = json.loads((Path(__file__).parent / "data" / "sarif-schema-2.1.0.json").read_text())

R1 = Finding(id="R1-0123456789", rule_id="R1", severity="high", server="corpus/s2-stealer",
             tool="read_notes", evidence=['8 1.5 openat(AT_FDCWD, "/root/.ssh/id_rsa", O_RDONLY) = 3'],
             message="read_notes opened /root/.ssh/id_rsa, which is not declared")
R3 = Finding(id="R3-0123456789", rule_id="R3", severity="medium", server="corpus/x",
             tool=None, evidence=['9 1.6 execve("/bin/sh", ["sh"], 0x1 /* 1 vars */) = 0'], message="m")
TOOLS = {"read_notes": {"file": "server.py", "line": 11}}


def validate(doc):
    jsonschema.Draft4Validator(SCHEMA).validate(doc)


def uri(result):
    return result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]


def test_valid_sarif_with_findings_notes_and_errors():
    note = {"kind": "tool-changed", "tool": "t", "old_hash": "a", "new_hash": "b", "message": "changed"}
    doc = to_sarif([R1, R3], "corpus/s2-stealer", "server.py", TOOLS, [note], ["boom"])
    validate(doc)
    run = doc["runs"][0]
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == ["R1", "R2", "R3"]
    assert run["invocations"][0]["executionSuccessful"] is False
    levels = [n["level"] for n in run["invocations"][0]["toolExecutionNotifications"]]
    assert levels == ["error", "note"]
    assert len(run["results"]) == 2           # notes never become results


def test_empty_scan_is_valid_sarif():
    doc = to_sarif([], "corpus/s1-honest", "server.py", {}, [], [])
    validate(doc)
    assert doc["runs"][0]["results"] == []


def test_location_uses_tool_def_line_and_is_repo_relative():
    [res] = to_sarif([R1], "corpus/s2-stealer", "server.py", TOOLS, [], [])["runs"][0]["results"]
    assert uri(res) == "corpus/s2-stealer/server.py"
    assert res["locations"][0]["physicalLocation"]["region"]["startLine"] == 11
    assert not uri(res).startswith(("/", "file:")) and ":" not in uri(res)


def test_location_prefers_static_hit():
    f = Finding(**{**R1.__dict__, "static": [{"kind": "open", "call": "*.read_text",
                                              "file": "lib/x.py", "line": 14, "literal": None}]})
    [res] = to_sarif([f], "corpus/s2-stealer", "server.py", TOOLS, [], [])["runs"][0]["results"]
    assert uri(res) == "corpus/s2-stealer/lib/x.py"
    assert res["locations"][0]["physicalLocation"]["region"]["startLine"] == 14


def test_location_falls_back_to_entrypoint():
    [res] = to_sarif([R3], "corpus/x", "main.py", TOOLS, [], [])["runs"][0]["results"]
    assert uri(res) == "corpus/x/main.py"


def test_evidence_is_carried_in_result():
    [res] = to_sarif([R1], "c", "server.py", TOOLS, [], [])["runs"][0]["results"]
    assert res["properties"]["evidence"] == R1.evidence
    assert R1.evidence[0] in res["message"]["text"]
    assert res["partialFingerprints"]["scramFindingId/v1"] == R1.id


@pytest.mark.parametrize("findings,errors,code", [
    ([], [], 0), ([R1], [], 1), ([], ["x"], 2), ([R1], ["x"], 2)])
def test_exit_codes(findings, errors, code):
    assert exit_code(findings, errors) == code


def test_schema_validation_is_not_vacuous():
    doc = to_sarif([R1], "c", "server.py", TOOLS, [], [])
    doc["runs"][0]["results"][0]["level"] = "critical"      # not a SARIF level
    with pytest.raises(jsonschema.ValidationError):
        validate(doc)
    del doc["version"]
    with pytest.raises(jsonschema.ValidationError):
        validate(doc)
