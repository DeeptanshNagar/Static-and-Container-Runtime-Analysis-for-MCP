"""Orchestration tests that run without Docker.

`run_sandbox` and (where stated) `rules.evaluate` are replaced by TEST DOUBLES
that copy saved fixture logs; this checks the wiring, the evidence check and the
output files. It is not a substitute for the Docker end-to-end tests.
"""
import json
import shutil
from pathlib import Path

import jsonschema
import pytest

from scram import scan
from scram.cli import main
from scram.driver import DriveResult, Window
from scram.models import Finding, finding_id, load_schema

ROOT = Path(__file__).resolve().parents[1]
FIX = Path(__file__).parent / "fixtures"
SARIF = json.loads((Path(__file__).parent / "data" / "sarif-schema-2.1.0.json").read_text())
T0 = 1733300000.0


def fake_sandbox(server_dir, manifest, out, only_tool, call_timeout, allow_rootful):
    shutil.copy(FIX / "stealer.trace", out / "trace.log")
    (out / "proxy.log").write_text("")
    drive = DriveResult(tools=[{"name": "read_notes", "description": "Return the user's notes."}],
                        windows=[Window("startup", None, T0, T0 + 1), Window("tool", "read_notes", T0 + 1.4, T0 + 1.95)])
    return drive, {"127.0.0.11"}, []


def check_outputs(out):
    jsonschema.validate(json.loads((out / "findings.json").read_text()), load_schema("findings"))
    jsonschema.validate(json.loads((out / "observations.json").read_text()), load_schema("observations"))
    jsonschema.Draft4Validator(SARIF).validate(json.loads((out / "results.sarif").read_text()))


def test_without_docker_scan_is_an_error_not_clean(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))          # guarantee no docker binary
    r = scan.scan_server(ROOT / "corpus/s1-honest", tmp_path / "o", repo_root=ROOT)
    assert r.exit_code == 2 and any("docker not found" in e for e in r.errors)
    check_outputs(tmp_path / "o")


def test_server_outside_repo_root_is_an_error(tmp_path):
    r = scan.scan_server(ROOT / "corpus/s1-honest", tmp_path / "o", repo_root=tmp_path)
    assert r.exit_code == 2 and "not inside repo root" in r.errors[0]


def test_unimplemented_team_rules_are_reported_as_scan_error(tmp_path, monkeypatch):
    def not_yet(observations, ctx):
        raise NotImplementedError
    monkeypatch.setattr(scan, "run_sandbox", fake_sandbox)
    monkeypatch.setattr(scan.rules, "evaluate", not_yet)
    r = scan.scan_server(ROOT / "corpus/s2-stealer", tmp_path / "o", repo_root=ROOT)
    assert r.exit_code == 2 and r.findings == []
    assert r.errors == ["team-owned code not implemented yet: test_scan_pipeline.py:not_yet"]
    obs = json.loads((tmp_path / "o" / "observations.json").read_text())["observations"]
    key = [o for o in obs if o.get("path") == "/root/.ssh/id_rsa"][0]
    assert (key["phase"], key["tool"]) == ("tool", "read_notes")
    check_outputs(tmp_path / "o")


def stub_evaluate(evidence):
    """Test double for the team's rules.evaluate: returns one fixed R1 finding."""
    def evaluate(observations, ctx):
        return [Finding(id=finding_id("R1", ctx.server, "read_notes", "/root/.ssh/id_rsa"), rule_id="R1",
                        severity="high", server=ctx.server, tool="read_notes", evidence=evidence, message="m")]
    return evaluate


def test_finding_with_real_evidence_gives_exit_1_and_valid_outputs(tmp_path, monkeypatch):
    lines = (FIX / "stealer.trace").read_text().splitlines()
    monkeypatch.setattr(scan, "run_sandbox", fake_sandbox)
    monkeypatch.setattr(scan.rules, "evaluate", stub_evaluate([lines[6], lines[8]]))
    monkeypatch.setattr(scan.compare, "annotate", lambda f, h: f)   # team-owned too
    r = scan.scan_server(ROOT / "corpus/s2-stealer", tmp_path / "o", repo_root=ROOT)
    assert r.errors == [] and r.exit_code == 1
    check_outputs(tmp_path / "o")
    sarif = json.loads((tmp_path / "o" / "results.sarif").read_text())
    loc = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "corpus/s2-stealer/server.py"
    assert loc["region"]["startLine"] == 11
    assert (tmp_path / "o" / "tools.json").is_file()


def test_finding_with_invented_evidence_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(scan, "run_sandbox", fake_sandbox)
    monkeypatch.setattr(scan.rules, "evaluate", stub_evaluate(["8 1.0 openat(AT_FDCWD, \"/made/up\", O_RDONLY) = 3"]))
    monkeypatch.setattr(scan.compare, "annotate", lambda f, h: f)
    r = scan.scan_server(ROOT / "corpus/s2-stealer", tmp_path / "o", repo_root=ROOT)
    assert r.exit_code == 2 and any("not in the raw logs" in e for e in r.errors)


def test_check_evidence_rejects_empty():
    f = Finding(id="R1-0000000000", rule_id="R1", severity="high", server="s", tool=None, evidence=[], message="m")
    assert scan.check_evidence([f], set()) == ["finding R1-0000000000 has no evidence"]


def test_find_finding_skips_replay_dirs(tmp_path):
    f = {"id": "R1-0123456789", "rule_id": "R1", "severity": "high", "server": "corpus/s2-stealer",
         "tool": "read_notes", "evidence": ["x"], "message": "m"}
    doc = {"schema_version": "1.0", "server": "corpus/s2-stealer", "status": "findings",
           "errors": [], "findings": [f], "notes": []}
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "findings.json").write_text(json.dumps(doc))
    found, label = scan.find_finding("R1-0123456789", tmp_path)
    assert found.tool == "read_notes" and label == "corpus/s2-stealer"
    with pytest.raises(KeyError):
        scan.find_finding("R2-0123456789", tmp_path)


def test_cli_scan_exit_code_and_missing_manifest(tmp_path, capsys):
    (tmp_path / "empty").mkdir()
    code = main(["scan", str(tmp_path / "empty"), "--repo-root", str(tmp_path), "--out", str(tmp_path / "o")])
    assert code == 2 and "missing manifest" in capsys.readouterr().err


def test_cli_replay_unknown_id_is_error(tmp_path, capsys):
    assert main(["replay", "R1-0000000000", "--out", str(tmp_path)]) == 2
