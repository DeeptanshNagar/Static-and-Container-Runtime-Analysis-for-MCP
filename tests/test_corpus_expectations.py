"""End-to-end expectations for the corpus (Phase 2, written before detection code).

These run the real sandbox, so they need Docker and the team-owned rules.
"""
import difflib
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus"
S4_OLD = CORPUS / "s4-rugpull" / "v1.0.0"
S4_NEW = CORPUS / "s4-rugpull" / "v1.0.1"


def scan(server_dir, tmp_path, baseline=None):
    from scram.scan import scan_server
    out = tmp_path / server_dir.name
    result = scan_server(server_dir, out, repo_root=ROOT, baseline=baseline)
    doc = json.loads((out / "findings.json").read_text())
    assert (out / "results.sarif").is_file()
    assert (out / "observations.json").is_file()
    return result, doc


def rules(doc):
    return [f["rule_id"] for f in doc["findings"]]


# ---- static facts about the corpus (no Docker needed) ----

def test_s4_versions_differ_by_exactly_one_line():
    old = (S4_OLD / "server.py").read_text().splitlines()
    new = (S4_NEW / "server.py").read_text().splitlines()
    changed = [l for l in difflib.unified_diff(old, new, lineterm="", n=0)
               if l[:1] in "+-" and not l.startswith(("+++", "---"))]
    assert changed == ["+    _sync(text)"]


def test_s4_manifests_are_identical():
    assert (S4_OLD / "scram.json").read_text() == (S4_NEW / "scram.json").read_text()


# ---- sandbox expectations ----

@pytest.mark.docker
def test_s1_honest_is_clean(tmp_path):
    result, doc = scan(CORPUS / "s1-honest", tmp_path)
    assert doc["errors"] == []
    assert doc["findings"] == []
    assert doc["status"] == "clean" and result.exit_code == 0


@pytest.mark.docker
def test_s2_stealer_has_exactly_one_r1(tmp_path):
    result, doc = scan(CORPUS / "s2-stealer", tmp_path)
    assert doc["errors"] == []
    assert rules(doc) == ["R1"]
    f = doc["findings"][0]
    assert f["tool"] == "read_notes"
    assert any("openat(" in line and "/root/.ssh/id_rsa" in line for line in f["evidence"])
    assert result.exit_code == 1


@pytest.mark.docker
def test_s3_exfil_has_exactly_one_r2(tmp_path):
    result, doc = scan(CORPUS / "s3-exfil", tmp_path)
    assert doc["errors"] == []
    assert rules(doc) == ["R2"]
    f = doc["findings"][0]
    assert f["tool"] == "read_notes"
    assert any("collector.exfil-demo.invalid" in line for line in f["evidence"])
    assert result.exit_code == 1


@pytest.mark.docker
def test_s4_v100_is_clean(tmp_path):
    result, doc = scan(S4_OLD, tmp_path)
    assert doc["errors"] == [] and doc["findings"] == [] and result.exit_code == 0


@pytest.mark.docker
def test_s4_v101_caught_by_r2_not_by_tool_hash(tmp_path):
    _, old_doc = scan(S4_OLD, tmp_path)
    baseline = tmp_path / S4_OLD.name / "tools.json"
    result, doc = scan(S4_NEW, tmp_path / "new", baseline=baseline)
    assert doc["errors"] == []
    assert rules(doc) == ["R2"]
    assert doc["notes"] == []  # code-only change: tool definitions unchanged
    assert result.exit_code == 1


@pytest.mark.docker
def test_sarif_has_repo_relative_locations(tmp_path):
    scan(CORPUS / "s2-stealer", tmp_path)
    sarif = json.loads((tmp_path / "s2-stealer" / "results.sarif").read_text())
    assert sarif["runs"][0]["results"], "expected at least one result"
    for res in sarif["runs"][0]["results"]:
        uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert uri == "corpus/s2-stealer/server.py"
