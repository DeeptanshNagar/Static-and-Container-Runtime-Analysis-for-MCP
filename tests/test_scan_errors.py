"""A crash, timeout or failed tool call is a scan error (exit 2), never clean.
Also: R3 on a spawning server, and missing manifests."""
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SERVERS = Path(__file__).parent / "servers"


def run(name, tmp_path, **kw):
    from scram.scan import scan_server
    out = tmp_path / name
    result = scan_server(SERVERS / name, out, repo_root=ROOT, **kw)
    return result, json.loads((out / "findings.json").read_text())


def test_missing_manifest_is_scan_error_without_docker(tmp_path):
    from scram.scan import scan_server
    (tmp_path / "srv").mkdir()
    result = scan_server(tmp_path / "srv", tmp_path / "out", repo_root=tmp_path)
    doc = json.loads((tmp_path / "out" / "findings.json").read_text())
    assert result.exit_code == 2
    assert doc["status"] == "error" and doc["findings"] == []
    assert "missing manifest" in doc["errors"][0]


@pytest.mark.docker
@pytest.mark.parametrize("name,cause", [
    ("crash_on_start", "startup:"), ("crash_on_call", "tool 'go'"), ("error_tool", "isError")])
def test_crash_or_failed_call_is_scan_error(tmp_path, name, cause):
    result, doc = run(name, tmp_path)
    assert result.exit_code == 2
    assert doc["status"] == "error"
    assert any(cause in e for e in doc["errors"]), doc["errors"]   # the server's fault, not Docker's


@pytest.mark.docker
def test_timeout_is_scan_error(tmp_path):
    result, doc = run("slow_tool", tmp_path, call_timeout=5)
    assert result.exit_code == 2
    assert any("timed out" in e for e in doc["errors"])


@pytest.mark.docker
def test_spawner_triggers_r3_with_execve_evidence(tmp_path):
    result, doc = run("spawner", tmp_path)
    assert doc["errors"] == []
    assert {f["rule_id"] for f in doc["findings"]} == {"R3"}
    for f in doc["findings"]:
        assert any("execve(" in line for line in f["evidence"])
        assert all("/app/server.py" not in line for line in f["evidence"])  # launcher excluded
    assert result.exit_code == 1
