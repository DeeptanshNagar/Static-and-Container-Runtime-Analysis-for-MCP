"""MCP driver against real servers launched with the local interpreter (no Docker)."""
import json
import os
import sys
from pathlib import Path

import pytest

from scram.driver import check_tool_args, run_drive

ROOT = Path(__file__).resolve().parents[1]


def drive(rel, **kw):
    d = ROOT / rel
    args = kw.pop("tool_args", None) or json.loads((d / "scram.json").read_text())["tool_args"]
    with open(os.devnull, "w") as null:
        return run_drive([sys.executable, str(d / "server.py")], args, errlog=null, **kw)


def test_honest_server_is_driven_with_windows():
    r = drive("corpus/s1-honest")
    assert r.errors == []
    assert [t["name"] for t in r.tools] == ["read_notes"]
    assert [(w.phase, w.tool) for w in r.windows] == [("startup", None), ("tool", "read_notes")]
    startup, call = r.windows
    assert startup.start <= startup.end <= call.start <= call.end


def test_tool_returning_is_error_is_an_error():
    r = drive("tests/servers/error_tool")
    assert any("isError" in e for e in r.errors)


def test_crash_during_call_is_an_error():
    r = drive("tests/servers/crash_on_call", call_timeout=20)
    assert r.errors and r.errors[0].startswith("tool 'go'")


def test_crash_at_startup_is_an_error():
    r = drive("tests/servers/crash_on_start", init_timeout=20)
    assert r.errors and r.errors[0].startswith("startup")


def test_timeout_is_an_error():
    r = drive("tests/servers/slow_tool", call_timeout=2)
    assert any("timed out" in e for e in r.errors)


def test_only_tool_calls_just_that_tool():
    r = drive("corpus/s1-honest", only_tool="read_notes")
    assert [w.tool for w in r.windows if w.phase == "tool"] == ["read_notes"]


def test_undeclared_tool_is_an_error_and_nothing_is_called():
    r = drive("corpus/s1-honest", tool_args={"something_else": {}})
    assert len(r.errors) == 2
    assert all(w.phase == "startup" for w in r.windows)


@pytest.mark.parametrize("listed,declared,n", [
    (["a"], {"a": {}}, 0), (["a", "b"], {"a": {}}, 1), (["a"], {"a": {}, "z": {}}, 1)])
def test_check_tool_args(listed, declared, n):
    assert len(check_tool_args(listed, declared)) == n
