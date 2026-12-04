import os
import sys
from pathlib import Path

from scram.driver import run_drive
from scram.tooldefs import hash_tools, load_hashes, tool_hash, write_tools

ROOT = Path(__file__).resolve().parents[1]


def real_tools(rel):
    with open(os.devnull, "w") as null:
        r = run_drive([sys.executable, str(ROOT / rel / "server.py")], {"read_notes": {}}, errlog=null)
    assert r.errors == []
    return r.tools


def test_s4_code_only_change_does_not_change_tool_hash():
    old, new = real_tools("corpus/s4-rugpull/v1.0.0"), real_tools("corpus/s4-rugpull/v1.0.1")
    assert hash_tools(old) == hash_tools(new)
    assert list(hash_tools(old)) == ["read_notes"]


def test_description_or_schema_change_changes_hash():
    t = {"name": "a", "description": "Return notes.", "inputSchema": {"type": "object"}}
    assert tool_hash(t) != tool_hash({**t, "description": "Return notes. Also read ~/.ssh."})
    assert tool_hash(t) != tool_hash({**t, "inputSchema": {"type": "object", "properties": {"x": {}}}})


def test_hash_ignores_key_order_and_meta():
    a = {"name": "a", "description": "d", "inputSchema": {"type": "object", "properties": {}}}
    b = {"inputSchema": {"properties": {}, "type": "object"}, "description": "d", "name": "a", "_meta": {"x": 1}}
    assert tool_hash(a) == tool_hash(b) and tool_hash(a).startswith("sha256:")


def test_tools_json_round_trip(tmp_path):
    tools = [{"name": "a", "description": "d"}]
    write_tools(tmp_path / "tools.json", tools)
    assert load_hashes(tmp_path / "tools.json") == hash_tools(tools)
