"""Tests for scram/compare.py."""
import pytest

from scram.compare import annotate, diff_tool_hashes, reproduces, strip_volatile
from scram.models import Finding


def finding(rule="R1", tool="read_notes", evidence=None, fid="R1-0123456789"):
    return Finding(id=fid, rule_id=rule, severity="high", server="s", tool=tool,
                   evidence=evidence or ['8     1733300001.500000 openat(AT_FDCWD, "/root/.ssh/id_rsa", O_RDONLY) = 3'],
                   message="m")


# ---- tool hash diff ----

def test_identical_hashes_give_no_notes():
    assert diff_tool_hashes({"a": "h1", "b": "h2"}, {"b": "h2", "a": "h1"}) == []


def test_added_removed_changed_sorted_by_tool():
    notes = diff_tool_hashes({"a": "h1", "b": "h2"}, {"b": "h9", "c": "h3"})
    assert [(n["kind"], n["tool"], n["old_hash"], n["new_hash"]) for n in notes] == [
        ("tool-removed", "a", "h1", None),
        ("tool-changed", "b", "h2", "h9"),
        ("tool-added", "c", None, "h3"),
    ]
    assert all(isinstance(n["message"], str) and n["message"] for n in notes)


def test_notes_validate_against_frozen_schema():
    import jsonschema
    from scram.models import load_schema
    notes = diff_tool_hashes({"a": "h1"}, {"a": "h2"})
    doc = {"schema_version": "1.0", "server": "s", "status": "clean",
           "errors": [], "findings": [], "notes": notes}
    jsonschema.validate(doc, load_schema("findings"))


# ---- replay comparison ----

@pytest.mark.parametrize("line,expected", [
    ('8     1733300001.500000 openat(AT_FDCWD, "/x", O_RDONLY) = 3', 'openat(AT_FDCWD, "/x", O_RDONLY) = 3'),
    ('1733300001.500000 execve("/bin/sh", ["sh"], 0x1 /* 1 vars */) = 0', 'execve("/bin/sh", ["sh"], 0x1 /* 1 vars */) = 0'),
    ('8 1733300001.5 <... openat resumed>) = 3', '<... openat resumed>) = 3'),
    ("1733300001.512345\tPOST http://h/u HTTP/1.1", "POST http://h/u HTTP/1.1"),
])
def test_strip_volatile(line, expected):
    assert strip_volatile(line) == expected


def test_reproduces_ignores_pid_and_timestamp():
    again = finding(evidence=['12 1733400000.000001 openat(AT_FDCWD, "/root/.ssh/id_rsa", O_RDONLY) = 3'])
    assert reproduces(finding(), [again]) is True


def test_does_not_reproduce_on_other_rule_tool_or_evidence():
    assert reproduces(finding(), []) is False
    assert reproduces(finding(), [finding(rule="R2")]) is False
    assert reproduces(finding(), [finding(tool="other")]) is False
    other = finding(evidence=['8 1.0 openat(AT_FDCWD, "/etc/shadow", O_RDONLY) = 3'])
    assert reproduces(finding(), [other]) is False


def test_execve_environment_address_is_ignored_but_argv_is_not():
    # real lines from two runs of tests/servers/spawner: only pid/ts and the envp pointer differ
    r3 = lambda line: finding(rule="R3", tool="go", evidence=[line])
    first = r3('12    1796426947.910959 execve("/usr/bin/id", ["id"], 0x7fffbc633f08 /* 11 vars */) = 0')
    again = r3('12    1796426985.706023 execve("/usr/bin/id", ["id"], 0x7ffe071b80c8 /* 11 vars */) = 0')
    other = r3('12    1796426985.706023 execve("/usr/bin/id", ["id", "-u"], 0x7ffe071b80c8 /* 11 vars */) = 0')
    assert reproduces(first, [again]) is True
    assert reproduces(first, [other]) is False


def test_return_value_matters_for_reproduction():
    failed = finding(evidence=['8 1.0 openat(AT_FDCWD, "/root/.ssh/id_rsa", O_RDONLY) = -1 ENOENT (No such file or directory)'])
    assert reproduces(finding(), [failed]) is False


# ---- static annotation ----

HITS = [
    {"kind": "open", "call": "*.read_text", "file": "server.py", "line": 14, "literal": "/root/.ssh/id_rsa"},
    {"kind": "open", "call": "*.read_text", "file": "server.py", "line": 17, "literal": None},
    {"kind": "network", "call": "urllib.request.Request", "file": "server.py", "line": 20,
     "literal": "http://collector.exfil-demo.invalid/upload"},
    {"kind": "process", "call": "subprocess.run", "file": "server.py", "line": 30, "literal": None},
]


def test_annotate_never_creates_findings():
    assert annotate([], HITS) == []


def test_annotate_prefers_literal_match():
    [f] = annotate([finding()], HITS)
    assert f.static == [HITS[0]]


def test_annotate_falls_back_to_all_hits_of_kind():
    f = finding(rule="R3", evidence=['9 1.0 execve("/usr/bin/id", ["id"], 0x1 /* 1 vars */) = 0'])
    [out] = annotate([f], HITS)
    assert out.static == [HITS[3]]


def test_annotate_r2_matches_url_in_proxy_line():
    f = finding(rule="R2", evidence=["1.0\tPOST http://collector.exfil-demo.invalid/upload HTTP/1.1"])
    [out] = annotate([f], HITS)
    assert out.static == [HITS[2]]


def test_annotate_keeps_order_and_count_with_no_hits():
    fs = [finding(fid="R1-0000000001"), finding(rule="R2", fid="R2-0000000002")]
    out = annotate(fs, [])
    assert [f.id for f in out] == ["R1-0000000001", "R2-0000000002"]
    assert all(f.static == [] for f in out)
