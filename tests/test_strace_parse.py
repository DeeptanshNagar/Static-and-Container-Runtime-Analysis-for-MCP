from pathlib import Path

import pytest

from scram.strace_parse import decode_cstring, parse_trace, split_call

FIX = Path(__file__).parent / "fixtures"


def load(name):
    return parse_trace((FIX / name).read_text())


def test_stealer_log_merges_unfinished_and_resumed_by_pid():
    obs, problems = load("stealer.trace")
    assert problems == []
    key = [o for o in obs if o.path == "/root/.ssh/id_rsa"]
    assert len(key) == 1
    k = key[0]
    assert (k.kind, k.pid, k.ret, k.ts) == ("open", 8, 3, 1733300001.5)
    assert k.raw[0].endswith("<unfinished ...>") and "<... openat resumed>) = 3" in k.raw[1]
    dyn = [o for o in obs if o.path == "/usr/local/lib/python3.12/lib-dynload"][0]
    assert (dyn.pid, dyn.ret) == (7, 4)          # not mixed up with pid 8's resume
    assert "O_DIRECTORY" in dyn.flags


def test_failed_open_keeps_return_value_and_errno():
    obs, _ = load("stealer.trace")
    hist = [o for o in obs if o.path == "/usr/local/bin/pyvenv.cfg"][0]
    assert (hist.ret, hist.errno) == (-1, "ENOENT")


def test_relative_path_is_kept_as_written():
    obs, _ = load("stealer.trace")
    assert any(o.path == "data/notes.txt" for o in obs)


def test_launcher_exec_is_marked_and_only_it():
    obs, _ = load("spawner.trace")
    execs = [o for o in obs if o.kind == "exec"]
    assert len(execs) == 5
    assert execs[0].launcher is True and execs[0].argv == ["python3", "-u", "/app/server.py"]
    assert all(not e.launcher for e in execs[1:])


def test_failed_exec_attempts_are_observations():
    obs, _ = load("spawner.trace")
    ids = [o for o in obs if o.kind == "exec" and o.argv == ["id"]]
    assert [(o.filename, o.ret, o.errno) for o in ids] == [
        ("/usr/local/sbin/id", -1, "ENOENT"), ("/usr/local/bin/id", -1, "ENOENT"),
        ("/usr/sbin/id", -1, "ENOENT"), ("/usr/bin/id", 0, None)]


def test_signal_and_exit_lines_are_ignored():
    obs, problems = load("spawner.trace")
    assert problems == [] and all(o.kind in ("open", "exec") for o in obs)


def test_connect_families_addresses_ports():
    obs, problems = load("network.trace")
    assert problems == []
    got = [(o.family, o.address, o.port, o.ret, o.errno) for o in obs if o.kind == "connect"]
    assert got == [
        ("AF_UNIX", "/var/run/nscd/socket", None, -1, "ENOENT"),
        ("AF_INET", "127.0.0.11", 53, 0, None),
        ("AF_INET", "172.18.0.2", 8080, 0, None),
        ("AF_INET", "1.1.1.1", 80, -1, "ENETUNREACH"),
        ("AF_INET6", "2606:4700::1111", 443, -1, "ENETUNREACH"),
        ("AF_INET", "10.9.9.9", 443, None, None),   # never returned: process killed
    ]


def test_edge_cases_escapes_commas_and_problems():
    obs, problems = load("edge.trace")
    paths = [o.path for o in obs if o.kind == "open"]
    assert paths == ['/tmp/we"ird, (name)é', "/tmp/tab\there\\back"]
    sh = [o for o in obs if o.kind == "exec"][1]
    assert sh.argv == ["/bin/sh", "-c", 'echo "a, b" > /tmp/x']
    assert all(o.pid is None for o in obs)       # no pid prefix is fine
    assert len(problems) == 2
    assert any("garbage" in p for p in problems)
    assert any("resumed without unfinished" in p for p in problems)


def test_unparseable_traced_line_is_a_problem_not_silence():
    obs, problems = parse_trace('7 1.0 openat(AT_FDCWD, NOT_A_STRING, O_RDONLY) = 3\n')
    assert obs == [] and problems and "could not parse openat" in problems[0]


@pytest.mark.parametrize("raw,expected", [
    (r"abc", "abc"), (r"a\"b", 'a"b'), (r"\x41\102", "AB"), (r"\303\251", "é"), (r"a\\b", "a\\b")])
def test_decode_cstring(raw, expected):
    assert decode_cstring(raw) == expected


def test_split_call_respects_nesting():
    name, args, rest = split_call('f(1, {a=b, c=d}, ["x,y", "z"], "q)") = 0')
    assert name == "f" and args == ["1", "{a=b, c=d}", '["x,y", "z"]', '"q)"'] and rest == " = 0"


def test_raw_lines_are_exact_copies_of_the_log():
    text = (FIX / "network.trace").read_text()
    obs, _ = parse_trace(text)
    lines = set(text.splitlines())
    assert all(r in lines for o in obs for r in o.raw)
