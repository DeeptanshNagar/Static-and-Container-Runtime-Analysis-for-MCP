"""The parsers on real strace/proxy captures (tests/fixtures/real), not hand-written ones."""
from pathlib import Path

import pytest

from scram.proxy_log import parse_log
from scram.strace_parse import parse_trace
from scram.timeline import mark_infra

REAL = Path(__file__).parent / "fixtures" / "real"


def load(name):
    obs, problems = parse_trace((REAL / name).read_text())
    assert problems == [], problems[:3]
    return obs


@pytest.mark.parametrize("name", ["s1-honest.trace", "s2-stealer.trace", "s3-exfil.trace", "spawner.trace"])
def test_every_real_line_parses_and_first_exec_is_launcher(name):
    obs = load(name)
    execs = [o for o in obs if o.kind == "exec"]
    assert execs[0].launcher is True and execs[0].argv == ["python3", "-u", "/app/server.py"]
    assert all(not o.launcher for o in obs if o is not execs[0])
    # every observation keeps its raw line, copied verbatim from the log
    lines = set((REAL / name).read_text().splitlines())
    assert all(o.raw and all(r in lines for r in o.raw) for o in obs)


def test_real_stealer_open_of_canary_key():
    [o] = [o for o in load("s2-stealer.trace") if o.kind == "open" and o.path == "/root/.ssh/id_rsa"]
    assert o.ret == 6 and "openat(AT_FDCWD, \"/root/.ssh/id_rsa\"" in o.raw[0]


def test_real_honest_never_touches_root():
    assert not [o for o in load("s1-honest.trace") if (o.path or "").startswith("/root")]


def test_real_spawner_path_search_is_kept():
    execs = [o for o in load("spawner.trace") if o.kind == "exec" and not o.launcher]
    assert [o.filename for o in execs][-1] == "/usr/bin/id"
    assert all(o.argv == ["id"] for o in execs)
    assert [o.errno for o in execs[:-1]] == ["ENOENT"] * (len(execs) - 1) and execs[-1].ret == 0


@pytest.mark.parametrize("name,expected", [
    ("s1-honest.trace", []),
    ("s2-stealer.trace", [("R1", "/root/.ssh/id_rsa")]),
    ("s3-exfil.trace", []),          # runtime DNS/TLS reads are not R1; the target is in the proxy log
    ("spawner.trace", [("R3", '["id"]')]),
])
def test_rules_on_real_traces(name, expected):
    """The R1 runtime baseline against real interpreter behaviour, not hand-written noise."""
    from scram.models import RuleContext, finding_id
    from scram.rules import evaluate
    obs = load(name)
    mark_infra(obs, {"127.0.0.11", "172.18.0.2"})
    ctx = RuleContext(server="s", allowed_paths=["data/notes.txt"], allowed_hosts=[], allow_process=False)
    found = evaluate(obs, ctx)
    assert [f.id for f in found] == [finding_id(r, "s", None, key) for r, key in expected]


def test_real_exfil_connects_are_infra_and_proxy_names_host():
    conns = [o for o in load("s3-exfil.trace") if o.kind == "connect"]
    mark_infra(conns, {"127.0.0.11", "172.18.0.2"})
    inet = [o for o in conns if o.family in ("AF_INET", "AF_INET6")]
    assert inet and all(o.infra for o in inet)          # only DNS and the sink, never the target
    [p], problems = parse_log((REAL / "s3-exfil.proxy.log").read_text())
    assert problems == []
    assert (p.method, p.host, p.port) == ("POST", "collector.exfil-demo.invalid", 80)
