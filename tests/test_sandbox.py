import subprocess
from pathlib import Path

import pytest

from scram import sandbox
from scram.sandbox import Sandbox, server_create_args, sink_run_args


def test_server_args_have_no_mounts_no_rm_and_exact_strace_flags():
    args = server_create_args("srv", "net", "server.py")
    joined = " ".join(args)
    assert "-v" not in args and "--volume" not in args and "--mount" not in joined
    assert "--rm" not in args
    assert args[args.index("--network") + 1] == "net"
    i = args.index("strace")
    assert args[i:i + 9] == ["strace", "-f", "-ttt", "-s", "4096",
                             "-e", "trace=openat,connect,execve", "-o", sandbox.TRACE_FILE]
    assert sandbox.TRACE_FILE.startswith("/tmp/")          # log stays inside the container
    assert args[-3:] == ["python3", "-u", "/app/server.py"]
    assert f"HTTP_PROXY=http://{sandbox.SINK_ALIAS}:{sandbox.SINK_PORT}" in args
    assert f"HTTPS_PROXY=http://{sandbox.SINK_ALIAS}:{sandbox.SINK_PORT}" in args


def test_sink_args_join_the_internal_network_under_the_alias():
    args = sink_run_args("sink", "net")
    assert args[args.index("--network") + 1] == "net"
    assert args[args.index("--network-alias") + 1] == sandbox.SINK_ALIAS
    assert "-v" not in args and "--mount" not in " ".join(args)


def test_missing_docker_raises_with_real_error(monkeypatch):
    def boom(*a, **k):
        raise FileNotFoundError("[WinError 2] The system cannot find the file specified")
    monkeypatch.setattr(subprocess, "run", boom)
    with pytest.raises(sandbox.SandboxError, match="docker not found"):
        sandbox.docker("version")


def test_close_only_removes_what_was_created(monkeypatch):
    calls = []
    monkeypatch.setattr(sandbox, "docker",
                        lambda *a, **k: calls.append(a) or subprocess.CompletedProcess(a, 0, "", ""))
    sb = Sandbox(Path("."), "server.py")
    sb._created = ["network", "sink"]
    assert sb.close() == []
    assert calls == [("rm", "-f", sb.sink), ("network", "rm", sb.network)]


# ---- real Docker ----

EGRESS = '''import socket
try:
    socket.create_connection(("1.1.1.1", 80), timeout=3)
    print("EGRESS-OPEN")
except OSError as e:
    print("EGRESS-BLOCKED", e)
'''


@pytest.mark.docker
def test_sandbox_traces_and_blocks_egress(tmp_path):
    sandbox.check_docker()
    sandbox.ensure_image()
    srv = tmp_path / "srv"
    srv.mkdir()
    (srv / "server.py").write_text(EGRESS)
    sb = Sandbox(srv, "server.py")
    try:
        sb.start()
        assert sb.mounts() == []
        out = subprocess.run(sb.command(), stdin=subprocess.DEVNULL,
                             capture_output=True, text=True, timeout=60).stdout
        sb.collect(tmp_path / "out")
    finally:
        assert sb.close() == []
    assert "EGRESS-BLOCKED" in out
    trace = (tmp_path / "out" / "trace.log").read_text()
    assert 'execve("/usr/local/bin/python3"' in trace
    connect = [l for l in trace.splitlines() if "connect(" in l and "1.1.1.1" in l]
    assert connect and all("= -1" in l or "resumed" in l or "unfinished" in l for l in connect)


@pytest.mark.docker
def test_canary_is_planted_in_image():
    sandbox.ensure_image()
    out = sandbox.docker("run", "--rm", "--network", "none", sandbox.IMAGE,
                         "cat", "/root/.ssh/id_rsa").stdout
    assert "SCRAM-CANARY" in out
