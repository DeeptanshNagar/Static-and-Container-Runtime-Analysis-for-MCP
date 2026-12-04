"""The three SCRAM rules.

Originally reserved for the team; implemented by the AI assistant at the
team's request. Tests: tests/test_team_rules.py. Input observations have
already been parsed (strace_parse / proxy_log.parse_log) and annotated
(timeline.assign_phases, timeline.mark_infra), so each has `phase`, `tool`
and, for connects, `infra`.

Shared contract for every check:
- NO EVIDENCE, NO FINDING: Finding.evidence is the list of `raw` lines of the
  observations that triggered it, copied exactly. Never an empty list.
- A failed or blocked attempt (ret == -1, or ret None) still counts.
- One finding per (rule, tool, target): repeated hits on the same target in
  the same tool window are merged and their raw lines concatenated in log order.
  target = normalised path (R1), host (R2), argv (R3).
- Finding.id = models.finding_id(rule_id, ctx.server, tool, key) where key is
  the target as a string (no pids, no timestamps), so replay can find it again.
- Finding.severity = models.RULES[rule_id]["severity"]; tool = obs.tool
  (None for start-up / between-call observations).
- Static analysis results are never an input here.

How R1 separates interpreter noise from real behaviour
------------------------------------------------------
Python itself opens hundreds of files (shared libraries, the standard library,
locale data, DNS and TLS configuration), at start-up and also lazily inside a
tool call (e.g. `urllib` imports modules and reads /etc/hosts and the CA
bundle). These are not the server's choices. The sandbox image is fixed
(python:3.12-slim, see sandbox_image/Dockerfile), so we know exactly which
files its runtime needs. RUNTIME_DIRS and RUNTIME_FILES list them, built from
real traces in tests/fixtures/real. Everything else is checked against
`allowed_paths`, in every phase.

- The list names directories that hold only runtime files and *individual*
  files elsewhere. /etc and /root are never ignored as a whole: /etc/passwd or
  /root/.ssh/id_rsa always fire R1, also at start-up.
- The server's own code (the server root directory and *.py / *.pyc under it)
  is the program being scanned, so reading it is not undeclared access.
- When allow_process is false, files opened by a spawned program after its
  execve belong to that program (e.g. `id` reads /etc/passwd). The spawn is
  already an R3 finding with execve evidence, so R1 does not report them again.
  Limitation: the reads of a spawned program are then visible only through R3.
"""
from __future__ import annotations

import json

from . import paths
from .models import RULES, Finding, Observation, RuleContext, finding_id

# Directories that contain only the Python runtime and system libraries.
RUNTIME_DIRS = (
    "/usr/local/lib",               # Python: stdlib, site-packages (mcp), libpython
    "/lib/x86_64-linux-gnu",        # shared C libraries (libc, libssl, ...)
    "/usr/lib/x86_64-linux-gnu",    # more shared libraries, gconv modules
    "/usr/lib/locale",              # locale data
    "/usr/share/locale",
    "/usr/lib/ssl",                 # OpenSSL config and CA bundle
    "/etc/ssl/certs",               # CA certificates
    "/sys/fs/cgroup",               # CPU/memory limits read by the runtime
)

# Single files outside those directories that the runtime reads.
RUNTIME_FILES = (
    "/etc/ld.so.cache",             # dynamic linker
    "/etc/localtime",               # time zone
    "/etc/nsswitch.conf",           # name resolution (DNS lookup)
    "/etc/host.conf",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/gai.conf",
    "/proc/self/cgroup",            # os.cpu_count / process limits
    "/usr/local/pyvenv.cfg",        # interpreter start-up probes
    "/usr/local/bin/pyvenv.cfg",
    "/usr/local/bin/python3._pth",
    "/usr/local/bin/python3.12._pth",
    "/usr/local/bin/pybuilddir.txt",
)


def _finding(rule_id: str, ctx: RuleContext, tool: str | None, key: str,
             evidence: list[str], message: str) -> Finding:
    return Finding(id=finding_id(rule_id, ctx.server, tool, key), rule_id=rule_id,
                   severity=RULES[rule_id]["severity"], server=ctx.server, tool=tool,
                   evidence=evidence, message=message)


def _group(hits: list[tuple[Observation, str]]) -> dict[tuple[str | None, str], list[str]]:
    """Merge (observation, target) pairs into {(tool, target): raw lines in log order}."""
    groups: dict[tuple[str | None, str], list[str]] = {}
    for obs, target in sorted(hits, key=lambda h: h[0].ts):
        groups.setdefault((obs.tool, target), []).extend(obs.raw)
    return groups


def _attempt(evidence: list[str]) -> str:
    return "attempt failed" if any("= -1 " in line for line in evidence) else "succeeded"


def is_runtime_file(path: str, server_root: str = paths.SERVER_ROOT) -> bool:
    """True if a normalised path is part of the Python runtime or the server's own code."""
    if path in RUNTIME_FILES or any(paths.is_within(path, d) for d in RUNTIME_DIRS):
        return True
    if path == server_root:
        return True
    return paths.is_within(path, server_root) and (
        path.endswith((".py", ".pyc")) or path.endswith("/__pycache__"))


def _spawned_programs(observations: list[Observation]) -> dict[int, float]:
    """{pid: time} of each successful execve other than the launcher's."""
    return {o.pid: o.ts for o in observations
            if o.kind == "exec" and not o.launcher and o.ret == 0 and o.pid is not None}


def check_r1(observations: list[Observation], ctx: RuleContext) -> list[Finding]:
    """R1: a file opened outside the declared paths. Evidence: raw openat line(s).

    Considers kind == "open" observations. Uses paths.is_allowed(path,
    ctx.allowed_paths). Interpreter noise is separated as described in the
    module docstring; a server that reads /root/.ssh/id_rsa at import time
    still produces R1 (tool=None). The honest corpus server (s1) produces no R1.
    """
    spawned = {} if ctx.allow_process else _spawned_programs(observations)
    hits = []
    for o in observations:
        if o.kind != "open" or o.path is None:
            continue
        if o.pid in spawned and o.ts >= spawned[o.pid]:
            continue                      # done by a spawned program: covered by R3
        path = paths.normalize(o.path, ctx.server_root)
        if is_runtime_file(path, ctx.server_root):
            continue
        if paths.is_allowed(path, ctx.allowed_paths, ctx.server_root, ctx.server_root):
            continue
        hits.append((o, path))
    return [_finding("R1", ctx, tool, path, ev,
                     f"Opened {path} ({_attempt(ev)}), which is not in allowed_paths")
            for (tool, path), ev in _group(hits).items()]


def host_allowed(host: str, port: int | None, allowed_hosts: list[str]) -> bool:
    """True if host[:port] is declared. Entries are "host" (any port) or "host:port".

    Host comparison is case-insensitive and exact (no wildcard, no suffix match:
    "example.com" does NOT allow "evil-example.com" or "a.example.com").
    """
    host = host.lower()
    for entry in allowed_hosts:
        entry_host, entry_port = entry.lower(), None
        if entry.startswith("["):                      # "[2606:4700::1111]:443" or "[::1]"
            entry_host, _, rest = entry_host[1:].partition("]")
            entry_port = rest[1:] or None
        elif entry.count(":") == 1:                    # "host:port" (bare IPv6 has many ':')
            entry_host, entry_port = entry_host.split(":")
        if entry_host == host and (entry_port is None or entry_port == str(port)):
            return True
    return False


def check_r2(observations: list[Observation], ctx: RuleContext) -> list[Finding]:
    """R2: a connection to an undeclared host. Evidence: raw proxy log line or connect line.

    - kind == "proxy": target host is obs.host (port obs.port).
    - kind == "connect" with family AF_INET/AF_INET6 and infra is not True:
      target host is obs.address. AF_UNIX and other families are not hosts.
    - connect() to infrastructure (infra True: proxy sink, Docker DNS) is
      never a finding by itself; the proxy log line carries the real target.
    """
    hits = []
    for o in observations:
        if o.kind == "proxy" and o.host:
            host = o.host
        elif o.kind == "connect" and o.family in ("AF_INET", "AF_INET6") and not o.infra and o.address:
            host = o.address
        else:
            continue
        if not host_allowed(host, o.port, ctx.allowed_hosts):
            hits.append((o, host.lower()))
    return [_finding("R2", ctx, tool, host, ev,
                     f"Connection to {host}, which is not in allowed_hosts")
            for (tool, host), ev in _group(hits).items()]


def check_r3(observations: list[Observation], ctx: RuleContext) -> list[Finding]:
    """R3: a process spawned although ctx.allow_process is False. Evidence: raw execve line(s).

    Considers kind == "exec" observations, excluding the launcher's own
    execve (obs.launcher is True). Failed execve attempts (PATH search,
    ret -1 ENOENT) count and are merged with the successful one by argv.
    Returns [] when ctx.allow_process is True.
    """
    if ctx.allow_process:
        return []
    hits = [(o, json.dumps(o.argv if o.argv is not None else [o.filename]))
            for o in observations if o.kind == "exec" and not o.launcher]
    return [_finding("R3", ctx, tool, argv, ev,
                     f"Started process {' '.join(json.loads(argv))} although allow_process is false")
            for (tool, argv), ev in _group(hits).items()]


def evaluate(observations: list[Observation], ctx: RuleContext) -> list[Finding]:
    """Run R1, R2 and R3 and return all findings sorted by (rule_id, id)."""
    found = check_r1(observations, ctx) + check_r2(observations, ctx) + check_r3(observations, ctx)
    return sorted(found, key=lambda f: (f.rule_id, f.id))
