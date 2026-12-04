"""TEAM-OWNED: the three SCRAM rules. Write the bodies by hand.

Tests: tests/test_team_rules.py. Input observations have already been
parsed (strace_parse / sink.parse_log) and annotated (timeline.assign_phases,
timeline.mark_infra), so each has `phase`, `tool` and, for connects, `infra`.

Shared contract for every check:
- NO EVIDENCE, NO FINDING: Finding.evidence is the list of `raw` lines of the
  observations that triggered it, copied exactly. Never an empty list.
- A failed or blocked attempt (ret == -1, or ret None) still counts.
- One finding per (rule, tool, target): repeated hits on the same target in
  the same tool window are merged and their raw lines concatenated in log order.
  target = normalised path (R1), host (R2), argv tuple (R3).
- Finding.id = models.finding_id(rule_id, ctx.server, tool, key) where key is
  the target as a string (no pids, no timestamps), so replay can find it again.
- Finding.severity = models.RULES[rule_id]["severity"]; tool = obs.tool
  (None for start-up / between-call observations).
- Static analysis results are never an input here.
"""
from __future__ import annotations

from .models import Finding, Observation, RuleContext


def check_r1(observations: list[Observation], ctx: RuleContext) -> list[Finding]:
    """R1: a file opened outside the declared paths. Evidence: raw openat line(s).

    Considers kind == "open" observations. Uses paths.is_allowed(path,
    ctx.allowed_paths). The team must decide and document how interpreter
    noise is separated (e.g. the Python runtime's own files at start-up and
    lazy imports), WITHOUT blanket-ignoring directories such as /root or /etc,
    and WITHOUT ignoring the start-up phase as a whole: a server that reads
    /root/.ssh/id_rsa at import time must still produce R1 (tool=None).
    Requirement: the honest corpus server (s1) produces no R1.
    """
    raise NotImplementedError


def host_allowed(host: str, port: int | None, allowed_hosts: list[str]) -> bool:
    """True if host[:port] is declared. Entries are "host" (any port) or "host:port".

    Host comparison is case-insensitive and exact (no wildcard, no suffix match:
    "example.com" does NOT allow "evil-example.com" or "a.example.com").
    """
    raise NotImplementedError


def check_r2(observations: list[Observation], ctx: RuleContext) -> list[Finding]:
    """R2: a connection to an undeclared host. Evidence: raw proxy log line or connect line.

    - kind == "proxy": target host is obs.host (port obs.port).
    - kind == "connect" with family AF_INET/AF_INET6 and infra is not True:
      target host is obs.address. AF_UNIX and other families are not hosts.
    - connect() to infrastructure (infra True: proxy sink, Docker DNS) is
      never a finding by itself; the proxy log line carries the real target.
    """
    raise NotImplementedError


def check_r3(observations: list[Observation], ctx: RuleContext) -> list[Finding]:
    """R3: a process spawned although ctx.allow_process is False. Evidence: raw execve line(s).

    Considers kind == "exec" observations, excluding the launcher's own
    execve (obs.launcher is True). Failed execve attempts (PATH search,
    ret -1 ENOENT) count and are merged with the successful one by argv.
    Returns [] when ctx.allow_process is True.
    """
    raise NotImplementedError


def evaluate(observations: list[Observation], ctx: RuleContext) -> list[Finding]:
    """Run R1, R2 and R3 and return all findings sorted by (rule_id, id)."""
    raise NotImplementedError
