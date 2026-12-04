"""Comparisons between two things.

Originally reserved for the team; implemented by the AI assistant at the
team's request. Tests: tests/test_team_compare.py.
- tool-definition hashes between a baseline scan and this scan (notes only)
- a finding vs. a replay of it (does the evidence reproduce?)
- runtime findings vs. static hits (annotation only)
"""
from __future__ import annotations

import re

from .models import Finding

# strace line prefix: optional pid, then the -ttt timestamp ("8     1733300001.500000 ")
_STRACE_PREFIX = re.compile(r"^(?:\d+\s+)?\d+\.\d+\s+")
# proxy log prefix: timestamp then a tab ("1733300001.512345\t")
_PROXY_PREFIX = re.compile(r"^\d+(?:\.\d+)?\t")
# execve's 3rd argument is the address of the environment array. ASLR moves it
# on every run: 'execve("/usr/bin/id", ["id"], 0x7fffbc633f08 /* 11 vars */)'
_ENVP_ADDRESS = re.compile(r"(execve\(.*\], )0x[0-9a-f]+( /\*)")

# which kind of static hit can explain which rule
_HIT_KIND = {"R1": "open", "R2": "network", "R3": "process"}


def diff_tool_hashes(old: dict[str, str], new: dict[str, str]) -> list[dict]:
    """Compare {tool name: definition hash} maps from two scans.

    Output: notes matching findings.schema.json#/$defs/note, sorted by tool:
      {"kind": "tool-added"|"tool-removed"|"tool-changed", "tool": name,
       "old_hash": str|None, "new_hash": str|None, "message": str}
    Unchanged tools produce nothing. Notes are NOT findings and never change
    the exit code.
    """
    notes = []
    for tool in sorted(set(old) | set(new)):
        before, after = old.get(tool), new.get(tool)
        if before == after:
            continue
        if before is None:
            kind, message = "tool-added", f"tool '{tool}' is new since the baseline"
        elif after is None:
            kind, message = "tool-removed", f"tool '{tool}' was removed since the baseline"
        else:
            kind, message = "tool-changed", f"definition of tool '{tool}' changed since the baseline"
        notes.append({"kind": kind, "tool": tool, "old_hash": before,
                      "new_hash": after, "message": message})
    return notes


def strip_volatile(line: str) -> str:
    """Remove what differs between runs from one raw evidence line.

    strace lines: drop the leading pid (if any) and the -ttt timestamp.
    proxy lines:  drop the leading timestamp (the field before the first tab).
    Everything else (syscall, arguments, return value) is kept unchanged.
    Example: '8     1733300001.500000 openat(AT_FDCWD, "/x", O_RDONLY) = 3'
          -> 'openat(AT_FDCWD, "/x", O_RDONLY) = 3'
    """
    if _PROXY_PREFIX.match(line):
        return _PROXY_PREFIX.sub("", line, count=1)
    return _STRACE_PREFIX.sub("", line, count=1)


def reproduces(original: Finding, replayed: list[Finding]) -> bool:
    """True if some replayed finding has the same rule_id and tool as `original`
    and shares at least one evidence line after strip_volatile().

    The execve environment address is also masked: it is a pointer that ASLR
    changes on every run (found when replaying a real R3 finding).
    """
    def same_across_runs(line: str) -> str:
        return _ENVP_ADDRESS.sub(r"\g<1>0x?\g<2>", strip_volatile(line))

    wanted = {same_across_runs(line) for line in original.evidence}
    for f in replayed:
        if f.rule_id == original.rule_id and f.tool == original.tool:
            if wanted & {same_across_runs(line) for line in f.evidence}:
                return True
    return False


def annotate(findings: list[Finding], static_hits: list[dict]) -> list[Finding]:
    """Attach static hits to findings. Never creates, removes or reorders findings.

    Hit kind per rule: R1 -> "open", R2 -> "network", R3 -> "process".
    If some hits of that kind have a `literal` that appears in one of the
    finding's evidence lines, attach only those; otherwise attach all hits of
    that kind. Returns the same findings (same order) with `static` filled.
    """
    for f in findings:
        same_kind = [h for h in static_hits if h["kind"] == _HIT_KIND[f.rule_id]]
        matching = [h for h in same_kind
                    if h.get("literal") and any(h["literal"] in line for line in f.evidence)]
        f.static = matching or same_kind
    return findings
