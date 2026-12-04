"""TEAM-OWNED: comparisons between two things. Write the bodies by hand.

Tests: tests/test_team_compare.py.
- tool-definition hashes between a baseline scan and this scan (notes only)
- a finding vs. a replay of it (does the evidence reproduce?)
- runtime findings vs. static hits (annotation only)
"""
from __future__ import annotations

from .models import Finding


def diff_tool_hashes(old: dict[str, str], new: dict[str, str]) -> list[dict]:
    """Compare {tool name: definition hash} maps from two scans.

    Output: notes matching findings.schema.json#/$defs/note, sorted by tool:
      {"kind": "tool-added"|"tool-removed"|"tool-changed", "tool": name,
       "old_hash": str|None, "new_hash": str|None, "message": str}
    Unchanged tools produce nothing. Notes are NOT findings and never change
    the exit code.
    """
    raise NotImplementedError


def strip_volatile(line: str) -> str:
    """Remove what differs between runs from one raw evidence line.

    strace lines: drop the leading pid (if any) and the -ttt timestamp.
    proxy lines:  drop the leading timestamp (the field before the first tab).
    Everything else (syscall, arguments, return value) is kept unchanged.
    Example: '8     1733300001.500000 openat(AT_FDCWD, "/x", O_RDONLY) = 3'
          -> 'openat(AT_FDCWD, "/x", O_RDONLY) = 3'
    """
    raise NotImplementedError


def reproduces(original: Finding, replayed: list[Finding]) -> bool:
    """True if some replayed finding has the same rule_id and tool as `original`
    and shares at least one evidence line after strip_volatile()."""
    raise NotImplementedError


def annotate(findings: list[Finding], static_hits: list[dict]) -> list[Finding]:
    """Attach static hits to findings. Never creates, removes or reorders findings.

    Hit kind per rule: R1 -> "open", R2 -> "network", R3 -> "process".
    If some hits of that kind have a `literal` that appears in one of the
    finding's evidence lines, attach only those; otherwise attach all hits of
    that kind. Returns the same findings (same order) with `static` filled.
    """
    raise NotImplementedError
