"""Parse `strace -f -ttt -s 4096` output into Observation records.

Handles: optional pid prefix, <unfinished ...> / <... X resumed> pairs from
interleaved processes, failed calls (ret -1 + errno), unknown returns (`= ?`),
and strace's C-string escapes. Lines for traced syscalls that cannot be parsed
are returned as problems so the caller can fail the scan instead of hiding them.
"""
from __future__ import annotations

import re

from .models import Observation

TRACED = ("openat", "connect", "execve")
HEAD = re.compile(r"^(?:(?P<pid>\d+)\s+)?(?P<ts>\d+\.\d+)\s+(?P<body>.*)$")
UNFINISHED = " <unfinished ...>"
RESUMED = re.compile(r"^<\.\.\. (?P<name>\w+) resumed>(?P<rest>.*)$")
RETURN = re.compile(r"^\s*=\s*(?P<ret>-?\d+|0x[0-9a-fA-F]+|\?)(?:\s+(?P<errno>E[A-Z0-9]+))?")
ESCAPES = {"n": b"\n", "t": b"\t", "r": b"\r", "v": b"\v", "f": b"\f",
           "\\": b"\\", '"': b'"', "'": b"'", "a": b"\a", "b": b"\b"}


def decode_cstring(s: str) -> str:
    """Decode a strace-quoted string body (without the surrounding quotes)."""
    out, i = bytearray(), 0
    while i < len(s):
        ch = s[i]
        if ch != "\\":
            out += ch.encode()
            i += 1
            continue
        nxt = s[i + 1] if i + 1 < len(s) else ""
        if nxt in ESCAPES:
            out += ESCAPES[nxt]
            i += 2
        elif nxt == "x":
            out.append(int(s[i + 2:i + 4], 16))
            i += 4
        elif nxt.isdigit():
            j = i + 1
            while j < len(s) and j < i + 4 and s[j] in "01234567":
                j += 1
            out.append(int(s[i + 1:j], 8) & 0xFF)
            i = j
        else:
            out += b"\\"
            i += 1
    return out.decode("utf-8", errors="backslashreplace")


def split_call(text: str) -> tuple[str, list[str], str] | None:
    """'name(a, "b,c", [d]) = 0 ...' -> ('name', ['a', '"b,c"', '[d]'], ' = 0 ...').

    Commas inside quotes, brackets, braces and parentheses do not split.
    """
    m = re.match(r"^(\w+)\(", text)
    if not m:
        return None
    args, cur, depth, in_str, i = [], "", 0, False, m.end()
    while i < len(text):
        ch = text[i]
        if in_str:
            cur += ch
            if ch == "\\":
                cur += text[i + 1:i + 2]
                i += 1
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str, cur = True, cur + ch
        elif ch in "([{":
            depth, cur = depth + 1, cur + ch
        elif ch in ")]}" and depth > 0:
            depth, cur = depth - 1, cur + ch
        elif ch == ")":
            if cur.strip():
                args.append(cur.strip())
            return m.group(1), args, text[i + 1:]
        elif ch == "," and depth == 0:
            args.append(cur.strip())
            cur = ""
        else:
            cur += ch
        i += 1
    return None


def unquote(arg: str) -> str | None:
    """'"abc"' or '"abc"...' (truncated) -> 'abc'; anything else -> None."""
    m = re.fullmatch(r'"((?:[^"\\]|\\.)*)"(?:\.\.\.)?', arg)
    return decode_cstring(m.group(1)) if m else None


def parse_sockaddr(arg: str) -> tuple[str | None, str | None, int | None]:
    family = re.search(r"sa_family=(\w+)", arg)
    port = re.search(r"sin6?_port=htons\((\d+)\)", arg)
    addr = (re.search(r'inet_addr\("([^"]+)"\)', arg)
            or re.search(r'inet_pton\(AF_INET6,\s*"([^"]+)"', arg)
            or re.search(r'sun_path=@?"((?:[^"\\]|\\.)*)"', arg))
    return (family.group(1) if family else None,
            decode_cstring(addr.group(1)) if addr else None,
            int(port.group(1)) if port else None)


def parse_list(arg: str) -> list[str]:
    """'["a", "b"]' -> ['a', 'b'] (ignores a trailing '...' element)."""
    inner = split_call("x(" + arg.strip()[1:-1] + ")")
    return [s for s in (unquote(a) for a in (inner[1] if inner else [])) if s is not None]


def _build(name: str, call_text: str, pid: int | None, ts: float, raw: list[str]) -> Observation | None:
    parts = split_call(call_text)
    if not parts:
        return None
    _, args, rest = parts
    m = RETURN.match(rest)
    if not m:
        return None
    ret = None if m.group("ret") == "?" else int(m.group("ret"), 0)
    obs = Observation(kind="", source="strace", ts=ts, pid=pid, raw=raw,
                      ret=ret, errno=m.group("errno"))
    if name == "openat" and len(args) >= 3 and unquote(args[1]) is not None:
        obs.kind, obs.path, obs.flags = "open", unquote(args[1]), args[2]
    elif name == "connect" and len(args) >= 2:
        obs.kind = "connect"
        obs.family, obs.address, obs.port = parse_sockaddr(args[1])
    elif name == "execve" and len(args) >= 2 and unquote(args[0]) is not None:
        obs.kind, obs.filename, obs.argv = "exec", unquote(args[0]), parse_list(args[1])
    else:
        return None
    return obs


def parse_trace(text: str) -> tuple[list[Observation], list[str]]:
    """Return (observations in log order, problem lines)."""
    observations: list[Observation] = []
    problems: list[str] = []
    pending: dict[int | None, tuple[str, str, float, str]] = {}  # pid -> (name, text, ts, raw)

    for line in text.splitlines():
        head = HEAD.match(line)
        if not head:
            if line.strip():
                problems.append(f"unrecognised line: {line}")
            continue
        pid = int(head["pid"]) if head["pid"] else None
        ts, body = float(head["ts"]), head["body"]
        if body.startswith(("+++", "---")):           # exit / signal notices
            continue
        if body.endswith(UNFINISHED):
            name = body.split("(", 1)[0]
            pending[pid] = (name, body[: -len(UNFINISHED)], ts, line)
            continue
        resumed = RESUMED.match(body)
        if resumed:
            name = resumed["name"]
            if pid not in pending or pending[pid][0] != name:
                if name in TRACED:
                    problems.append(f"resumed without unfinished: {line}")
                continue
            _, start_text, ts, first_raw = pending.pop(pid)
            call_text, raw = start_text + resumed["rest"], [first_raw, line]
        else:
            name, call_text, raw = body.split("(", 1)[0], body, [line]
        if name not in TRACED:
            continue
        obs = _build(name, call_text, pid, ts, raw)
        if obs is None:
            problems.append(f"could not parse {name}: {line}")
        else:
            observations.append(obs)

    # A call that never returned (process killed while blocked) is still behaviour:
    # keep it with an unknown return value.
    for pid, (name, start_text, ts, raw) in pending.items():
        if name in TRACED:
            obs = _build(name, start_text + ") = ?", pid, ts, [raw])
            if obs is None:
                problems.append(f"could not parse {name}: {raw}")
            else:
                observations.append(obs)
    observations.sort(key=lambda o: o.ts)

    first_exec = next((o for o in observations if o.kind == "exec"), None)
    if first_exec is not None:
        first_exec.launcher = True   # strace's own execve of the server
    return observations, problems
