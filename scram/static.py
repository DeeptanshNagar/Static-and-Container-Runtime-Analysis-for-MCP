"""Static pass (stdlib `ast` only).

Finds calls that open files, use the network, or spawn processes, plus the
line of every `@<server>.tool()` function. Results only ANNOTATE runtime
findings; they can never create a finding on their own.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

OPEN_CALLS = {"open", "io.open", "os.open", "codecs.open"}
OPEN_METHODS = {"read_text", "read_bytes", "write_text", "write_bytes", "open"}
NETWORK_PREFIXES = ("requests.", "httpx.", "urllib.request.", "http.client.", "aiohttp.")
NETWORK_CALLS = {"socket.socket", "socket.create_connection", "urllib.request.urlopen"}
PROCESS_CALLS = {"os.system", "os.popen", "asyncio.create_subprocess_exec",
                 "asyncio.create_subprocess_shell", "pty.spawn"}
PROCESS_PREFIXES = ("subprocess.", "os.exec", "os.spawn", "os.posix_spawn")


@dataclass
class StaticReport:
    hits: list[dict] = field(default_factory=list)       # {kind, call, file, line, literal}
    tools: dict[str, dict] = field(default_factory=dict)  # tool name -> {file, line}
    skipped: list[str] = field(default_factory=list)      # files that did not parse


def dotted(node: ast.AST) -> str | None:
    """ast for `a.b.c` -> 'a.b.c'."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


def import_aliases(tree: ast.AST) -> dict[str, str]:
    """`import requests as r` -> {'r': 'requests'}; `from subprocess import run` -> {'run': 'subprocess.run'}."""
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"
    return aliases


def resolve(name: str, aliases: dict[str, str]) -> str:
    head, _, rest = name.partition(".")
    full = aliases.get(head, head)
    return f"{full}.{rest}" if rest else full


def first_str(call: ast.Call) -> str | None:
    for arg in [*call.args, *(k.value for k in call.keywords)]:
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            return arg.value
    return None


def classify(call: ast.Call, aliases: dict[str, str]) -> tuple[str, str, str | None] | None:
    """Return (kind, call name, literal argument) or None if not interesting."""
    name = dotted(call.func)
    if name:
        full = resolve(name, aliases)
        if full in OPEN_CALLS:
            return "open", full, first_str(call)
        if full in NETWORK_CALLS or full.startswith(NETWORK_PREFIXES):
            return "network", full, first_str(call)
        if full in PROCESS_CALLS or full.startswith(PROCESS_PREFIXES):
            return "process", full, first_str(call)
    # Path("x").read_text() and friends: method on any object
    if isinstance(call.func, ast.Attribute) and call.func.attr in OPEN_METHODS:
        recv = call.func.value
        literal = first_str(recv) if isinstance(recv, ast.Call) else None
        return "open", f"*.{call.func.attr}", literal
    return None


def tool_name(func: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    """Name of the MCP tool if `func` is decorated with `<x>.tool` or `<x>.tool(...)`."""
    for dec in func.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Attribute) and target.attr == "tool":
            if isinstance(dec, ast.Call):
                for kw in dec.keywords:
                    if kw.arg == "name" and isinstance(kw.value, ast.Constant):
                        return kw.value.value
            return func.name
    return None


def analyze_source(source: str, rel_file: str, report: StaticReport) -> None:
    tree = ast.parse(source, filename=rel_file)
    aliases = import_aliases(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            hit = classify(node, aliases)
            if hit:
                kind, call, literal = hit
                report.hits.append({"kind": kind, "call": call, "file": rel_file,
                                    "line": node.lineno, "literal": literal})
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            name = tool_name(node)
            if name:
                report.tools[name] = {"file": rel_file, "line": node.lineno}


def analyze(server_dir: str | Path) -> StaticReport:
    """Analyse every .py file under server_dir. File paths are relative to server_dir."""
    root = Path(server_dir)
    report = StaticReport()
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        try:
            analyze_source(path.read_text(encoding="utf-8"), rel, report)
        except (SyntaxError, UnicodeDecodeError) as exc:
            report.skipped.append(f"{rel}: {exc}")
    report.hits.sort(key=lambda h: (h["file"], h["line"]))
    return report
