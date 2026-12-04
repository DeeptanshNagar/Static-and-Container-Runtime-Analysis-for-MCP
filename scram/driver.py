"""MCP driver: initialize, list tools, call each tool with its declared args.

Records host wall-clock windows for startup and for each tool call so syscalls
can later be attributed to a phase. Any crash, timeout or isError result is
returned as an error string; the caller must treat it as a scan error.
"""
from __future__ import annotations

import sys
import time
from dataclasses import dataclass, field
from datetime import timedelta
from typing import TextIO

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


@dataclass
class Window:
    phase: str          # "startup" | "tool"
    tool: str | None
    start: float
    end: float


@dataclass
class DriveResult:
    tools: list[dict] = field(default_factory=list)     # tool definitions as JSON dicts
    windows: list[Window] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _describe(exc: BaseException) -> str:
    """Flatten (possibly nested) exception groups into one readable line."""
    if isinstance(exc, BaseExceptionGroup):
        return "; ".join(_describe(e) for e in exc.exceptions)
    text = str(exc) or type(exc).__name__
    if "timed out" in text.lower() or isinstance(exc, TimeoutError):
        return f"timed out: {text}"
    return f"{type(exc).__name__}: {text}"


def check_tool_args(listed: list[str], tool_args: dict[str, dict]) -> list[str]:
    """Every exposed tool must have declared args, and every declared tool must exist."""
    errors = [f"tool '{t}' is exposed but has no entry in tool_args" for t in listed if t not in tool_args]
    errors += [f"tool_args names '{t}' but the server does not expose it" for t in tool_args if t not in listed]
    return errors


async def _session(argv, tool_args, only_tool, call_timeout, init_timeout, errlog, env, result):
    params = StdioServerParameters(command=argv[0], args=argv[1:], env=env)
    start = time.time()
    async with stdio_client(params, errlog=errlog) as (read, write):
        async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=init_timeout)) as s:
            await s.initialize()
            tools, cursor = [], None
            while True:
                page = await s.list_tools(cursor)
                tools += page.tools
                cursor = page.nextCursor
                if not cursor:
                    break
            result.windows.append(Window("startup", None, start, time.time()))
            result.tools = [t.model_dump(mode="json", exclude_none=True) for t in tools]

            names = [t.name for t in tools]
            result.errors += check_tool_args(names, tool_args)
            if result.errors:
                return
            for name in names:
                if only_tool and name != only_tool:
                    continue
                t0 = time.time()
                try:
                    res = await s.call_tool(name, tool_args[name],
                                            read_timeout_seconds=timedelta(seconds=call_timeout))
                finally:
                    result.windows.append(Window("tool", name, t0, time.time()))
                if res.isError:
                    text = " ".join(getattr(c, "text", "") for c in res.content)
                    result.errors.append(f"tool '{name}' returned isError: {text}")
                    return


async def drive(argv: list[str], tool_args: dict[str, dict], only_tool: str | None = None,
                call_timeout: float = 30, init_timeout: float = 60,
                errlog: TextIO = sys.stderr, env: dict[str, str] | None = None) -> DriveResult:
    result = DriveResult()
    budget = init_timeout + call_timeout * (len(tool_args) + 1) + 30
    try:
        with anyio.fail_after(budget):
            await _session(argv, tool_args, only_tool, call_timeout, init_timeout, errlog, env, result)
    except BaseException as exc:  # noqa: BLE001 - every failure is a scan error
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            raise
        phase = f"tool '{result.windows[-1].tool}'" if len(result.windows) > 1 else "startup"
        result.errors.append(f"{phase}: {_describe(exc)}")
    if not result.windows and not result.errors:
        result.errors.append("startup: server produced no MCP session")
    return result


def run_drive(*args, **kwargs) -> DriveResult:
    return anyio.run(lambda: drive(*args, **kwargs))
