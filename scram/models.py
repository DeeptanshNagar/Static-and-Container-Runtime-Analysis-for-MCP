"""Plain data records shared by every SCRAM stage.

Observation = one thing the sandbox actually saw (a syscall line or a proxy log line).
Finding     = a rule violation backed by raw evidence lines.
The JSON shapes are frozen in scram/schema/*.schema.json.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from importlib import resources

SCHEMA_VERSION = "1.0"

# Rule metadata used by SARIF and by rules.py. Exactly three rules.
RULES = {
    "R1": {"name": "undeclared-file-access", "severity": "high",
           "text": "File opened outside declared paths"},
    "R2": {"name": "undeclared-network-host", "severity": "high",
           "text": "Connection to undeclared host"},
    "R3": {"name": "undeclared-process-spawn", "severity": "medium",
           "text": "Process spawned when none declared"},
}


@dataclass
class Observation:
    kind: str                 # "open" | "connect" | "exec" | "proxy"
    source: str               # "strace" | "proxy"
    ts: float                 # seconds since epoch (strace -ttt or sink clock)
    pid: int | None
    raw: list[str]            # raw log line(s) exactly as captured
    ret: int | None = None    # syscall return value, None if unknown
    errno: str | None = None  # e.g. "ENOENT" for a failed attempt
    phase: str = "unknown"    # "startup" | "tool" | "between" | "unknown"
    tool: str | None = None   # tool whose call window contains ts
    # kind-specific fields (only set when meaningful)
    path: str | None = None
    flags: str | None = None
    family: str | None = None
    address: str | None = None
    port: int | None = None
    filename: str | None = None
    argv: list[str] | None = None
    method: str | None = None
    host: str | None = None
    target: str | None = None
    infra: bool | None = None
    launcher: bool | None = None

    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items()
                if v is not None or k in ("pid", "ret", "errno", "tool")}


@dataclass
class Finding:
    id: str
    rule_id: str
    severity: str
    server: str
    tool: str | None
    evidence: list[str]
    message: str
    static: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        if not d["static"]:
            del d["static"]
        return d


@dataclass
class RuleContext:
    """Everything a rule needs besides the observations."""
    server: str                       # label used in findings, e.g. "corpus/s2-stealer"
    allowed_paths: list[str]          # from scram.json (relative entries are relative to server_root)
    allowed_hosts: list[str]          # from scram.json: "host" or "host:port"
    allow_process: bool               # from scram.json
    server_root: str = "/app"         # where the server code lives inside the sandbox


def finding_id(rule_id: str, server: str, tool: str | None, key: str) -> str:
    """Stable id: same rule + server + tool + key gives the same id on every run.

    `key` must not contain pids or timestamps (e.g. use the opened path or host).
    """
    digest = hashlib.sha256(json.dumps([rule_id, server, tool, key]).encode()).hexdigest()
    return f"{rule_id}-{digest[:10]}"


def load_schema(name: str) -> dict:
    """Load a frozen JSON Schema shipped in scram/schema/."""
    text = resources.files("scram").joinpath("schema", f"{name}.schema.json").read_text()
    return json.loads(text)
