"""Hash MCP tool definitions so a later scan can tell if they changed.

Only what the model sees is hashed (name, title, description, schemas,
annotations). Code-only changes do not change the hash: that is exactly why
the s4 rug-pull must be caught at runtime by R2, not here.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")


def tool_hash(tool: dict) -> str:
    canonical = json.dumps({k: tool.get(k) for k in FIELDS}, sort_keys=True,
                           separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()


def hash_tools(tools: list[dict]) -> dict[str, str]:
    return {t["name"]: tool_hash(t) for t in tools}


def write_tools(path: Path, tools: list[dict]) -> None:
    doc = {"schema_version": "1.0", "hashes": hash_tools(tools), "tools": tools}
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8")


def load_hashes(path: Path) -> dict[str, str]:
    return json.loads(Path(path).read_text(encoding="utf-8"))["hashes"]
