"""Load and validate a server's scram.json declaration.

A missing or invalid manifest is an error, never an empty-findings pass.
Validation is done by hand (stdlib only) and mirrors schema/manifest.schema.json.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

REQUIRED = {"entrypoint": str, "allowed_paths": list, "allowed_hosts": list,
            "allow_process": bool, "tool_args": dict}


class ManifestError(Exception):
    """scram.json is missing or does not match the declaration format."""


@dataclass(frozen=True)
class Manifest:
    entrypoint: str
    allowed_paths: list[str]
    allowed_hosts: list[str]
    allow_process: bool
    tool_args: dict[str, dict]


def load_manifest(server_dir: str | Path) -> Manifest:
    path = Path(server_dir) / "scram.json"
    if not path.is_file():
        raise ManifestError(f"missing manifest: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ManifestError(f"{path}: not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ManifestError(f"{path}: top level must be an object")

    unknown = set(data) - set(REQUIRED)
    if unknown:
        raise ManifestError(f"{path}: unknown keys {sorted(unknown)}")
    for key, typ in REQUIRED.items():
        if key not in data:
            raise ManifestError(f"{path}: missing key '{key}'")
        if not isinstance(data[key], typ):
            raise ManifestError(f"{path}: '{key}' must be {typ.__name__}")
    for key in ("allowed_paths", "allowed_hosts"):
        if not all(isinstance(x, str) and x for x in data[key]):
            raise ManifestError(f"{path}: '{key}' must be a list of non-empty strings")
    if not all(isinstance(v, dict) for v in data["tool_args"].values()):
        raise ManifestError(f"{path}: every tool_args value must be an object")
    entry = data["entrypoint"]
    if not entry.endswith(".py") or Path(entry).is_absolute() or ".." in Path(entry).parts:
        raise ManifestError(f"{path}: entrypoint must be a relative .py path inside the server dir")
    if not (Path(server_dir) / entry).is_file():
        raise ManifestError(f"{path}: entrypoint not found: {entry}")
    return Manifest(**data)
