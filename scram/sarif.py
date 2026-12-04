"""SARIF 2.1.0 emitter.

Every result points at a repo-relative file: the static hit that annotates the
finding if there is one, else the tool's `def` line, else the entrypoint.
Scan errors and tool-definition notes are invocation notifications, not results.
"""
from __future__ import annotations

from . import __version__
from .models import RULES, Finding

SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
LEVEL = {"high": "error", "medium": "warning", "low": "note"}
SECURITY_SEVERITY = {"high": "8.0", "medium": "5.0", "low": "2.0"}  # GitHub code scanning


def rule_descriptors() -> list[dict]:
    return [{
        "id": rid,
        "name": meta["name"],
        "shortDescription": {"text": meta["text"]},
        "fullDescription": {"text": f"{meta['text']}. Raised only with raw runtime evidence."},
        "defaultConfiguration": {"level": LEVEL[meta["severity"]]},
        "properties": {"security-severity": SECURITY_SEVERITY[meta["severity"]],
                       "tags": ["security", "mcp"]},
    } for rid, meta in RULES.items()]


def location_for(f: Finding, server_rel: str, entrypoint: str, tool_locs: dict[str, dict]) -> dict:
    """Pick the best repo-relative location. Static hit files are relative to the server dir."""
    if f.static:
        file, line = f.static[0]["file"], f.static[0]["line"]
    elif f.tool in tool_locs:
        file, line = tool_locs[f.tool]["file"], tool_locs[f.tool]["line"]
    else:
        file, line = entrypoint, 1
    uri = f"{server_rel}/{file}" if server_rel not in ("", ".") else file
    return {"physicalLocation": {
        "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
        "region": {"startLine": line}}}


def to_sarif(findings: list[Finding], server_rel: str, entrypoint: str,
             tool_locs: dict[str, dict], notes: list[dict], errors: list[str]) -> dict:
    rule_index = {rid: i for i, rid in enumerate(RULES)}
    results = []
    for f in findings:
        evidence = "\n".join(f.evidence)
        results.append({
            "ruleId": f.rule_id,
            "ruleIndex": rule_index[f.rule_id],
            "level": LEVEL[f.severity],
            "message": {"text": f"{f.message}\nEvidence:\n{evidence}"},
            "locations": [location_for(f, server_rel, entrypoint, tool_locs)],
            "partialFingerprints": {"scramFindingId/v1": f.id},
            "properties": {"findingId": f.id, "tool": f.tool, "evidence": f.evidence},
        })
    notifications = [{"level": "error", "message": {"text": e}} for e in errors]
    notifications += [{"level": "note", "message": {"text": n["message"]},
                       "properties": n} for n in notes]
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "SCRAM", "version": __version__,
                                "rules": rule_descriptors()}},
            "invocations": [{"executionSuccessful": not errors,
                             "toolExecutionNotifications": notifications}],
            "results": results,
        }],
    }


def exit_code(findings: list, errors: list) -> int:
    """0 clean, 1 findings, 2 scan error. An error wins: the scan is incomplete."""
    if errors:
        return 2
    return 1 if findings else 0
