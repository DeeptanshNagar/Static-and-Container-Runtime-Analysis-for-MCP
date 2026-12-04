"""Orchestration: manifest -> static pass -> sandbox + MCP driver -> parse logs
-> rules -> annotate -> write findings.json, observations.json, results.sarif.

Every failure becomes an entry in `errors` (exit 2). Never a silent clean pass.
"""
from __future__ import annotations

import json
import os
import traceback
from dataclasses import dataclass, field
from pathlib import Path

from . import compare, rules
from .driver import DriveResult, run_drive
from .manifest import Manifest, load_manifest
from .models import SCHEMA_VERSION, Finding, RuleContext
from .proxy_log import parse_log
from .sandbox import Sandbox, check_docker, ensure_image
from .sarif import exit_code, to_sarif
from .static import StaticReport, analyze
from .strace_parse import parse_trace
from .timeline import assign_phases, mark_infra
from .tooldefs import hash_tools, load_hashes, write_tools


@dataclass
class ScanResult:
    exit_code: int
    findings: list[Finding] = field(default_factory=list)
    notes: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    out_dir: Path | None = None


def server_label(server_dir: Path, repo_root: Path) -> str:
    """Repo-relative POSIX path of the server dir (used in findings and SARIF)."""
    try:
        return server_dir.resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        raise ValueError(f"{server_dir} is not inside repo root {repo_root}") from None


def check_evidence(findings: list[Finding], raw_lines: set[str]) -> list[str]:
    """NO EVIDENCE, NO FINDING: every evidence line must exist verbatim in a raw log."""
    errors = []
    for f in findings:
        if not f.evidence:
            errors.append(f"finding {f.id} has no evidence")
        missing = [l for l in f.evidence if l not in raw_lines]
        if missing:
            errors.append(f"finding {f.id} cites evidence not in the raw logs: {missing[0]!r}")
    return errors


def run_sandbox(server_dir: Path, manifest: Manifest, out: Path, only_tool: str | None,
                call_timeout: float, allow_rootful: bool) -> tuple[DriveResult, set[str], list[str]]:
    """Run the server once in a fresh sandbox. Returns (drive result, infra addresses, errors)."""
    check_docker(allow_rootful)
    ensure_image()
    sb = Sandbox(server_dir, manifest.entrypoint)
    errors: list[str] = []
    try:
        sb.start()
        with open(out / "server.stderr.log", "w", encoding="utf-8") as errlog:
            drive = run_drive(sb.command(), manifest.tool_args, only_tool=only_tool,
                              call_timeout=call_timeout, errlog=errlog)
        code = sb.collect(out)
        if code not in (0, None) and not drive.errors:
            errors.append(f"server exited with code {code}")
        return drive, sb.infra_addresses, errors
    finally:
        errors += sb.close()


def scan_server(server_dir, out_dir, repo_root=None, baseline=None, call_timeout: float = 30,
                only_tool: str | None = None, allow_rootful: bool = False) -> ScanResult:
    server_dir, out = Path(server_dir), Path(out_dir)
    repo_root = Path(repo_root or os.getcwd())
    out.mkdir(parents=True, exist_ok=True)
    errors: list[str] = []
    findings: list[Finding] = []
    notes: list[dict] = []
    observations, windows = [], []
    label, manifest, static = server_dir.name, None, StaticReport()
    try:
        label = server_label(server_dir, repo_root)
        manifest = load_manifest(server_dir)
        static = analyze(server_dir)
        drive, infra, sandbox_errors = run_sandbox(server_dir, manifest, out, only_tool,
                                                   call_timeout, allow_rootful)
        errors += drive.errors + sandbox_errors
        windows = drive.windows

        trace_text = (out / "trace.log").read_text(encoding="utf-8", errors="replace")
        proxy_text = (out / "proxy.log").read_text(encoding="utf-8", errors="replace")
        strace_obs, problems = parse_trace(trace_text)
        proxy_obs, proxy_problems = parse_log(proxy_text)
        errors += problems + proxy_problems
        observations = sorted(strace_obs + proxy_obs, key=lambda o: o.ts)
        assign_phases(observations, windows)
        mark_infra(observations, infra)

        if drive.tools:
            write_tools(out / "tools.json", drive.tools)
            if baseline:
                notes = compare.diff_tool_hashes(load_hashes(baseline), hash_tools(drive.tools))

        ctx = RuleContext(server=label, allowed_paths=manifest.allowed_paths,
                          allowed_hosts=manifest.allowed_hosts, allow_process=manifest.allow_process)
        findings = rules.evaluate(observations, ctx)
        errors += check_evidence(findings, set(trace_text.splitlines()) | set(proxy_text.splitlines()))
        findings = compare.annotate(findings, static.hits)
    except NotImplementedError as exc:
        where = traceback.extract_tb(exc.__traceback__)[-1]
        errors.append(f"team-owned code not implemented yet: {Path(where.filename).name}:{where.name}")
    except Exception as exc:  # noqa: BLE001 - any failure is a scan error, never clean
        errors.append(f"{type(exc).__name__}: {exc}")

    write_outputs(out, label, manifest, static, windows, observations, findings, notes, errors)
    return ScanResult(exit_code(findings, errors), findings, notes, errors, out)


def write_outputs(out, label, manifest, static, windows, observations, findings, notes, errors):
    status = "error" if errors else ("findings" if findings else "clean")
    (out / "observations.json").write_text(json.dumps({
        "schema_version": SCHEMA_VERSION, "server": label,
        "windows": [w.__dict__ for w in windows],
        "observations": [o.to_dict() for o in observations]}, indent=2), encoding="utf-8")
    (out / "findings.json").write_text(json.dumps({
        "schema_version": SCHEMA_VERSION, "server": label, "status": status, "errors": errors,
        "findings": [f.to_dict() for f in findings], "notes": notes}, indent=2), encoding="utf-8")
    entry = manifest.entrypoint if manifest else "server.py"
    sarif = to_sarif(findings, label, entry, static.tools, notes, errors)
    (out / "results.sarif").write_text(json.dumps(sarif, indent=2), encoding="utf-8")


def find_finding(finding_id: str, out_root: Path) -> tuple[Finding, str]:
    """Locate a finding by id in earlier scan outputs. Returns (finding, server label)."""
    for path in sorted(Path(out_root).rglob("findings.json")):
        if "replay" in path.parts:
            continue
        doc = json.loads(path.read_text(encoding="utf-8"))
        for f in doc["findings"]:
            if f["id"] == finding_id:
                return Finding(**f), doc["server"]
    raise KeyError(f"finding {finding_id} not found under {out_root}")


def replay_finding(finding_id: str, out_root, repo_root=None, call_timeout: float = 30,
                   allow_rootful: bool = False) -> tuple[bool, Finding, ScanResult]:
    """Re-run only the finding's tool call in a fresh sandbox; True if evidence reproduces.

    A start-up finding (tool None) is replayed by starting the server and calling no tool.
    """
    repo_root = Path(repo_root or os.getcwd())
    original, label = find_finding(finding_id, Path(out_root))
    result = scan_server(repo_root / label, Path(out_root) / "replay" / finding_id,
                         repo_root=repo_root, call_timeout=call_timeout,
                         only_tool=original.tool if original.tool is not None else "",
                         allow_rootful=allow_rootful)
    return compare.reproduces(original, result.findings), original, result
