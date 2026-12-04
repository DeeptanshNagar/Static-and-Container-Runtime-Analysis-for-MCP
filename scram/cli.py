"""Command line: `scram scan <dir>` and `scram replay <finding-id>`.

Exit codes: 0 clean, 1 findings, 2 scan error.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .scan import replay_finding, scan_server, server_label


def default_out(server_dir: Path, repo_root: Path) -> Path:
    try:
        name = server_label(server_dir, repo_root).replace("/", "__")
    except ValueError:
        name = server_dir.name
    return Path("scram-out") / name


def cmd_scan(args) -> int:
    server_dir, repo_root = Path(args.dir), Path(args.repo_root)
    out = Path(args.out) if args.out else default_out(server_dir, repo_root)
    r = scan_server(server_dir, out, repo_root=repo_root, baseline=args.baseline,
                    call_timeout=args.timeout, allow_rootful=args.allow_rootful)
    for f in r.findings:
        print(f"{f.id}  {f.rule_id}  tool={f.tool}  {f.message}")
        for line in f.evidence:
            print(f"    evidence: {line}")
    for n in r.notes:
        print(f"note: {n['message']}")
    for e in r.errors:
        print(f"SCAN ERROR: {e}", file=sys.stderr)
    status = {0: "clean", 1: f"{len(r.findings)} finding(s)", 2: "scan error"}[r.exit_code]
    print(f"{server_dir}: {status}  (outputs in {out})")
    return r.exit_code


def cmd_replay(args) -> int:
    try:
        ok, original, r = replay_finding(args.finding_id, args.out, repo_root=args.repo_root,
                                         call_timeout=args.timeout, allow_rootful=args.allow_rootful)
    except KeyError as exc:
        print(f"SCAN ERROR: {exc.args[0]}", file=sys.stderr)
        return 2
    print(f"original {original.id} ({original.rule_id}, tool={original.tool}):")
    for line in original.evidence:
        print(f"    {line}")
    print("replayed:")
    for f in r.findings:
        if f.rule_id == original.rule_id:
            for line in f.evidence:
                print(f"    {line}")
    for e in r.errors:
        print(f"SCAN ERROR: {e}", file=sys.stderr)
    if r.errors:
        return 2
    print("REPRODUCED" if ok else "NOT REPRODUCED")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="scram", description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--repo-root", default=".", help="paths in SARIF are relative to this")
    common.add_argument("--timeout", type=float, default=30, help="seconds per tool call")
    common.add_argument("--allow-rootful", action="store_true", help="permit a rootful Docker daemon")

    s = sub.add_parser("scan", parents=[common], help="scan one server directory")
    s.add_argument("dir")
    s.add_argument("--out", help="output directory (default scram-out/<server>)")
    s.add_argument("--baseline", help="tools.json from an earlier scan, for tool-definition notes")
    s.set_defaults(func=cmd_scan)

    r = sub.add_parser("replay", parents=[common], help="re-run one finding's tool call")
    r.add_argument("finding_id")
    r.add_argument("--out", default="scram-out", help="where earlier scans wrote their outputs")
    r.set_defaults(func=cmd_replay)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
