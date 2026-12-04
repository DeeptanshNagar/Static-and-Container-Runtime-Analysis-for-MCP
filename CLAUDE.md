# SCRAM — Static and Container Runtime Analysis for MCP

B.Tech major project. A **scoped reimplementation and independent evaluation** of
runtime sandboxing for MCP servers. It is NOT a novel method. Never claim novelty
in code, comments, docs or README.

## Scope
- Python MCP servers only, stdio transport, official `mcp` Python SDK (1.30.0) as client.
- Static pass: stdlib `ast` only.
- Sandbox: rootless Docker, no host mounts, egress denied (`--internal` network).
- Syscalls: `strace -f -ttt -s 4096 -e trace=openat,connect,execve -o <file in container>`.
- Network: proxy sink (`scram/sink.py`, stdlib only) that logs and never forwards.
- Output: `findings.json` (+ `observations.json`, raw logs) and SARIF 2.1.0.
- Delivery: GitHub Action (`action.yml`).
- Out of scope, do not build: dashboard, FastAPI, eBPF, JS/TS, mitmproxy,
  NLP on tool descriptions, public server corpus.

## Rules (exactly three)
| ID | Fires when | Required evidence |
|----|------------|-------------------|
| R1 | File opened outside declared paths | raw `openat` line |
| R2 | Connection to undeclared host | raw proxy log line or `connect` line |
| R3 | Process spawned when none declared | raw `execve` line |

## Evidence policy
- NO EVIDENCE MEANS NO FINDING. Every finding carries raw log lines.
- Static results may annotate a finding but can never create one.
- A blocked or failed attempt is still behaviour; keep the return value.
- The launcher's own `execve` of the server is excluded from R3.
- Tool-definition hash changes are reported as notes, never as a fourth rule.
- A missing/invalid manifest, crash, timeout or failed tool call is a scan
  error (exit 2), never a clean pass.
- Exit codes: 0 clean, 1 findings, 2 scan error (error wins over findings).

## Rule-logic files (`scram/paths.py`, `scram/rules.py`, `scram/compare.py`)
- Originally reserved for the team. On 2026-12-05 the team asked the AI
  assistant to implement them, so they were written by the assistant, not by
  hand. Do not describe them as team-written anywhere.
- The R1 runtime baseline (`RUNTIME_DIRS`/`RUNTIME_FILES` in `rules.py`) is
  tied to the sandbox image; if the image changes, re-check it against
  `tests/fixtures/real/` captures.

## Working rules
- Never weaken, skip or delete a test to make it pass. Never hardcode results
  per corpus server.
- Keep code small and readable; four students must explain it in a viva.
- Frozen schemas live in `scram/schema/`; changing them is a deliberate, reviewed act.

## Layout
- `scram/` package: `cli.py`, `scan.py` (orchestration), `manifest.py`,
  `models.py`, `sandbox.py` (Docker), `driver.py` (MCP client),
  `strace_parse.py`, `static.py`, `sink.py`, `tooldefs.py`, `sarif.py`,
  `paths.py`, `rules.py`, `compare.py`.
- `corpus/` test servers with `scram.json`; `scram/sandbox_image/` Docker image;
  `tests/` pytest (`tests/fixtures/` saved strace logs).
- Run tests: `pytest` (all; Docker tests fail without Docker), `pytest -m "not docker"` (unit only).
