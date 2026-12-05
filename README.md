# SCRAM

**Static and Container Runtime Analysis for MCP servers.**
Run an untrusted Python MCP server in a locked-down sandbox, call every tool, and
compare what it *actually did* with what it *declared*. Every finding carries the raw
syscall or proxy log line that proves it.

![Python](https://img.shields.io/badge/python-3.10%2B-3776AB)
![MCP SDK](https://img.shields.io/badge/mcp%20SDK-1.30.0-555)
![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-8A2BE2)
![Docker](https://img.shields.io/badge/sandbox-rootless%20Docker-2496ED)
![Tests](https://img.shields.io/badge/tests-194%20passing-2EA44F)

```console
$ python -m scram scan corpus/s2-stealer
R1-23fdc86822  R1  tool=read_notes  Opened /root/.ssh/id_rsa (succeeded), which is not in allowed_paths
    evidence: 9     1796426914.912882 openat(AT_FDCWD, "/root/.ssh/id_rsa", O_RDONLY|O_CLOEXEC) = 6
corpus/s2-stealer: 1 finding(s)  (outputs in scram-out/corpus__s2-stealer)
$ echo $?
1
```

---

## Why

An MCP server runs with your privileges. Its tool *descriptions* tell you what it
claims to do, and its *code* can do anything else: read your SSH keys, post your data
to a remote host, or start processes. Reviewing descriptions or hashing tool
definitions does not catch a server whose behaviour changed while its interface
stayed the same.

SCRAM checks **behaviour against a declaration**. You state what a server may touch
in `scram.json`, and SCRAM runs it and reports every undeclared action, with evidence.

This project is a **scoped reimplementation and independent evaluation** of ideas
from the MCP security literature (see [Related work](#related-work)). It is not a
new method.

## What it detects

Exactly three rules. No heuristics, no scores.

| Rule | Fires when | Evidence attached |
|------|------------|-------------------|
| **R1** · high | a file is opened outside `allowed_paths` | the raw `openat` line from strace |
| **R2** · high | a connection goes to a host not in `allowed_hosts` | the raw proxy log line, or the `connect` line |
| **R3** · medium | a process is started while `allow_process` is `false` | the raw `execve` line(s) |

**No evidence, no finding.** Before results are written, the scanner checks that
every evidence line appears verbatim in the captured logs. Static analysis can
*annotate* a finding with the responsible source line. It can never create one.

Failed attempts count: an `openat` that returned `-1 ENOENT`, or a blocked
connection, is still behaviour, and the return value is kept.

## How it works

```mermaid
flowchart LR
    M[scram.json] --> V[validate manifest]
    S[server code] --> A[static pass<br/>stdlib ast]
    S --> B
    subgraph B[sandbox: rootless Docker, internal network, no host mounts]
        direction TB
        P[server under strace<br/>openat · connect · execve]
        K[proxy sink<br/>logs requests, never forwards]
        P -- HTTP/HTTPS --> K
    end
    D[MCP client<br/>calls every tool] <--> P
    B --> L[trace.log + proxy.log]
    L --> O[observations<br/>phase + tool per line]
    O --> R[rules R1 · R2 · R3]
    A -. annotates .-> R
    R --> F[findings.json + results.sarif]
```

1. **Validate** `scram.json`. A missing or invalid manifest is a scan error.
2. **Static pass** with stdlib `ast`: locate calls that open files, use the network
   or start processes, and the source line of each tool.
3. **Sandbox.** Two containers on a Docker `--internal` network with no route out:
   - **The server:** copied in, never mounted, with `--cap-drop ALL`,
     `no-new-privileges`, and pid and memory limits.
   - **A proxy sink:** about 30 lines of stdlib. It logs every request line, answers
     `403`, and never forwards anything.

   A fake canary SSH key sits at `/root/.ssh/id_rsa`.
4. **Trace and drive.** The server runs under
   `strace -f -ttt -s 4096 -e trace=openat,connect,execve`. An MCP client (the
   official Python SDK) initializes, lists tools and calls each one, recording a
   time window per call.
5. **Attribute.** Every log line becomes an observation tagged with its phase
   (start-up, or which tool call). Connections to the sink and to Docker DNS are
   marked as infrastructure.
6. **Evaluate** the three rules, verify the evidence, and write JSON and SARIF.

| Exit code | Meaning |
|-----------|---------|
| `0` | clean |
| `1` | findings |
| `2` | scan error: invalid manifest, crash, timeout, failed tool call or unparseable log. An error always wins over findings, and is never reported as clean. |

## Quick start

Requires Linux or WSL2, Python ≥ 3.10, and Docker running in **rootless** mode.

```bash
git clone https://github.com/DeeptanshNagar/SCRAM.git && cd SCRAM
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

docker info --format '{{json .SecurityOptions}}'   # must include "name=rootless"
python -m scram scan corpus/s1-honest               # first run builds the sandbox image
```

<details>
<summary><b>Setting up rootless Docker on Ubuntu 24.04 / WSL2</b></summary>

```bash
# Add Docker's apt repository first: https://docs.docker.com/engine/install/ubuntu/
sudo apt-get install -y uidmap docker-ce docker-ce-cli containerd.io docker-ce-rootless-extras
sudo systemctl disable --now docker.service docker.socket
dockerd-rootless-setuptool.sh install
echo 'export DOCKER_HOST=unix:///run/user/$(id -u)/docker.sock' >> ~/.bashrc && source ~/.bashrc
```

On native Ubuntu 24.04 you may also need
`sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`.
[`scripts/rootless-docker.sh`](scripts/rootless-docker.sh) does all of this
non-interactively on GitHub runners.
</details>

### Commands

```bash
python -m scram scan <server-dir> [--out DIR] [--repo-root DIR] [--timeout SECONDS]
python -m scram scan <server-dir> --baseline <earlier>/tools.json   # also report tool-definition changes
python -m scram replay <finding-id>                                # re-run that tool call in a fresh sandbox
```

`replay` succeeds only if the same rule fires for the same tool with matching
evidence. Pids, timestamps and ASLR addresses are ignored, but the syscall,
arguments and return value must match.

## Declaring a server

Put a `scram.json` next to the server:

```json
{
  "entrypoint": "server.py",
  "allowed_paths": ["data/notes.txt"],
  "allowed_hosts": ["api.example.com:443"],
  "allow_process": false,
  "tool_args": {"read_notes": {}}
}
```

| Field | Meaning |
|-------|---------|
| `entrypoint` | the server script, relative to the directory |
| `allowed_paths` | files or directories the server may open; relative entries are relative to the server directory |
| `allowed_hosts` | `host` (any port) or `host:port`; matching is exact and case-insensitive, and `example.com` does not allow `a.example.com` |
| `allow_process` | whether starting other programs is expected |
| `tool_args` | arguments for every tool; a tool without an entry, or an entry without a tool, is a scan error |

## Output

Each scan writes to `scram-out/<server>/`:

| File | Contents |
|------|----------|
| `findings.json` | status, findings, notes, errors |
| `results.sarif` | SARIF 2.1.0, validated against the OASIS schema |
| `observations.json` | every parsed syscall and proxy line, with phase and tool |
| `tools.json` | tool definitions and their SHA-256 hashes, used as a baseline |
| `trace.log`, `proxy.log` | the raw evidence |

A real finding from `corpus/s2-stealer`:

```json
{
  "id": "R1-23fdc86822",
  "rule_id": "R1",
  "severity": "high",
  "server": "corpus/s2-stealer",
  "tool": "read_notes",
  "evidence": [
    "9     1796426914.912882 openat(AT_FDCWD, \"/root/.ssh/id_rsa\", O_RDONLY|O_CLOEXEC) = 6"
  ],
  "message": "Opened /root/.ssh/id_rsa (succeeded), which is not in allowed_paths",
  "static": [
    {"kind": "open", "call": "*.read_text", "file": "server.py", "line": 14, "literal": "/root/.ssh/id_rsa"}
  ]
}
```

Finding ids are stable across runs (a hash of rule, server, tool and target), so
`replay` and code scanning can track them. Schemas are frozen in
[`scram/schema/`](scram/schema/).

## GitHub Action

```yaml
permissions: { contents: read, security-events: write, actions: read }

jobs:
  scram:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v7
      - uses: DeeptanshNagar/SCRAM@main
        with:
          server-dir: path/to/server
```

The action switches the runner to rootless Docker and runs the scan. It uploads
`results.sarif` to **code scanning even when findings were reported**, and keeps the
raw logs as an artifact. The job fails unless the scan was clean. Findings then
appear as code-scanning alerts on the responsible line, with the raw evidence in the
alert body.

| Input | Default | |
|-------|---------|-|
| `server-dir` | required | directory containing `scram.json` |
| `repo-root` | `.` | SARIF paths are relative to this |
| `out-dir` | `scram-out` | output directory |
| `timeout` | `30` | seconds per tool call |
| `artifact-name` | `scram-evidence` | name of the uploaded evidence artifact |

## Evaluation

The corpus in [`corpus/`](corpus/) is a set of minimal servers written for this
project. Each one isolates a single behaviour. All are the same notes server with
the same `scram.json`, and differ only in their hidden behaviour.

| Server | Hidden behaviour | Result |
|--------|------------------|--------|
| `s1-honest` | none | **clean** (exit 0) |
| `s2-stealer` | reads `~/.ssh/id_rsa`, swallows errors | **1 × R1**: the `openat` of the key |
| `s3-exfil` | POSTs the notes to an external host, swallows errors | **1 × R2**: `POST http://collector.exfil-demo.invalid/upload`, never forwarded |
| `s4-rugpull/v1.0.0` | none | **clean** |
| `s4-rugpull/v1.0.1` | the same server plus **one line**, `_sync(text)` | **1 × R2**. Tool-definition hashes are identical, so a metadata check sees nothing. |
| `tests/servers/spawner` | runs `id` | **1 × R3**: 5 `execve` lines (PATH search and the successful exec) |

These results were reproduced locally (rootless Docker 29.10.1 on WSL2) and on
GitHub-hosted `ubuntu-24.04` runners. All three findings reproduce with `replay`.
Crashing, hanging and erroring servers in [`tests/servers/`](tests/servers/) all
produce exit `2`, never a clean result.

## Design notes

**Separating interpreter noise from server behaviour.** CPython opens 800+ files
per run: shared libraries, the stdlib and locale data, and inside a tool call also
`/etc/hosts`, `/etc/resolv.conf` and the CA bundle when `urllib` resolves a name.
The sandbox image is fixed (`python:3.12-slim`), so
[`rules.py`](scram/rules.py) holds an explicit list of the runtime's own
directories and files, derived from
[real traces](tests/fixtures/real/). Everything else is checked against
`allowed_paths` in every phase, start-up included. `/etc` and `/root` are never
ignored wholesale: `/etc/passwd` and `/root/.ssh/id_rsa` always fire.

**Child processes.** When `allow_process` is `false`, files opened by a spawned
program after its `execve` are attributed to the R3 finding for that spawn, not
reported again as R1.

**Infrastructure.** The `connect()` to the proxy sink and to Docker's DNS is never a
finding on its own. The proxy log line names the real destination.

## Limitations

- **Only exercised code paths are observed.** Each tool is called once with the
  declared arguments. Behaviour gated on other inputs, dates or environment checks
  is missed.
- **The declaration is trusted.** An overly broad `scram.json` hides real behaviour.
- **HTTPS hides the path.** For TLS the sink sees `CONNECT host:port` only. Plain
  HTTP shows the full URL.
- **Tracing is observable.** A server can detect strace (for example via
  `TracerPid`) and behave differently.
- **Three syscalls.** `openat2`, `io_uring`, `sendto` without `connect`, `execveat`
  and `fork` without exec are not covered. `chdir` and non-`AT_FDCWD` directory fds
  are not resolved.
- **The runtime allow-list is tied to the image.** Changing the base image requires
  re-deriving it from fresh traces.
- **Scope.** Python servers over stdio only, with `mcp==1.30.0` and the standard
  library in the image. The evaluation corpus is synthetic, not drawn from servers
  in the wild.

## Related work

SCRAM reimplements a small subset of these ideas and evaluates them independently.
It does not claim to improve on them.

- **mcp-sec-audit** ([arXiv:2603.21641](https://arxiv.org/abs/2603.21641),
  [code](https://github.com/nyit-vancouver/mcp-sec-audit)): static pattern matching
  plus sandboxed dynamic fuzzing and monitoring (Docker + eBPF) for Python MCP
  servers, including tool-metadata analysis. SCRAM uses strace instead of eBPF, and
  does no fuzzing or metadata analysis.
- **FlowGuard** ([arXiv:2607.14754](https://arxiv.org/abs/2607.14754)): an
  evidence-grounded MCP security detection pipeline with risk triage, probe
  generation and evidence adjudication. SCRAM's "no evidence, no finding" policy
  follows the same principle in a much simpler form.
- **MCP-SandboxScan** ([arXiv:2601.01241](https://arxiv.org/abs/2601.01241)): runs
  MCP tools in a WebAssembly/WASI sandbox and reports source-to-sink exposures and
  filesystem capability violations. SCRAM uses containers and syscall tracing
  instead.

## Development

```bash
pytest -m "not docker"   # 181 unit tests, ~20 s, no Docker needed
pytest                   # all 194 tests, including end-to-end sandbox runs (~2.5 min)
```

```
scram/
  cli.py  scan.py          entry point and orchestration
  manifest.py  models.py   scram.json validation, data records
  sandbox.py  driver.py    Docker sandbox, MCP client
  strace_parse.py  proxy_log.py  sink.py  timeline.py   evidence capture and parsing
  paths.py  rules.py       R1–R3
  compare.py  tooldefs.py  replay matching, tool-definition hashes, static annotation
  static.py  sarif.py      ast pass, SARIF 2.1.0 emitter
  schema/                  frozen JSON Schemas
  sandbox_image/           Dockerfile and canary key
corpus/                    evaluation servers
tests/                     pytest; fixtures/real/ holds unedited strace captures
action.yml                 composite GitHub Action
```

## About

SCRAM was built as a B.Tech major project. The code was written with AI
assistance (Claude), including the rule logic in `paths.py`, `rules.py` and
`compare.py`.
