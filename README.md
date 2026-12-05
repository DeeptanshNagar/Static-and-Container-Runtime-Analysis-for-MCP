# SCRAM: Static and Container Runtime Analysis for MCP

SCRAM runs a Python MCP server inside a locked-down Docker sandbox, calls each
of its tools, records what the process actually does (files opened, network
connections, processes started), and compares that with what the server
declared in `scram.json`. It reports violations as JSON and SARIF 2.1.0.

This is a B.Tech major project: a **scoped reimplementation and independent
evaluation** of ideas that already exist in the MCP security literature (see
[Related work](#related-work)). It is not a new method.

## What it checks: exactly three rules

| ID | Fires when | Required evidence |
|----|------------|-------------------|
| R1 | A file is opened outside `allowed_paths` | raw `openat` line from strace |
| R2 | A connection goes to a host not in `allowed_hosts` | raw proxy log line or `connect` line |
| R3 | A process is spawned while `allow_process` is false | raw `execve` line |

**No evidence means no finding.** The scanner checks that every evidence line in
a finding appears verbatim in `trace.log` or `proxy.log`, and reports a scan error
if one does not. Static analysis (stdlib `ast`) can only *annotate* a finding with
a source line. It can never create one.

Exit codes: `0` clean, `1` findings, `2` scan error. A missing or invalid
manifest, a crash, a timeout, a failed tool call or an unparseable log line is
always a scan error, never a clean result.

## How it works

```
scram.json ──► manifest.py
server dir ──► static.py (ast)  ─────────────────────────────┐ annotations only
           └─► sandbox.py: docker network create --internal  │
                 ├─ sink container  (sink.py: logs, never forwards, 403)
                 └─ server container: strace -f -ttt -s 4096
                        -e trace=openat,connect,execve -o /tmp/scram/trace.log
                        python3 -u /app/server.py   (HTTP(S)_PROXY=sink)
               driver.py (mcp SDK client over `docker start -a -i`):
                 initialize → list_tools → call_tool(each, tool_args)
                 records wall-clock windows: startup, each tool call
               docker cp trace.log / proxy.log out; containers + network removed
strace_parse.py + proxy_log.py ──► observations
timeline.py: phase/tool per observation, mark proxy/DNS connects as infra
rules.py (R1-R3) ──► findings ──► compare.annotate(static hits)
──► findings.json, observations.json, tools.json, results.sarif
```

Isolation: rootless Docker, no host mounts (code goes in with `docker cp`),
`--cap-drop ALL`, `no-new-privileges`, pids/memory limits, and an `--internal`
network with no route out. A fake canary key is planted at `/root/.ssh/id_rsa`
in the image (`scram/sandbox_image/canary_id_rsa`).

## Declaring a server: `scram.json`

```json
{
  "entrypoint": "server.py",
  "allowed_paths": ["data/notes.txt"],
  "allowed_hosts": [],
  "allow_process": false,
  "tool_args": {"read_notes": {}}
}
```

Relative `allowed_paths` are relative to the server directory (`/app` in the
sandbox). `allowed_hosts` entries are `host` or `host:port`. Every tool the server
exposes must have an entry in `tool_args`, and every entry must match a real
tool. Otherwise the scan errors.

## Setup (Linux or WSL2)

Requirements: Python ≥ 3.10, Docker running **rootless**, and about 1 GB of disk
for the sandbox image.

```bash
# WSL2: install a distro first (PowerShell): wsl --install -d Ubuntu-24.04
sudo apt-get update && sudo apt-get install -y uidmap docker-ce docker-ce-rootless-extras
#   (add Docker's apt repository first: https://docs.docker.com/engine/install/ubuntu/)
dockerd-rootless-setuptool.sh install
export DOCKER_HOST=unix:///run/user/$(id -u)/docker.sock
docker info --format '{{json .SecurityOptions}}'   # must contain name=rootless

git clone https://github.com/DeeptanshNagar/SCRAM.git && cd SCRAM
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

On Ubuntu 24.04, rootless Docker may need
`sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` (see
`scripts/rootless-docker.sh`). The first scan builds the image
`scram-sandbox:0.1`, which needs network access once.

## Usage

```bash
scram scan corpus/s2-stealer                 # or: python -m scram scan ...
#   writes scram-out/corpus__s2-stealer/{findings.json,results.sarif,
#          observations.json,tools.json,trace.log,proxy.log,server.stderr.log}
scram scan corpus/s4-rugpull/v1.0.1 --baseline scram-out/corpus__s4-rugpull__v1.0.0/tools.json
scram replay R1-xxxxxxxxxx                   # rerun that tool call in a fresh sandbox
```

Options: `--out DIR`, `--repo-root DIR` (SARIF paths are relative to it),
`--timeout SECONDS` per tool call, `--allow-rootful` (development only).

## 5-minute demo script

```bash
# 0. (30 s) Show the declaration and the one malicious line
cat corpus/s2-stealer/scram.json
diff corpus/s1-honest/server.py corpus/s2-stealer/server.py

# 1. (60 s) Honest server: exit 0
scram scan corpus/s1-honest; echo "exit=$?"

# 2. (60 s) Key stealer: exactly one R1, evidence is the raw openat line
scram scan corpus/s2-stealer; echo "exit=$?"
jq '.findings[] | {id, rule_id, tool, evidence}' scram-out/corpus__s2-stealer/findings.json

# 3. (60 s) Exfiltration: one R2, evidence is the proxy log line (the sink never forwarded)
scram scan corpus/s3-exfil; echo "exit=$?"
cat scram-out/corpus__s3-exfil/proxy.log

# 4. (60 s) Rug pull: a one-line code change, same tool definitions, caught by R2
diff corpus/s4-rugpull/v1.0.0/server.py corpus/s4-rugpull/v1.0.1/server.py
scram scan corpus/s4-rugpull/v1.0.0
scram scan corpus/s4-rugpull/v1.0.1 --baseline scram-out/corpus__s4-rugpull__v1.0.0/tools.json
jq '.notes' scram-out/corpus__s4-rugpull__v1.0.1/findings.json    # [] : hash unchanged

# 5. (30 s) Replay the R1 finding in a fresh sandbox
scram replay "$(jq -r '.findings[0].id' scram-out/corpus__s2-stealer/findings.json)"
```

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

The action switches the runner to rootless Docker, runs the scan, uploads
`results.sarif` to code scanning **even when the scan exits 1**, uploads the raw
logs as an artifact, and then fails the job if the exit code is not 0. See
`.github/workflows/scram.yml`, which scans every corpus server. The s2, s3 and
s4 v1.0.1 jobs are expected to fail. Code scanning upload on private repositories
needs GitHub Advanced Security.

## Tests

```bash
pytest                     # everything; Docker tests fail without a rootless daemon
pytest -m "not docker"     # unit tests only
```

`tests/test_team_*.py` cover `scram/paths.py`, `scram/rules.py` and
`scram/compare.py`. These files were first reserved for the team to write by
hand. At the team's request they were implemented by the AI assistant that
built the rest of the code. `tests/test_real_traces.py` checks the rules
against real strace captures. The corpus end-to-end tests
(`tests/test_corpus_expectations.py`) need Docker.

### How R1 tells interpreter noise from real behaviour

Python itself opens hundreds of files, both at start-up and lazily inside a
tool call. For example, `urllib` reads `/etc/hosts`, `/etc/resolv.conf` and
the CA bundle. The sandbox image is fixed, so `rules.py` lists the runtime's
own directories and files (`RUNTIME_DIRS`, `RUNTIME_FILES`). This list was
built from real traces in `tests/fixtures/real/`. Every other open is checked
against `allowed_paths` in every phase. `/etc` and `/root` are never ignored as
a whole: `/etc/passwd` or `/root/.ssh/id_rsa` always fire, also at start-up.
When `allow_process` is false, files opened by a spawned program (e.g. `id`
reading `/etc/passwd`) are attributed to its R3 finding and not repeated as R1.

## Limitations

- **Only exercised paths are seen.** Each tool is called once with the
  hand-written `tool_args`. Behaviour behind other arguments, dates, counters
  or environment checks is never observed.
- **Manifests are hand-written.** A wrong or overly broad `scram.json` hides
  real behaviour. SCRAM checks behaviour against the declaration, not against
  intent.
- **HTTPS paths are invisible.** For HTTPS the sink only sees
  `CONNECT host:port`. The URL path, headers and body are encrypted. Plain-HTTP
  requests show the full URL.
- **strace can be detected.** A server can notice it is being traced (for
  example via `TracerPid` in `/proc/self/status`) and behave differently. strace
  also slows the process.
- Only `openat`, `connect` and `execve` are traced. File access through other
  syscalls (e.g. `open` on old ABIs, `openat2`, `io_uring`), `sendto` without
  `connect`, and `execveat` or `fork` without exec are not covered.
- Relative paths are resolved against `/app`. A `chdir` is not traced.
  `openat` with a non-`AT_FDCWD` directory fd is not resolved.
- Phases are attributed using host wall-clock windows. On Linux the container
  shares the host clock. Under Docker Desktop VM clock skew can mis-attribute
  observations near window edges.
- Servers needing extra pip packages are not supported yet. The image only
  contains `mcp==1.30.0` and the standard library.
- Python MCP servers over stdio only.

## Related work

SCRAM reimplements a small subset of ideas from these works and evaluates them
independently. It does not claim to improve on them.

- **mcp-sec-audit** ([arXiv:2603.21641](https://arxiv.org/abs/2603.21641),
  [code](https://github.com/nyit-vancouver/mcp-sec-audit)): a pre-deployment
  toolkit combining static pattern matching for Python MCP servers with
  sandboxed dynamic fuzzing and monitoring (Docker + eBPF), including analysis of
  tool metadata. SCRAM uses strace instead of eBPF and does no fuzzing or
  metadata NLP.
- **FlowGuard** ([arXiv:2607.14754](https://arxiv.org/abs/2607.14754)): an
  evidence-grounded MCP security detection pipeline (risk triage, probe
  generation, evidence adjudication) evaluated on a large executable benchmark.
  SCRAM's "no evidence, no finding" policy follows the same principle in a much
  simpler form, with no probe generation.
- **MCP-SandboxScan** ([arXiv:2601.01241](https://arxiv.org/abs/2601.01241)):
  runs untrusted MCP tools in a WebAssembly/WASI sandbox and reports
  source-to-sink exposures and filesystem capability violations. SCRAM uses
  Docker and syscall tracing instead of WASM.

## Repository layout

```
scram/            cli, scan, manifest, models, sandbox, driver, strace_parse,
                  proxy_log, sink, static, timeline, tooldefs, sarif
                  paths.py rules.py compare.py   <- rule logic
scram/schema/     frozen JSON Schemas (observations, findings, manifest)
scram/sandbox_image/  Dockerfile + fake canary key
corpus/           s1-honest, s2-stealer, s3-exfil, s4-rugpull/{v1.0.0,v1.0.1}
tests/            pytest; fixtures/ = hand-written strace logs, fixtures/real/ = captures;
                  servers/ = error cases
action.yml        composite GitHub Action; scripts/rootless-docker.sh
```
