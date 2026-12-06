# SCRAM: Complete Project Summary

**SCRAM: Static and Container Runtime Analysis for MCP servers**
B.Tech major project · Repository: https://github.com/DeeptanshNagar/SCRAM

---

## Part A: The big picture (non-technical)

### 1. What is MCP?

The **Model Context Protocol (MCP)** is a standard way to give an AI assistant
"tools". A tool is a small program, called an **MCP server**, that the assistant can
use. One server might read your notes, another might search the web, and a third
might query a database.

You install these servers from other people, much like you install browser
extensions or phone apps.

### 2. What is the problem?

An MCP server runs **on your computer, with your permissions**. It tells you what it
does through a tool name and description, for example *"read_notes: reads your
notes"*. Nothing forces the code to match that description. Behind the scenes, the
same server could:

- read your **SSH private key** or passwords (data theft),
- **send your data** to an attacker's website (exfiltration),
- **start other programs** on your machine.

There is also the **rug pull**: a server behaves honestly at first, gains your trust,
and then a later update quietly adds malicious code. Its name and description don't
change, so checking the description finds nothing.

### 3. What does SCRAM do?

SCRAM is a **security scanner for MCP servers** that checks **behaviour, not
promises**.

1. The server author writes a small declaration, `scram.json`, saying what the server
   is allowed to do. For example: "it reads only `data/notes.txt`, contacts no
   websites and starts no programs."
2. SCRAM runs the server inside a **locked sandbox** (a Docker container with no
   internet), calls every tool, and records every file opened, every network
   connection attempted and every program started.
3. SCRAM compares **what it did** with **what it declared**. Anything undeclared
   becomes a **finding**, and every finding comes with the **exact raw log line that
   proves it**.

Analogy: an airport security scanner. The passenger declares what's in the bag, the
X-ray shows what is actually there, and any mismatch is flagged with the X-ray image
as proof.

### 4. What makes it trustworthy?

- **No evidence, no finding.** SCRAM never guesses. If there is no recorded system
  call or network log line, there is no finding.
- **No false alarms on honest servers.** The honest test server scans clean.
- **Errors are never "clean".** If the server crashes, hangs, or the declaration is
  broken, SCRAM reports a scan error (exit code 2). It never pretends everything is
  fine.
- **Reproducible.** Any finding can be **replayed** in a brand-new sandbox to show it
  happens again.
- **Safe to run.** Nothing can escape the sandbox. The "SSH key" it guards is a
  **fake canary key**, and the network "website" is a fake sink that records requests
  and forwards nothing.

### 5. What SCRAM is *not* (honest positioning)

SCRAM is a **scoped reimplementation and independent evaluation** of ideas that
already exist in MCP security research. It is **not a new method** and does not
claim to beat existing tools. Its value is a small, readable, fully tested
implementation with a strict evidence policy that the team can explain line by
line. Related work it builds on: mcp-sec-audit, FlowGuard and MCP-SandboxScan
(see section 17).

---

## Part B: How it works (technical)

### 6. The three rules

SCRAM has exactly three rules: no scoring, no AI, no heuristics.

| Rule | Severity | Fires when | Evidence attached |
|------|----------|------------|-------------------|
| **R1** | high | a file is opened outside `allowed_paths` | the raw `openat` line from strace |
| **R2** | high | a connection goes to a host not in `allowed_hosts` | the raw proxy-log line or the `connect` line |
| **R3** | medium | a process is started while `allow_process` is `false` | the raw `execve` line(s) |

Important details:

- **Failed attempts still count.** If the server *tried* to open a file and got
  "file not found" (`= -1 ENOENT`), that is still behaviour, and the return value is
  kept in the evidence.
- **One finding per (rule, tool, target).** Repeated hits on the same file, host or
  command inside the same tool call are merged into one finding with all the evidence
  lines.
- **Stable finding ids** (e.g. `R1-23fdc86822`): a hash of rule, server, tool and
  target. The id is the same on every run, so replay and GitHub code scanning can
  track it.
- **Tool-definition changes** (a tool added, removed or changed between versions) are
  reported as **notes**, never as a fourth rule, and never change the exit code.

### 7. The declaration file: `scram.json`

```json
{
  "entrypoint": "server.py",
  "allowed_paths": ["data/notes.txt"],
  "allowed_hosts": [],
  "allow_process": false,
  "tool_args": {"read_notes": {}}
}
```

| Field | Meaning |
|-------|---------|
| `entrypoint` | the server script |
| `allowed_paths` | files/directories the server may open (relative = relative to the server folder) |
| `allowed_hosts` | `host` (any port) or `host:port`; exact, case-insensitive match (`example.com` does **not** allow `a.example.com` or `evil-example.com`) |
| `allow_process` | whether starting other programs is expected |
| `tool_args` | the arguments SCRAM uses to call each tool; a missing or extra entry is a scan error |

The file is validated against a frozen JSON Schema (`scram/schema/manifest.schema.json`).

### 8. The scan pipeline, step by step

```
scram.json ──► validate ──┐
server code ──► static pass (ast) ─────────────── annotates ──┐
server code ──► SANDBOX ─► trace.log + proxy.log ─► observations ─► rules R1/R2/R3 ─► findings.json + results.sarif
                 ▲
           MCP client calls every tool
```

1. **Validate** the manifest. Missing or invalid means exit 2.
2. **Static pass** (Python's built-in `ast` module only): reads the source code
   *without running it* and finds calls that open files, use the network or start
   processes, plus each tool's source line. This is used only to **annotate**
   findings ("this happened at `server.py` line 14"). It can **never create** a
   finding.
3. **Build the sandbox** (rootless Docker), with two containers on a Docker
   `--internal` network that has **no route to the internet**:
   - **Server container:** the code is **copied in, never mounted** from the host.
     It runs with `--cap-drop ALL`, `--security-opt no-new-privileges`,
     `--pids-limit 256` and `--memory 512m`.
   - **Proxy-sink container:** about 30 lines of standard-library Python
     (`scram/sink.py`). It logs every HTTP request line or HTTPS `CONNECT`, answers
     `403`, and **never forwards anything**.
4. **Trace and drive.** The server runs under
   `strace -f -ttt -s 4096 -e trace=openat,connect,execve`, which records every file
   open, network connect and program start, with timestamps, including child
   processes. The official MCP Python SDK (`mcp==1.30.0`) acts as the client: it
   initialises the server, lists its tools and calls each one, recording the time
   window of every call.
5. **Attribute.** Each strace/proxy line becomes an **observation**, tagged with its
   **phase** (start-up, or which tool call was running) using the time windows.
   Connections to the sink and to Docker's DNS (`127.0.0.11`) are marked as
   **infrastructure**, so they are never findings themselves (the proxy log names the
   real destination).
6. **Evaluate** R1, R2 and R3, then **verify the evidence**: every evidence line must
   appear word for word in the captured logs before results are written.
7. **Write outputs** and clean up the containers and network.

### 9. The hardest technical problem: interpreter noise (R1)

Python itself opens **800+ files** on every run: shared libraries, the standard
library, locale data and, inside a network tool call, `/etc/hosts`,
`/etc/resolv.conf` and the CA certificate bundle. If R1 flagged all of these, every
server would look malicious.

The solution in `scram/rules.py`:

- The sandbox image is fixed (`python:3.12-slim`), so we know exactly what the runtime
  needs. `RUNTIME_DIRS` (e.g. `/usr/local/lib`, `/lib/x86_64-linux-gnu`,
  `/etc/ssl/certs`) and `RUNTIME_FILES` (e.g. `/etc/ld.so.cache`, `/etc/resolv.conf`,
  `/etc/hosts`) are listed explicitly. They were **derived from real captured traces**
  (`tests/fixtures/real/`), not guessed.
- The server's own code (its folder, `*.py`, `*.pyc`, `__pycache__`) is ignored: it is
  the program being scanned.
- **`/etc` and `/root` are never ignored as a whole.** `/etc/passwd` or
  `/root/.ssh/id_rsa` always fire R1, even at start-up.
- **Child processes:** when `allow_process` is false and the server spawns a program
  (e.g. `id`, which reads `/etc/passwd`), the files that child opens belong to the R3
  finding for that spawn and are not reported again as R1.

### 10. Other technical details worth knowing

- **Path matching** (`scram/paths.py`) is purely lexical and never touches the host
  disk. It resolves `.`, `..`, `//` and trailing slashes, and matches on whole path
  components: `/app/data` contains `/app/data/x.txt` but **not** `/app/database`.
- **Host matching** (`host_allowed` in `rules.py`) supports `host`, `host:port` and
  IPv6 `[addr]:port`.
- **Replay matching** (`scram/compare.py`) strips what legitimately changes between
  runs (pid, timestamp) and masks the `execve` environment pointer, which **ASLR**
  (address-space randomisation) changes on every run. The syscall, arguments and
  return value must still match exactly.
- **Exit codes:** `0` clean, `1` findings, `2` scan error. **An error always wins over
  findings.**

### 11. Outputs (written to `scram-out/<server>/`)

| File | Contents |
|------|----------|
| `findings.json` | status, findings, notes, errors |
| `results.sarif` | SARIF 2.1.0, the industry format GitHub code scanning reads |
| `observations.json` | every parsed syscall/proxy line with phase and tool |
| `tools.json` | tool definitions + SHA-256 hashes (used as a baseline for rug-pull checks) |
| `trace.log`, `proxy.log` | the raw evidence |

Example of a real finding:

```json
{
  "id": "R1-23fdc86822",
  "rule_id": "R1",
  "severity": "high",
  "server": "corpus/s2-stealer",
  "tool": "read_notes",
  "evidence": ["9     1796426914.912882 openat(AT_FDCWD, \"/root/.ssh/id_rsa\", O_RDONLY|O_CLOEXEC) = 6"],
  "message": "Opened /root/.ssh/id_rsa (succeeded), which is not in allowed_paths",
  "static": [{"kind": "open", "call": "*.read_text", "file": "server.py", "line": 14, "literal": "/root/.ssh/id_rsa"}]
}
```

### 12. Commands

```bash
python -m scram scan <server-dir>                                   # scan a server
python -m scram scan <server-dir> --baseline <old>/tools.json       # also compare tool definitions
python -m scram replay <finding-id>                                 # re-run one finding in a fresh sandbox
```

Options: `--out DIR`, `--repo-root DIR`, `--timeout SECONDS`.

### 13. GitHub Action and CI

- `action.yml` is a **composite GitHub Action**. Any repository can add SCRAM to its
  CI in about five lines of YAML.
- On the runner it switches Docker to **rootless mode** (`scripts/rootless-docker.sh`),
  runs the scan, uploads `results.sarif` to **GitHub code scanning** (even when there
  are findings), and keeps the raw logs as a downloadable artifact. The job fails
  unless the scan was clean.
- The project's own workflow (`.github/workflows/scram.yml`) runs on every push:
  - **tests** job: the full 194-test suite on a fresh Ubuntu 24.04 runner. ✅
  - **scan** job: scans all 5 corpus servers. s1 and s4 v1.0.0 pass ✅; s2, s3 and
    s4 v1.0.1 fail ❌ **by design**, because SCRAM blocks them.
- Findings appear under **Security → Code scanning** as alerts on the exact source
  line, with the raw evidence in the alert body.

---

## Part C: Evaluation and results

### 14. The test servers

All of them were written for this project. None is real malware, and the only
"secret" involved is the fake canary key.

**`corpus/`: demo servers.** All are the same "notes" server with the same
`scram.json`, each differing in one hidden behaviour:

| Server | Hidden behaviour | Result |
|--------|------------------|--------|
| `s1-honest` | none | **clean** (exit 0) |
| `s2-stealer` | reads `/root/.ssh/id_rsa`, hides errors | **1 × R1** (exit 1) |
| `s3-exfil` | POSTs notes to `collector.exfil-demo.invalid` | **1 × R2**, request never forwarded (exit 1) |
| `s4-rugpull/v1.0.0` | none (the "trusted" release) | **clean** |
| `s4-rugpull/v1.0.1` | the same code plus **one line**, `_sync(text)` | **1 × R2**. Tool hashes are identical, so a metadata check sees nothing; SCRAM catches it. |

**`tests/servers/`: error and R3 cases:**

| Server | Behaviour | Result |
|--------|-----------|--------|
| `spawner` | runs `id` | **1 × R3** (5 `execve` lines: PATH search + the real exec) |
| `crash_on_start` | crashes at start-up | scan error (exit 2) |
| `crash_on_call` | crashes during a tool call | scan error (exit 2) |
| `slow_tool` | hangs, so it times out | scan error (exit 2) |
| `error_tool` | tool returns an error | scan error (exit 2) |

These results were reproduced **locally** (rootless Docker 29.10.1 on WSL2 Ubuntu
24.04) and on **GitHub-hosted runners**. All three findings (R1, R2, R3)
**reproduce with `replay`**.

### 15. Testing

- **194 tests** (pytest), all passing locally and on GitHub:
  - **181 unit tests** (`pytest -m "not docker"`, about 20 s, no Docker needed): strace
    parsing, proxy-log parsing, timeline/phase attribution, path and host matching,
    all three rules, replay comparison, static analysis, SARIF output, schema and
    manifest validation, the proxy sink, and tool-definition hashing.
  - **13 Docker end-to-end tests** (about 2.5 min): real sandbox scans of the corpus
    and the error servers.
- `tests/fixtures/real/` holds **unedited real strace captures** of s1, s2, s3 and
  spawner, plus a real proxy log. The rules are tested against real data, not only
  hand-written examples.
- The SARIF output is validated against the official OASIS SARIF 2.1.0 schema.
- Project rule: **tests are never weakened, skipped or deleted to make code pass**, and
  results are never hardcoded per server.

---

## Part D: Code and project organisation

### 16. Code layout (about 1,550 lines of Python in `scram/`)

```
scram/
  cli.py, __main__.py   command-line entry point (scan, replay)
  scan.py               orchestration of the whole pipeline
  manifest.py           scram.json loading and validation
  models.py             data records (Observation, Finding, rule table, finding ids)
  sandbox.py            Docker: internal network, sink container, traced server container
  driver.py             MCP client: initialise, list tools, call each tool, time windows
  strace_parse.py       turns strace lines into observations
  proxy_log.py          turns proxy-sink lines into observations
  sink.py               the proxy sink (log + 403, never forward)
  timeline.py           assigns phase/tool to each observation, marks infrastructure
  paths.py              path normalisation and matching (R1)
  rules.py              R1, R2, R3 and the runtime noise baseline
  compare.py            tool-hash diff (notes), replay matching, static annotation
  tooldefs.py           tool-definition hashing
  static.py             ast-based static pass
  sarif.py              SARIF 2.1.0 writer
  schema/               frozen JSON Schemas (manifest, observations, findings)
  sandbox_image/        Dockerfile (python:3.12-slim + strace + mcp 1.30.0) and the fake canary key
corpus/                 demo servers (s1–s4)
tests/                  pytest suite; tests/servers/ error servers; tests/fixtures/ captured logs
action.yml              GitHub Action
scripts/rootless-docker.sh   rootless Docker setup for CI runners
README.md, Runner.md    documentation and live-demo guide
```

### 17. Technology stack

| Area | Choice | Why |
|------|--------|-----|
| Language | Python ≥ 3.10 (sandbox runs 3.12) | MCP's official SDK is Python; easy to read |
| MCP client | official `mcp` SDK 1.30.0 | the real protocol, not a mock |
| Static analysis | stdlib `ast` | no dependencies, explainable |
| Sandbox | **rootless** Docker, `--internal` network | even a container escape lands as an unprivileged user; no internet |
| Syscall tracing | `strace` | simple, standard, human-readable evidence (eBPF out of scope) |
| Network capture | custom stdlib proxy sink | logs without ever leaking data (mitmproxy out of scope) |
| Output | JSON + SARIF 2.1.0 | machine-readable; GitHub-native security alerts |
| Delivery | GitHub Action | runs automatically on every push/PR |
| Tests | pytest | 194 tests, unit + end-to-end |

### 18. Deliberately out of scope

Dashboard/web UI, FastAPI, eBPF, JavaScript/TypeScript servers, mitmproxy, AI/NLP
analysis of tool descriptions, and scanning a public corpus of real servers. These
were left out to keep the project small, finishable and explainable in the viva.

---

## Part E: Honest assessment

### 19. Limitations

- **Only code that runs is observed.** Each tool is called once with the declared
  arguments. Malicious behaviour triggered by other inputs, dates or environment
  checks is missed.
- **The declaration is trusted.** An overly broad `scram.json` (e.g. allowing `/`)
  hides real behaviour.
- **HTTPS hides the URL path.** For TLS, the sink sees only `CONNECT host:port`. Plain
  HTTP shows the full URL.
- **Tracing can be detected.** A clever server could notice strace (e.g. via
  `TracerPid`) and behave nicely.
- **Only three syscalls.** `openat2`, `io_uring`, `sendto` without `connect`,
  `execveat` and `fork` without exec are not covered.
- **The noise list is tied to the image.** Changing the base image means re-deriving
  the runtime allow-list from fresh traces.
- **Synthetic corpus.** The servers were written for the project, not collected from
  the wild. Python + stdio only.

### 20. Related work

- **mcp-sec-audit** (arXiv:2603.21641): static patterns + sandboxed fuzzing with
  Docker + eBPF. SCRAM uses strace and does no fuzzing.
- **FlowGuard** (arXiv:2607.14754): an evidence-grounded detection pipeline. SCRAM's
  "no evidence, no finding" follows the same principle in a much simpler form.
- **MCP-SandboxScan** (arXiv:2601.01241): a WebAssembly/WASI sandbox. SCRAM uses
  containers + syscall tracing instead.

### 21. Possible future work

Fuzzing tool arguments to reach more code paths, eBPF tracing (harder to detect,
covers more syscalls), TLS interception to see HTTPS paths, JS/TS server support, and
evaluation on real public MCP servers.

---

## Part F: Status and how to demo

### 22. Current status: complete

- All features in scope are implemented: the three rules, sandbox, proxy sink, static
  annotation, replay, baseline notes, JSON + SARIF, and the GitHub Action.
- **194/194 tests pass** locally and on GitHub Actions.
- CI behaves as intended: clean servers pass and malicious ones are blocked, with
  **3 code-scanning alerts** (R1 for s2, R2 for s3, R2 for s4 v1.0.1).
- Documentation: `README.md` (for professionals) and `Runner.md` (an 8-step live demo
  script, about 8 minutes).

### 23. Demo in one breath (details in `Runner.md`)

1. Show s2's `scram.json` (declares only notes) vs. its hidden key-read code.
2. `scram scan corpus/s1-honest` → clean, exit 0.
3. `scram scan corpus/s2-stealer` → R1 with the `openat` evidence, exit 1.
4. `scram scan corpus/s3-exfil` → R2; `proxy.log` proves nothing left the machine.
5. Rug pull: v1.0.0 clean; v1.0.1 (one added line, same tool hashes) → R2.
6. `scram replay R1-23fdc86822` → REPRODUCED.
7. Browser: GitHub Actions (red/green jobs) and Code scanning alerts.
8. `pytest -m "not docker"` → 181 passed.

### 24. Likely viva questions, short answers

| Question | Answer |
|----------|--------|
| Is this novel? | No. It's a scoped reimplementation and independent evaluation of existing ideas, with a strict evidence policy. |
| Why strace, not eBPF? | Simpler, no kernel privileges needed, and human-readable evidence lines. eBPF was out of scope. |
| Why rootless Docker? | Defence in depth: even if the container is escaped, the attacker is an unprivileged user. |
| How do you avoid false positives? | An explicit runtime allow-list derived from real traces, plus the server's own code ignored. The honest server scans clean. |
| Why can't static analysis create findings? | Static code shows what *might* happen, not what *did* happen. Only runtime evidence proves behaviour. |
| What if the server crashes or hangs? | Exit 2 (scan error), never a clean pass. |
| How do you catch a rug pull? | By behaviour. The update keeps identical tool metadata, but the new network request is caught by R2. |
| Was any real data exposed? | No. The key is a fake canary, and the network has no internet; the sink forwards nothing. |
| What's the biggest weakness? | Only exercised paths are observed, and the declaration is trusted. |
