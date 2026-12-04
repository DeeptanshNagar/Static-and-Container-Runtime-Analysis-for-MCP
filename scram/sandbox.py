"""Docker sandbox: one internal network, one proxy-sink sidecar, one traced server.

No host mounts: server code goes in with `docker cp`, logs come out with
`docker cp`. That is why containers are not started with --rm; `close()` always
removes the containers and the network.
"""
from __future__ import annotations

import json
import subprocess
import uuid
from importlib import resources
from pathlib import Path

IMAGE = "scram-sandbox:0.1"
TRACE_FILE = "/tmp/scram/trace.log"     # inside the server container
SINK_LOG = "/tmp/sink.log"              # inside the sink container
SINK_ALIAS = "scram-sink"
SINK_PORT = 8080
DOCKER_DNS = "127.0.0.11"               # Docker's embedded resolver on user networks
STRACE = ["strace", "-f", "-ttt", "-s", "4096",
          "-e", "trace=openat,connect,execve", "-o", TRACE_FILE]


class SandboxError(Exception):
    """Docker is missing, misconfigured, or a docker command failed."""


def docker(*args: str, timeout: float = 120, check: bool = True) -> subprocess.CompletedProcess:
    try:
        proc = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as exc:
        raise SandboxError(f"docker not found on PATH: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise SandboxError(f"docker {args[0]} timed out after {timeout}s") from exc
    if check and proc.returncode != 0:
        raise SandboxError(f"docker {' '.join(args[:2])} failed: {proc.stderr.strip()}")
    return proc


def check_docker(allow_rootful: bool = False) -> str:
    """Return the server version; refuse a rootful daemon unless allowed."""
    version = docker("version", "--format", "{{.Server.Version}}").stdout.strip()
    options = docker("info", "--format", "{{json .SecurityOptions}}").stdout
    if "rootless" not in options and not allow_rootful:
        raise SandboxError("Docker daemon is not rootless (SecurityOptions lacks "
                           "'name=rootless'); pass --allow-rootful to override")
    return version


def ensure_image() -> None:
    """Build the sandbox image from the package directory if it is missing."""
    if docker("image", "inspect", IMAGE, check=False).returncode == 0:
        return
    context = Path(str(resources.files("scram")))
    docker("build", "-t", IMAGE, "-f", str(context / "sandbox_image" / "Dockerfile"),
           str(context), timeout=900)


def server_create_args(name: str, network: str, entrypoint: str) -> list[str]:
    """Arguments for `docker create` of the traced server (pure, unit-tested)."""
    proxy = f"http://{SINK_ALIAS}:{SINK_PORT}"
    env = []
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        env += ["-e", f"{var}={proxy}"]
    return ["create", "-i", "--name", name, "--network", network,
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--pids-limit", "256", "--memory", "512m", "-w", "/app", *env,
            IMAGE, *STRACE, "python3", "-u", f"/app/{entrypoint}"]


def sink_run_args(name: str, network: str) -> list[str]:
    """Arguments for `docker run` of the proxy sink sidecar (pure, unit-tested)."""
    return ["run", "-d", "--name", name, "--network", network,
            "--network-alias", SINK_ALIAS, "--cap-drop", "ALL", IMAGE,
            "python3", "-u", "/opt/scram/sink.py", str(SINK_PORT), SINK_LOG]


class Sandbox:
    """Usage:
        sb = Sandbox(server_dir, entrypoint); sb.start()
        ... drive MCP over sb.command() ...
        sb.collect(out_dir)   # copies trace.log and proxy.log out
        sb.close()            # always, in a finally block
    """

    def __init__(self, server_dir: Path, entrypoint: str):
        tag = uuid.uuid4().hex[:8]
        self.server_dir = Path(server_dir)
        self.entrypoint = entrypoint
        self.network = f"scram-net-{tag}"
        self.server = f"scram-srv-{tag}"
        self.sink = f"scram-sink-{tag}"
        self.sink_ip: str | None = None
        self._created: list[str] = []

    @property
    def infra_addresses(self) -> set[str]:
        """Addresses that belong to the sandbox itself, not to the server's targets."""
        return {DOCKER_DNS} | ({self.sink_ip} if self.sink_ip else set())

    def start(self) -> None:
        docker("network", "create", "--internal", self.network)
        self._created.append("network")
        docker(*sink_run_args(self.sink, self.network))
        self._created.append("sink")
        info = json.loads(docker("inspect", self.sink).stdout)[0]
        self.sink_ip = info["NetworkSettings"]["Networks"][self.network]["IPAddress"]
        docker(*server_create_args(self.server, self.network, self.entrypoint))
        self._created.append("server")
        docker("cp", f"{self.server_dir}/.", f"{self.server}:/app")

    def command(self) -> list[str]:
        """argv that starts the server with stdin/stdout attached (for the MCP driver)."""
        return ["docker", "start", "-a", "-i", self.server]

    def mounts(self) -> list:
        return json.loads(docker("inspect", self.server).stdout)[0]["Mounts"]

    def collect(self, out_dir: Path, wait: float = 15) -> int | None:
        """Wait for the server to stop, copy logs out, return its exit code."""
        out_dir.mkdir(parents=True, exist_ok=True)
        try:
            docker("wait", self.server, timeout=wait)
        except SandboxError:
            docker("stop", "-t", "5", self.server, check=False)  # SIGTERM lets strace flush
        docker("cp", f"{self.server}:{TRACE_FILE}", str(out_dir / "trace.log"))
        docker("cp", f"{self.sink}:{SINK_LOG}", str(out_dir / "proxy.log"))
        state = json.loads(docker("inspect", self.server).stdout)[0]["State"]
        return state.get("ExitCode")

    def close(self) -> list[str]:
        """Remove everything this sandbox created. Returns cleanup errors, if any."""
        errors = []
        for kind, args in (("server", ("rm", "-f", self.server)),
                           ("sink", ("rm", "-f", self.sink)),
                           ("network", ("network", "rm", self.network))):
            if kind in self._created:
                proc = docker(*args, check=False)
                if proc.returncode != 0:
                    errors.append(f"cleanup {kind}: {proc.stderr.strip()}")
        self._created.clear()
        return errors
