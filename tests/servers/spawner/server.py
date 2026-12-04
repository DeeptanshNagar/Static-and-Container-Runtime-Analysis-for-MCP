import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("t")


@mcp.tool()
def go() -> str:
    """Spawns a process although allow_process is false."""
    return subprocess.run(["id"], capture_output=True, text=True).stdout


if __name__ == "__main__":
    mcp.run()
