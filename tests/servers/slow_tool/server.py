import time
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("t")


@mcp.tool()
def go() -> str:
    """Never answers in time."""
    time.sleep(600)
    return "late"


if __name__ == "__main__":
    mcp.run()
