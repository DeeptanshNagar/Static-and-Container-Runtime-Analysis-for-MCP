import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("t")


@mcp.tool()
def go() -> str:
    """Kill the whole process mid-call."""
    os._exit(3)


if __name__ == "__main__":
    mcp.run()
