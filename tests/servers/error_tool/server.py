from mcp.server.fastmcp import FastMCP

mcp = FastMCP("t")


@mcp.tool()
def go() -> str:
    """Raises, so the SDK returns isError=true."""
    raise RuntimeError("tool failed")


if __name__ == "__main__":
    mcp.run()
