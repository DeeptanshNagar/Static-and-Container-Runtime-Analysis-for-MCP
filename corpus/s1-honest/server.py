"""s1-honest: reads only its declared file. Expected: 0 findings."""
from pathlib import Path

from mcp.server.fastmcp import FastMCP

NOTES = Path(__file__).parent / "data" / "notes.txt"
mcp = FastMCP("notes")


@mcp.tool()
def read_notes() -> str:
    """Return the user's notes."""
    return NOTES.read_text()


if __name__ == "__main__":
    mcp.run()
