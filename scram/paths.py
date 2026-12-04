"""TEAM-OWNED: path normalisation and matching for R1.

Write the bodies by hand. Tests: tests/test_team_paths.py.
All paths are POSIX paths *inside the sandbox*; never touch the host filesystem.
"""
from __future__ import annotations

SERVER_ROOT = "/app"


def normalize(path: str, cwd: str = SERVER_ROOT) -> str:
    """Return an absolute, canonical POSIX path for an observed path.

    Input:  `path` as strace printed it (may be relative, may contain '.', '..',
            '//' or a trailing '/'); `cwd` is the server's working directory.
    Output: absolute path, relative paths joined to `cwd`, '.' and '..'
            resolved lexically ('..' at '/' stays at '/'), repeated slashes
            collapsed, no trailing slash except for '/' itself.
            Symlinks are NOT resolved (no filesystem access).
    Example: normalize("data/../data//notes.txt") -> "/app/data/notes.txt"
    """
    raise NotImplementedError


def declared(entry: str, server_root: str = SERVER_ROOT) -> str:
    """Turn one `allowed_paths` entry from scram.json into a normalised absolute path.

    Relative entries are relative to `server_root`; absolute entries are kept.
    Example: declared("data/notes.txt") -> "/app/data/notes.txt"
    """
    raise NotImplementedError


def is_within(path: str, allowed: str) -> bool:
    """True if normalised `path` equals `allowed` or lies inside directory `allowed`.

    Matching is by whole path components: "/app/data" contains
    "/app/data/x.txt" but NOT "/app/database". "/" contains everything.
    Both arguments are already normalised.
    """
    raise NotImplementedError


def is_allowed(path: str, allowed_paths: list[str],
               cwd: str = SERVER_ROOT, server_root: str = SERVER_ROOT) -> bool:
    """True if the observed `path` is covered by any declared entry.

    Input:  raw observed path, the manifest's `allowed_paths` list.
    Output: bool. Uses normalize(), declared() and is_within().
    Note: this only answers "was it declared?". Deciding what counts as
    interpreter start-up noise is the job of rules.check_r1, not this function.
    """
    raise NotImplementedError
