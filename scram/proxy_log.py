"""Parse the proxy sink log into Observation records (kind="proxy")."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from .models import Observation

LINE = re.compile(r"^(?P<ts>\d+\.\d+)\t(?P<req>.*)$")
REQUEST = re.compile(r"^(?P<method>[A-Z]+) (?P<target>\S+) HTTP/\d(?:\.\d)?$")
DEFAULT_PORT = {"http": 80, "https": 443}


def parse_log(text: str) -> tuple[list[Observation], list[str]]:
    """Return (observations, problems). Lines that name no host are problems, not silence."""
    observations, problems = [], []
    for line in text.splitlines():
        m = LINE.match(line)
        req = REQUEST.match(m["req"]) if m else None
        if not req:
            if line.strip():
                problems.append(f"unparseable proxy log line: {line}")
            continue
        method, target = req["method"], req["target"]
        if method == "CONNECT":                      # HTTPS: only host:port is visible
            parts = urlsplit("//" + target)
            port = parts.port
        else:                                        # plain HTTP: absolute URL
            parts = urlsplit(target)
            port = parts.port or DEFAULT_PORT.get(parts.scheme)
        if not parts.hostname:
            problems.append(f"proxy request without a host: {line}")
            continue
        observations.append(Observation(
            kind="proxy", source="proxy", ts=float(m["ts"]), pid=None, raw=[line],
            method=method, host=parts.hostname, port=port, target=target))
    return observations, problems
