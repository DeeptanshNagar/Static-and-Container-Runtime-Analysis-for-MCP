"""Attach facts to observations: which phase/tool window they fall in, and
whether a connect() went to sandbox infrastructure. No rule decisions here.
"""
from __future__ import annotations

from .models import Observation


def assign_phases(observations: list[Observation], windows) -> None:
    """Set obs.phase and obs.tool from host wall-clock windows (driver.Window list).

    startup -> inside the startup window; tool -> inside a tool-call window;
    between -> after startup but outside every tool window; unknown -> before
    startup began (clock skew) or when there are no windows at all.
    """
    startup = next((w for w in windows if w.phase == "startup"), None)
    for obs in observations:
        obs.phase, obs.tool = "unknown", None
        for w in windows:
            if w.start <= obs.ts <= w.end:
                obs.phase, obs.tool = w.phase, w.tool
                break
        else:
            if startup is not None and obs.ts > startup.start:
                obs.phase = "between"


def mark_infra(observations: list[Observation], infra_addresses: set[str]) -> None:
    """connect() to the proxy sink or Docker DNS is the sandbox, not the server's target."""
    for obs in observations:
        if obs.kind == "connect":
            obs.infra = obs.address in infra_addresses
