from scram.driver import Window
from scram.models import Observation
from scram.timeline import assign_phases, mark_infra

W = [Window("startup", None, 10.0, 11.0), Window("tool", "a", 12.0, 13.0), Window("tool", "b", 14.0, 15.0)]


def obs(ts, kind="open", address=None):
    return Observation(kind=kind, source="strace", ts=ts, pid=1, raw=["x"], address=address)


def test_assign_phases():
    items = [obs(t) for t in (9.0, 10.5, 11.5, 12.5, 14.0, 16.0)]
    assign_phases(items, W)
    assert [(o.phase, o.tool) for o in items] == [
        ("unknown", None), ("startup", None), ("between", None),
        ("tool", "a"), ("tool", "b"), ("between", None)]


def test_assign_phases_without_windows_is_unknown():
    o = obs(1.0)
    assign_phases([o], [])
    assert o.phase == "unknown"


def test_mark_infra_only_touches_connects():
    a, b, c = obs(1, "connect", "172.18.0.2"), obs(1, "connect", "1.1.1.1"), obs(1, "open")
    mark_infra([a, b, c], {"172.18.0.2"})
    assert (a.infra, b.infra, c.infra) == (True, False, None)
