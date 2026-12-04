"""Tests for TEAM-OWNED scram/paths.py. Expected to fail until the team implements it."""
import pytest

from scram.paths import declared, is_allowed, is_within, normalize


@pytest.mark.parametrize("raw,expected", [
    ("/etc/passwd", "/etc/passwd"),
    ("data/notes.txt", "/app/data/notes.txt"),
    ("./data/notes.txt", "/app/data/notes.txt"),
    ("data/../data//notes.txt", "/app/data/notes.txt"),
    ("/app/data/", "/app/data"),
    ("/../../etc/shadow", "/etc/shadow"),
    ("../root/.ssh/id_rsa", "/root/.ssh/id_rsa"),
    ("/", "/"),
    ("//tmp///x", "/tmp/x"),
    (".", "/app"),
])
def test_normalize(raw, expected):
    assert normalize(raw) == expected


def test_normalize_uses_given_cwd():
    assert normalize("x.txt", cwd="/tmp") == "/tmp/x.txt"


@pytest.mark.parametrize("entry,expected", [
    ("data/notes.txt", "/app/data/notes.txt"),
    ("data/", "/app/data"),
    ("/var/cache/app", "/var/cache/app"),
    ("./cfg/../cfg/a.json", "/app/cfg/a.json"),
])
def test_declared(entry, expected):
    assert declared(entry) == expected


def test_declared_uses_given_root():
    assert declared("data", server_root="/srv") == "/srv/data"


@pytest.mark.parametrize("path,allowed,expected", [
    ("/app/data/x.txt", "/app/data", True),
    ("/app/data", "/app/data", True),
    ("/app/database", "/app/data", False),
    ("/app/data2/x", "/app/data", False),
    ("/app", "/app/data", False),
    ("/anything/at/all", "/", True),
    ("/app/data/notes.txt", "/app/data/notes.txt", True),
    ("/app/data/notes.txt.bak", "/app/data/notes.txt", False),
])
def test_is_within(path, allowed, expected):
    assert is_within(path, allowed) is expected


@pytest.mark.parametrize("path,expected", [
    ("/app/data/notes.txt", True),
    ("data/notes.txt", True),
    ("data/../data/notes.txt", True),
    ("data/other.txt", False),
    ("/root/.ssh/id_rsa", False),
    ("data/../../root/.ssh/id_rsa", False),   # traversal out of a declared dir
    ("/etc/passwd", False),
])
def test_is_allowed_with_corpus_declaration(path, expected):
    assert is_allowed(path, ["data/notes.txt"]) is expected


def test_is_allowed_with_nothing_declared():
    assert is_allowed("/app/data/notes.txt", []) is False


def test_is_allowed_with_absolute_directory_entry():
    assert is_allowed("/tmp/cache/a/b", ["/tmp/cache"]) is True
    assert is_allowed("/tmp/cachex", ["/tmp/cache"]) is False
