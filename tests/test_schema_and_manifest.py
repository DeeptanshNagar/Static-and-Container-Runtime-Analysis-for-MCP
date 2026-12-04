import json

import jsonschema
import pytest

from scram.manifest import ManifestError, load_manifest
from scram.models import Finding, Observation, finding_id, load_schema


@pytest.mark.parametrize("name", ["observations", "findings", "manifest"])
def test_schemas_are_valid_json_schema(name):
    jsonschema.Draft202012Validator.check_schema(load_schema(name))


def test_finding_round_trips_through_schema():
    f = Finding(id=finding_id("R1", "s", "t", "/root/.ssh/id_rsa"), rule_id="R1",
                severity="high", server="s", tool="t",
                evidence=['12 1.0 openat(AT_FDCWD, "/root/.ssh/id_rsa", O_RDONLY) = 3'],
                message="m")
    doc = {"schema_version": "1.0", "server": "s", "status": "findings",
           "errors": [], "findings": [f.to_dict()], "notes": []}
    jsonschema.validate(doc, load_schema("findings"))


def test_finding_without_evidence_is_rejected_by_schema():
    f = Finding(id="R1-0123456789", rule_id="R1", severity="high", server="s",
                tool=None, evidence=[], message="m")
    doc = {"schema_version": "1.0", "server": "s", "status": "findings",
           "errors": [], "findings": [f.to_dict()], "notes": []}
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(doc, load_schema("findings"))


def test_observation_round_trips_through_schema():
    o = Observation(kind="open", source="strace", ts=1.5, pid=7, raw=["x"],
                    ret=-1, errno="ENOENT", path="/etc/x", flags="O_RDONLY")
    doc = {"schema_version": "1.0", "server": "s", "windows": [], "observations": [o.to_dict()]}
    jsonschema.validate(doc, load_schema("observations"))


def test_finding_id_is_stable_and_well_formed():
    a = finding_id("R2", "srv", "tool", "evil.example")
    assert a == finding_id("R2", "srv", "tool", "evil.example")
    assert a != finding_id("R2", "srv", "tool", "other.example")
    assert a.startswith("R2-") and len(a) == 13


def _write(tmp_path, data, entry=True):
    (tmp_path / "scram.json").write_text(json.dumps(data) if not isinstance(data, str) else data)
    if entry:
        (tmp_path / "server.py").write_text("")
    return tmp_path


GOOD = {"entrypoint": "server.py", "allowed_paths": [], "allowed_hosts": [],
        "allow_process": False, "tool_args": {"t": {}}}


def test_valid_manifest_loads(tmp_path):
    m = load_manifest(_write(tmp_path, GOOD))
    assert m.entrypoint == "server.py" and m.tool_args == {"t": {}}


def test_missing_manifest_is_error(tmp_path):
    with pytest.raises(ManifestError, match="missing manifest"):
        load_manifest(tmp_path)


@pytest.mark.parametrize("bad", [
    "{not json",
    "[]",
    {k: v for k, v in GOOD.items() if k != "allowed_hosts"},
    {**GOOD, "allow_process": "no"},
    {**GOOD, "allowed_paths": [""]},
    {**GOOD, "extra": 1},
    {**GOOD, "entrypoint": "../evil.py"},
    {**GOOD, "tool_args": {"t": []}},
])
def test_invalid_manifest_is_error(tmp_path, bad):
    with pytest.raises(ManifestError):
        load_manifest(_write(tmp_path, bad))


def test_entrypoint_must_exist(tmp_path):
    with pytest.raises(ManifestError, match="entrypoint not found"):
        load_manifest(_write(tmp_path, GOOD, entry=False))
