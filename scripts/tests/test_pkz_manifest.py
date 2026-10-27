# Copyright (c) 2026 Parkeze, Inc.
# SPDX-License-Identifier: Apache-2.0

import hashlib
import json
import re
import sys
from pathlib import Path

import cbor2
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pkz_manifest  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


def sample(name):
    pkg = ROOT / "samples" / name / "package"
    return (json.loads((pkg / "device.json").read_text()),
            json.loads((pkg / "commands.json").read_text()))


def doc_bytes(c_source):
    body = re.search(r"static const uint8_t doc\[\] = \{(.*?)\};", c_source, re.S).group(1)
    return bytes(int(x, 16) for x in re.findall(r"0x([0-9a-f]{2})", body))


@pytest.mark.parametrize("name", ["reporter", "controller"])
def test_samples_generate(name):
    device, commands = sample(name)
    c, h = pkz_manifest.generate(device, commands)
    doc = doc_bytes(c)
    # The published bytes decode to the package, and the hash names them.
    assert cbor2.loads(doc) == {"device": device, "commands": commands}
    assert f'"sha256:{hashlib.sha256(doc).hexdigest()}"' in c
    for cmd in commands:
        assert f"pkz_schema_cmd_{cmd['name'].replace('.', '_')}" in h


def test_controller_tables():
    c, _ = pkz_manifest.generate(*sample("controller"))
    assert '.name = "safety.reset", .role = PKZ_ROLE_OWNER, .remote = false' in c
    assert '.name = "mode.set", .role = PKZ_ROLE_OPERATOR, .remote = true, .expiry_s = 30' in c
    assert '{"off", "auto", "hold"}' in c
    assert ".ui_port = 8080" in c


def test_missing_role_is_owner():
    c, _ = pkz_manifest.generate({"fields": []}, [{"name": "x.y"}])
    assert ".role = PKZ_ROLE_OWNER" in c


@pytest.mark.parametrize("params", [
    {"type": "object", "properties": {"a": {"type": "string", "pattern": "^a"}}},
    {"type": "object", "properties": {"a": {"type": "array"}}},
    {"type": "object", "properties": {"a": {"enum": [1, 2]}}},
    {"type": "object", "required": ["b"], "properties": {}},
    {"type": "array"},
])
def test_unsupported_schemas_are_refused(params):
    with pytest.raises(pkz_manifest.ManifestError):
        pkz_manifest.generate({}, [{"name": "c", "params": params}])


def test_annotations_pass():
    params = {"type": "object", "title": "T", "properties": {
        "a": {"type": "number", "unit": "Cel", "description": "d", "minimum": 0}}}
    pkz_manifest.generate({}, [{"name": "c", "params": params}])


def test_bad_field_type():
    with pytest.raises(pkz_manifest.ManifestError):
        pkz_manifest.generate({"fields": [{"id": "a", "type": "string"}]}, [])
