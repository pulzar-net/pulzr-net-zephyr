# Copyright (c) 2026 Parkeze, Inc.
# SPDX-License-Identifier: Apache-2.0

import hashlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pkz_manifest  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


def sample(name):
    pkg = ROOT / "samples" / name / "package"
    return (pkg / "device.json").read_bytes(), (pkg / "commands.json").read_bytes()


def gen(device, commands=None):
    return pkz_manifest.generate(json.dumps(device).encode(),
                                 json.dumps(commands).encode() if commands is not None else b"")


@pytest.mark.parametrize("name", ["reporter", "controller"])
def test_package_hash(name):
    device, commands = sample(name)
    c, h = pkz_manifest.generate(device, commands)
    # Over the exact bytes: device.json, a zero byte, commands.json.
    want = hashlib.sha256(device + b"\0" + commands).hexdigest()
    assert f'.package = "sha256:{want}"' in c
    for cmd in json.loads(commands):
        assert f"pkz_schema_cmd_{cmd['name'].replace('.', '_')}" in h


def test_only_what_the_device_runs_by():
    c, _ = pkz_manifest.generate(*sample("controller"))
    assert '.name = "safety.reset", .remote = false' in c
    assert '.name = "mode.set", .remote = true' in c
    assert '{"off", "auto", "hold"}' in c
    assert '{ .id = "cham.t", .type = PKZ_FIELD_NUMBER, .deadband = 0.2, .heartbeat = 300 }' in c
    # Meaning and display stay in the package.
    for absent in ("Chamber", "Cel", "temperature", "alarm.raised", "operator", "8080", "Hold"):
        assert absent not in c


def test_arrays_and_nested_objects():
    c, _ = gen({}, [{"name": "recipe.set", "params": {
        "type": "object", "required": ["stages"], "minProperties": 1,
        "properties": {"stages": {
            "type": "array", "minItems": 1, "maxItems": 8,
            "items": {"type": "object", "required": ["t"],
                      "properties": {"t": {"type": "number", "maximum": 70}}}}}}}])
    assert ".type = PKZ_T_ARRAY" in c
    assert ".min_items = 1, .max_items = 8, .items = &" in c
    assert ".object = &" in c
    assert ".has_max = true, .max = 70.0" in c


def test_unmodelled_keywords_pass():
    gen({}, [{"name": "c", "params": {"type": "object", "minProperties": 1, "properties": {
        "a": {"type": "string", "pattern": "^a", "format": "date"},
        "b": {"oneOf": [{"type": "number"}, {"type": "string"}]},
        "n": {"type": ["number", "null"]},
        "e": {"enum": [1, 2]}}}}])


def test_settings_check():
    c, _ = gen({"settings": {"type": "object", "properties": {
        "band.t": {"type": "number", "minimum": 0.5, "default": 2}}}})
    assert '.name = "band.t", .type = PKZ_T_NUMBER, .has_min = true, .min = 0.5' in c
    assert ".has_default = true, .dflt = 2.0" in c


def test_no_commands_file():
    c, h = pkz_manifest.generate(b'{"fields": []}', b"")
    assert ".n_commands = 0" in c


@pytest.mark.parametrize("device", [
    {"fields": [{"id": "a", "type": "string"}]},
    {"fields": [{"id": "a", "type": "number"}, {"id": "a", "type": "number"}]},
    {"transport": "lorawan"},
])
def test_bad_packages(device):
    with pytest.raises(pkz_manifest.ManifestError):
        gen(device)


def test_params_must_be_an_object():
    with pytest.raises(pkz_manifest.ManifestError):
        gen({}, [{"name": "c", "params": {"type": "array"}}])
