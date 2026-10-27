#!/usr/bin/env python3
# Copyright (c) 2026 Parkeze, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Turn a package's device.json and commands.json into the SDK's C tables.

The output is pkz_manifest_gen.c, which defines `pkz_manifest`, and
pkz_manifest_gen.h, which declares each command's params check for
PKZ_COMMAND_DEFINE(). They hold only what the device runs by: the fields it
reports with their deadbands and heartbeats, each command's params check and
remote flag, the settings check, and the package hash (state.package). What the
data means and how it is shown stays in the package, on the network.

The checks cover the part of JSON Schema the device models. Other keywords
(minProperties, pattern and the like) are left to the network, which checks
params against the whole schema before it sends a command.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

FIELD_TYPES = {"number": "PKZ_FIELD_NUMBER", "int": "PKZ_FIELD_INT", "bool": "PKZ_FIELD_BOOL"}
SCHEMA_TYPES = {"number": "PKZ_T_NUMBER", "integer": "PKZ_T_INT", "boolean": "PKZ_T_BOOL",
                "string": "PKZ_T_STRING", "object": "PKZ_T_OBJECT", "array": "PKZ_T_ARRAY",
                "null": "PKZ_T_NULL"}


class ManifestError(Exception):
    pass


def ident(name):
    return re.sub(r"[^0-9A-Za-z]", "_", name)


def c_str(s):
    return json.dumps(s, ensure_ascii=True)


def c_num(x):
    return repr(float(x))


def package_hash(device_bytes, commands_bytes):
    """state.package: device.json, one zero byte, then commands.json, as published."""
    return "sha256:" + hashlib.sha256(device_bytes + b"\0" + commands_bytes).hexdigest()


class Emitter:
    def __init__(self):
        self.out = []
        self.n = 0

    def name(self, hint):
        self.n += 1
        return f"pkz_{ident(hint)}_{self.n}"

    def prop(self, where, name, p, required=False):
        """Emit the initializer for one value's check."""
        if not isinstance(p, dict):
            raise ManifestError(f"{where}: a schema must be an object")
        ptype = p.get("type")
        if isinstance(ptype, list):
            # Several types: the device checks none of them.
            ptype = None
        enums = p.get("enum")
        if ptype is None and enums is not None and all(isinstance(e, str) for e in enums):
            ptype = "string"
        if ptype is None and "properties" in p:
            ptype = "object"
        if ptype is None and "items" in p:
            ptype = "array"
        if ptype is not None and ptype not in SCHEMA_TYPES:
            raise ManifestError(f"{where}: unknown type {ptype!r}")

        fields = [f".name = {c_str(name) if name is not None else 'NULL'}",
                  f".type = {SCHEMA_TYPES[ptype] if ptype else 'PKZ_T_NONE'}"]
        if required:
            fields.append(".required = true")
        if ptype in ("number", "integer"):
            for kw, flag in (("minimum", "min"), ("maximum", "max")):
                if kw in p:
                    fields += [f".has_{flag} = true", f".{flag} = {c_num(p[kw])}"]
        if ptype == "string":
            if enums is not None and all(isinstance(e, str) for e in enums):
                arr = self.name(f"{where}_enum")
                self.out.append(f"static const char *const {arr}[] = {{"
                                f"{', '.join(c_str(e) for e in enums)}}};")
                fields += [f".enums = {arr}", f".n_enums = {len(enums)}"]
            if "maxLength" in p:
                fields.append(f".max_len = {int(p['maxLength'])}")
        if ptype == "array":
            if "minItems" in p:
                fields.append(f".min_items = {int(p['minItems'])}")
            if "maxItems" in p:
                fields.append(f".max_items = {int(p['maxItems'])}")
            items = p.get("items")
            if isinstance(items, dict):
                item = self.name(f"{where}_items")
                init = self.prop(f"{where}[]", None, items)
                self.out.append(f"static const struct pkz_schema_prop {item} = {init};")
                fields.append(f".items = &{item}")
        if ptype == "object" and "properties" in p:
            fields.append(f".object = &{self.schema(where, p)}")
        if "default" in p and ptype in ("number", "integer", "boolean", "string"):
            d = p["default"]
            fields.append(".has_default = true")
            if ptype == "string":
                fields.append(f".dflt_str = {c_str(d)}")
            elif ptype == "boolean":
                fields.append(f".dflt = {1.0 if d else 0.0}")
            else:
                fields.append(f".dflt = {c_num(d)}")
        return "{ " + ", ".join(fields) + " }"

    def schema(self, where, schema, cname=None, static=True):
        """Emit a pkz_schema for an object schema; returns its C name."""
        if schema.get("type", "object") != "object":
            raise ManifestError(f"{where}: must be an object schema")
        props = schema.get("properties", {})
        required = set(schema.get("required", []))
        rows = [self.prop(f"{where}.{k}", k, v, k in required) for k, v in props.items()]
        # additionalProperties as a schema is a check the device leaves to the network.
        additional = schema.get("additionalProperties", True) is not False

        props_name = self.name(f"{where}_props")
        if rows:
            self.out.append(f"static const struct pkz_schema_prop {props_name}[] = {{")
            self.out += [f"\t{r}," for r in rows]
            self.out.append("};")
        cname = cname or self.name(where)
        self.out.append(f"{'static ' if static else ''}const struct pkz_schema {cname} = {{ "
                        f".props = {props_name if rows else 'NULL'}, .n_props = {len(rows)}, "
                        f".additional = {'true' if additional else 'false'} }};")
        return cname


def generate(device_bytes, commands_bytes):
    """Return (c_source, header) for a package's files as bytes."""
    try:
        device = json.loads(device_bytes)
        commands = json.loads(commands_bytes) if commands_bytes.strip() else []
    except json.JSONDecodeError as e:
        raise ManifestError(str(e)) from e
    if device.get("transport") not in (None, "ip"):
        raise ManifestError("device.json: transport must be ip for this SDK")

    em = Emitter()
    hdr = []

    fields = []
    seen = set()
    for f in device.get("fields", []):
        fid = f.get("id")
        if not fid or fid in seen:
            raise ManifestError(f"fields: missing or repeated id {fid!r}")
        seen.add(fid)
        if f.get("type") not in FIELD_TYPES:
            raise ManifestError(f"fields.{fid}: type must be one of {', '.join(FIELD_TYPES)}")
        fields.append(f"\t{{ .id = {c_str(fid)}, .type = {FIELD_TYPES[f['type']]}, "
                      f".deadband = {c_num(f.get('deadband', 0))}, "
                      f".heartbeat = {int(f.get('heartbeat', 0))} }},")

    cmds = []
    for c in commands:
        name = c.get("name")
        if not name:
            raise ManifestError("commands: a command without a name")
        sname = f"pkz_schema_cmd_{ident(name)}"
        em.schema(f"cmd_{name}", c.get("params", {"type": "object"}), sname, static=False)
        hdr.append(f"extern const struct pkz_schema {sname};")
        cmds.append(f"\t{{ .name = {c_str(name)}, "
                    f".remote = {'true' if c.get('remote', True) else 'false'}, "
                    f".params = &{sname} }},")

    settings = None
    if "settings" in device:
        settings = em.schema("settings", device["settings"])
    n_settings = len(device.get("settings", {}).get("properties", {}))

    c = [
        "/* Generated by west pkz manifest from device.json and commands.json. */",
        "/* Do not edit: change the package and rebuild. */",
        "",
        "#include <zephyr/toolchain.h>",
        "#include <parkeze/pkz_manifest.h>",
        '#include "pkz_manifest_gen.h"',
        "",
        f"BUILD_ASSERT({len(fields)} <= CONFIG_PKZ_FIELDS_MAX, "
        '"raise CONFIG_PKZ_FIELDS_MAX");',
        f"BUILD_ASSERT({n_settings} <= CONFIG_PKZ_SETTINGS_MAX, "
        '"raise CONFIG_PKZ_SETTINGS_MAX");',
        "",
    ] + em.out + [""]
    if fields:
        c += ["static const struct pkz_field fields[] = {"] + fields + ["};"]
    if cmds:
        c += ["static const struct pkz_command_def commands[] = {"] + cmds + ["};"]
    c += [
        "",
        "const struct pkz_manifest pkz_manifest = {",
        f"\t.fields = {'fields' if fields else 'NULL'},",
        f"\t.n_fields = {len(fields)},",
        f"\t.commands = {'commands' if cmds else 'NULL'},",
        f"\t.n_commands = {len(cmds)},",
        f"\t.settings = {'&' + settings if settings else 'NULL'},",
        f"\t.package = {c_str(package_hash(device_bytes, commands_bytes))},",
        "};",
        "",
    ]

    h = [
        "/* Generated by west pkz manifest. Do not edit. */",
        "",
        "#ifndef PKZ_MANIFEST_GEN_H_",
        "#define PKZ_MANIFEST_GEN_H_",
        "",
        "#include <parkeze/pkz_manifest.h>",
        "",
    ] + hdr + ["", "#endif /* PKZ_MANIFEST_GEN_H_ */", ""]

    return "\n".join(c), "\n".join(h)


def write_if_changed(path, text):
    # Leaves an unchanged file alone so the build does not recompile it.
    if not path.exists() or path.read_text() != text:
        path.write_text(text)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--device", required=True, help="the package's device.json")
    ap.add_argument("--commands", help="the package's commands.json (none: no commands)")
    ap.add_argument("--out-dir", required=True, help="where to write pkz_manifest_gen.[ch]")
    args = ap.parse_args(argv)

    try:
        device = Path(args.device).read_bytes()
        commands = Path(args.commands).read_bytes() if args.commands else b""
        c, h = generate(device, commands)
    except (OSError, ManifestError) as e:
        print(f"pkz manifest: {e}", file=sys.stderr)
        return 1

    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    write_if_changed(out / "pkz_manifest_gen.c", c)
    write_if_changed(out / "pkz_manifest_gen.h", h)
    return 0


if __name__ == "__main__":
    sys.exit(main())
