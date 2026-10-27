#!/usr/bin/env python3
# Copyright (c) 2026 Parkeze, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Turn a package's device.json and commands.json into the SDK's C tables.

The output is pkz_manifest_gen.c, which defines `pkz_manifest` (fields,
events, commands, the settings schema, and the manifest document as the CBOR
the device publishes, with its SHA-256), and pkz_manifest_gen.h, which declares
each command's params schema for PKZ_COMMAND_DEFINE().

Schemas are checked against the subset the SDK enforces on the device. A
keyword outside it is an error rather than a rule the device would silently
not check.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

import cbor2

FIELD_TYPES = {"number": "PKZ_FIELD_NUMBER", "int": "PKZ_FIELD_INT", "bool": "PKZ_FIELD_BOOL"}
SEVERITIES = {"info": "PKZ_SEV_INFO", "warning": "PKZ_SEV_WARNING",
              "critical": "PKZ_SEV_CRITICAL"}
ROLES = {"operator": "PKZ_ROLE_OPERATOR", "owner": "PKZ_ROLE_OWNER"}
SCHEMA_TYPES = {"number": "PKZ_T_NUMBER", "integer": "PKZ_T_INT", "boolean": "PKZ_T_BOOL",
                "string": "PKZ_T_STRING"}
# Keywords that only describe, for people and the console; nothing to enforce.
ANNOTATIONS = {"title", "description", "label", "unit", "examples", "$comment", "readOnly",
               "quantity"}
PROP_KEYWORDS = {"type", "enum", "minimum", "maximum", "maxLength", "default"} | ANNOTATIONS
OBJECT_KEYWORDS = {"type", "properties", "required", "additionalProperties"} | ANNOTATIONS
DEFAULT_EXPIRY = 30


class ManifestError(Exception):
    pass


def ident(name):
    return re.sub(r"[^0-9A-Za-z]", "_", name)


def c_str(s):
    return json.dumps(s, ensure_ascii=True)


def c_num(x):
    return repr(float(x))


def check_keys(where, obj, allowed):
    extra = set(obj) - allowed
    extra = {k for k in extra if not k.startswith("x-")}
    if extra:
        raise ManifestError(f"{where}: not supported on the device: {', '.join(sorted(extra))}")


def schema_tables(where, schema, prefix, out):
    """Emit a pkz_schema for an object schema; returns the C expression for it."""
    if schema is None:
        return "NULL"
    if schema.get("type", "object") != "object":
        raise ManifestError(f"{where}: must be an object schema")
    check_keys(where, schema, OBJECT_KEYWORDS)
    props = schema.get("properties", {})
    required = set(schema.get("required", []))
    missing = required - set(props)
    if missing:
        raise ManifestError(f"{where}: required but not described: {', '.join(sorted(missing))}")
    additional = schema.get("additionalProperties", True)
    if not isinstance(additional, bool):
        raise ManifestError(f"{where}: additionalProperties must be true or false")

    rows = []
    for name, p in props.items():
        pw = f"{where}.{name}"
        check_keys(pw, p, PROP_KEYWORDS)
        ptype = p.get("type")
        enums = p.get("enum")
        if ptype is None and enums is not None:
            ptype = "string"
        if ptype not in SCHEMA_TYPES:
            raise ManifestError(f"{pw}: type must be one of {', '.join(SCHEMA_TYPES)}")
        fields = [f".name = {c_str(name)}", f".type = {SCHEMA_TYPES[ptype]}"]
        if name in required:
            fields.append(".required = true")
        for kw, flag in (("minimum", "min"), ("maximum", "max")):
            if kw in p:
                if ptype not in ("number", "integer"):
                    raise ManifestError(f"{pw}: {kw} applies to numbers")
                fields += [f".has_{flag} = true", f".{flag} = {c_num(p[kw])}"]
        if enums is not None:
            if ptype != "string" or not all(isinstance(e, str) for e in enums):
                raise ManifestError(f"{pw}: only string enums are supported")
            arr = f"{prefix}_{ident(name)}_enum"
            out.append(f"static const char *const {arr}[] = {{"
                       f"{', '.join(c_str(e) for e in enums)}}};")
            fields += [f".enums = {arr}", f".n_enums = {len(enums)}"]
        if "maxLength" in p:
            if ptype != "string":
                raise ManifestError(f"{pw}: maxLength applies to strings")
            fields.append(f".max_len = {int(p['maxLength'])}")
        if "default" in p:
            d = p["default"]
            fields.append(".has_default = true")
            if ptype == "string":
                fields.append(f".dflt_str = {c_str(d)}")
            elif ptype == "boolean":
                fields.append(f".dflt = {1.0 if d else 0.0}")
            else:
                fields.append(f".dflt = {c_num(d)}")
        rows.append("\t{ " + ", ".join(fields) + " },")

    props_name = f"{prefix}_props"
    if rows:
        out.append(f"static const struct pkz_schema_prop {props_name}[] = {{")
        out += rows
        out.append("};")
    return (f"{{ .props = {props_name if rows else 'NULL'}, .n_props = {len(rows)}, "
            f".additional = {'true' if additional else 'false'} }}")


def generate(device, commands, source_name="device.json"):
    """Return (c_source, header) for a package."""
    if device.get("transport") not in (None, "ip"):
        raise ManifestError("device.json: transport must be ip for this SDK")

    out = []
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

    events = []
    for e in device.get("events", []):
        sev = e.get("severity", "info")
        if sev not in SEVERITIES:
            raise ManifestError(f"events.{e.get('name')}: severity must be one of "
                                f"{', '.join(SEVERITIES)}")
        events.append(f"\t{{ .name = {c_str(e['name'])}, .sev = {SEVERITIES[sev]} }},")

    cmds = []
    for c in commands:
        name = c.get("name")
        if not name:
            raise ManifestError("commands: a command without a name")
        role = c.get("role", "owner")
        if role not in ROLES:
            raise ManifestError(f"commands.{name}: role must be operator or owner")
        sname = f"pkz_schema_cmd_{ident(name)}"
        expr = schema_tables(f"commands.{name}.params", c.get("params", {"type": "object"}),
                             f"cmd_{ident(name)}", out)
        out.append(f"const struct pkz_schema {sname} = {expr};")
        hdr.append(f"extern const struct pkz_schema {sname};")
        cmds.append(f"\t{{ .name = {c_str(name)}, .role = {ROLES[role]}, "
                    f".remote = {'true' if c.get('remote', True) else 'false'}, "
                    f".expiry_s = {int(c.get('expirySeconds', DEFAULT_EXPIRY))}, "
                    f".params = &{sname} }},")

    settings_expr = schema_tables("settings", device.get("settings"), "settings", out)
    if settings_expr != "NULL":
        out.append(f"static const struct pkz_schema settings = {settings_expr};")

    # The document is published exactly as these bytes; the hash names them.
    doc = cbor2.dumps({"device": device, "commands": commands})
    digest = "sha256:" + hashlib.sha256(doc).hexdigest()
    doc_rows = [", ".join(f"0x{b:02x}" for b in doc[i:i + 16]) + ","
                for i in range(0, len(doc), 16)]

    ui_port = int(device.get("ui", {}).get("port", 0))
    n_settings = len(device.get("settings", {}).get("properties", {}))

    c = [
        f"/* Generated by west pkz manifest from {source_name} and its commands.json. */",
        "/* Do not edit: change the JSON and rebuild. */",
        "",
        "#include <stdint.h>",
        "#include <zephyr/toolchain.h>",
        "#include <parkeze/pkz_manifest.h>",
        '#include "pkz_manifest_gen.h"',
        "",
        f"BUILD_ASSERT({len(fields)} <= CONFIG_PKZ_FIELDS_MAX, "
        '"raise CONFIG_PKZ_FIELDS_MAX");',
        f"BUILD_ASSERT({n_settings} <= CONFIG_PKZ_SETTINGS_MAX, "
        '"raise CONFIG_PKZ_SETTINGS_MAX");',
        "",
    ]
    c += out
    c.append("")
    if fields:
        c += ["static const struct pkz_field fields[] = {"] + fields + ["};"]
    if events:
        c += ["static const struct pkz_event_def events[] = {"] + events + ["};"]
    if cmds:
        c += ["static const struct pkz_command_def commands[] = {"] + cmds + ["};"]
    c += ["static const uint8_t doc[] = {"] + ["\t" + r for r in doc_rows] + ["};", ""]
    c += [
        "const struct pkz_manifest pkz_manifest = {",
        f"\t.fields = {'fields' if fields else 'NULL'},",
        f"\t.n_fields = {len(fields)},",
        f"\t.events = {'events' if events else 'NULL'},",
        f"\t.n_events = {len(events)},",
        f"\t.commands = {'commands' if cmds else 'NULL'},",
        f"\t.n_commands = {len(cmds)},",
        f"\t.settings = {'&settings' if settings_expr != 'NULL' else 'NULL'},",
        "\t.doc = doc,",
        "\t.doc_len = sizeof(doc),",
        f"\t.hash = {c_str(digest)},",
        f"\t.ui_port = {ui_port},",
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


def load(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, json.JSONDecodeError) as e:
        raise ManifestError(f"{path}: {e}") from e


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
        device = load(args.device)
        commands = load(args.commands) if args.commands else []
        c, h = generate(device, commands, Path(args.device).name)
    except ManifestError as e:
        print(f"pkz manifest: {e}", file=sys.stderr)
        return 1

    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    write_if_changed(out / "pkz_manifest_gen.c", c)
    write_if_changed(out / "pkz_manifest_gen.h", h)
    return 0


if __name__ == "__main__":
    sys.exit(main())
