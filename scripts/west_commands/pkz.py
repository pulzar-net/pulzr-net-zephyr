# Copyright (c) 2026 Parkeze, Inc.
# SPDX-License-Identifier: Apache-2.0

"""west pkz: Parkeze Net tools."""

import sys
from pathlib import Path

from west.commands import WestCommand

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pkz_manifest  # noqa: E402


class Pkz(WestCommand):
    def __init__(self):
        super().__init__(
            "pkz",
            "Parkeze Net tools",
            "west pkz manifest: generate the SDK's C tables from a package's\n"
            "device.json and commands.json (the build does this itself when the\n"
            "application calls pkz_manifest() in its CMakeLists.txt).",
        )

    def do_add_parser(self, parser_adder):
        parser = parser_adder.add_parser(self.name, help=self.help, description=self.description)
        sub = parser.add_subparsers(dest="tool", required=True)
        m = sub.add_parser("manifest", help="device.json + commands.json to C tables")
        m.add_argument("--device", required=True)
        m.add_argument("--commands")
        m.add_argument("--out-dir", required=True)
        return parser

    def do_run(self, args, unknown):
        argv = ["--device", args.device, "--out-dir", args.out_dir]
        if args.commands:
            argv += ["--commands", args.commands]
        if pkz_manifest.main(argv) != 0:
            self.die("manifest not generated")
