"""Single entry point: ``anyconnect host ...`` / ``anyconnect client ...``.

When the binary is invoked as ``anyconnect-host`` or ``anyconnect-client``
(e.g. through a symlink) the subcommand is implied.
"""

from __future__ import annotations

import os
import sys
from typing import List, Optional

from . import __version__

USAGE = """usage: anyconnect <command> [options]

commands:
  host     share devices: anyconnect host --bind [--port N] [--devices FILE] [--tunnel pinggy]
  client   connect:       anyconnect client HOST [PORT]

Run 'anyconnect <command> --help' for details."""


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    base = os.path.basename(sys.argv[0]).lower()
    for suffix in (".exe", ".py"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
    if base.endswith("-host") or base == "host":
        argv.insert(0, "host")
    elif base.endswith("-client") or base == "client":
        argv.insert(0, "client")

    if not argv or argv[0] in ("-h", "--help", "help"):
        print(USAGE)
        return 0
    if argv[0] in ("-V", "--version", "version"):
        print("anyconnect " + __version__)
        return 0

    cmd, rest = argv[0], argv[1:]
    if cmd == "host":
        from . import host
        return host.main(rest, prog="anyconnect host")
    if cmd == "client":
        from . import client
        return client.main(rest, prog="anyconnect client")
    print("anyconnect: unknown command {!r}\n\n{}".format(cmd, USAGE), file=sys.stderr)
    return 2
