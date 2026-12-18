"""The real tunnel-manager server entry, for the approval test launcher.

``scion_sdk.testing.approval_launch`` imports ``module:function`` and runs it with the
server arguments in ``sys.argv``; the console script ``tunnel-manager-mcp`` finds its
connector by script name, which the launcher replaces, so this names the package.
"""

from __future__ import annotations

from scion_sdk.connector import run


def serve() -> None:
    run("tunnel_manager")
