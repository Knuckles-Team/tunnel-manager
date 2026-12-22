"""One mechanism for the destructive tools (CONN-TUNNEL-MANAGER-SDK-R005.4).

A tool that runs a command, writes a file or changes a key, a host or this
server's state carries :func:`confirmed_destructive`: the SDK declaration on
its served function, and the SDK guard before anything runs. Its annotations
state ``destructiveHint``; every other tool states ``readOnlyHint``.
"""

from __future__ import annotations

import functools
from collections.abc import Awaitable, Callable
from typing import Any

from scion_sdk.mcp.destructive import (
    destructive_operation,
    guard_destructive,
    is_declared_destructive,
)
from scion_sdk.mcp.tool_surface import registered_tools

__all__ = [
    "NOT_CONFIRMED",
    "PREVIEWABLE",
    "confirmed_destructive",
    "declare_served_methods",
]

NOT_CONFIRMED = "Not confirmed: pass confirm=true or confirm when asked"


#: The tools that honor ``preview``: they return their targets and run nothing.
#: The other inventory tools accept the argument and ignore it, so for them it
#: must not skip the question.
PREVIEWABLE = frozenset({"tm_inventory_run_command"})


def confirmed_destructive(
    fn: Callable[..., Awaitable[Any]],
) -> Callable[..., Awaitable[Any]]:
    """Declare a served tool destructive and ask before it runs.

    The tool takes ``confirm`` and ``ctx``. A preview of a tool in
    :data:`PREVIEWABLE` asks nothing.
    """

    @functools.wraps(fn)
    async def served(**arguments: Any) -> Any:
        preview = fn.__name__ in PREVIEWABLE and arguments.get("preview") is True
        if not preview:
            refused = await guard_destructive(
                arguments.get("ctx"),
                fn.__name__,
                {k: v for k, v in arguments.items() if k not in ("ctx", "confirm")},
                confirm=arguments.get("confirm") is True,
            )
            if isinstance(refused, dict):
                return {"status": "cancelled", "message": NOT_CONFIRMED, **refused}
            if refused is not None:
                return refused
            arguments["confirm"] = True
        return await fn(**arguments)

    return destructive_operation(served)


def declare_served_methods(mcp: Any, client_cls: type, *, prefix: str) -> None:
    """Carry each method's declaration to the function that serves its tool.

    The SDK builds one tool per public client method, annotates and guards it
    from the method's declaration, but serves it through its own function,
    which is where a declaration is read from.
    """
    for name, tool in registered_tools(mcp).items():
        method = getattr(client_cls, name.removeprefix(f"{prefix}_"), None)
        if name.startswith(f"{prefix}_") and is_declared_destructive(method):
            destructive_operation(tool.fn)
