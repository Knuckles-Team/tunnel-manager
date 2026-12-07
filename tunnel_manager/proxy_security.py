"""No-shell proxy command validation shared by sync and async SSH clients."""

from __future__ import annotations

import os
import shlex
import shutil
from pathlib import Path

from scion_sdk.config import setting

_DEFAULT_EXECUTABLES = "ssh,nc,ncat,connect-proxy,corkscrew,tsh"
_MAX_COMMAND_LENGTH = 8_192
_MAX_ARGUMENTS = 64


class ProxyCommandError(ValueError):
    """Raised when inventory proxy configuration is not safe to execute."""


def _csv(name: str, default: str) -> tuple[str, ...]:
    return tuple(
        item.strip() for item in str(setting(name, default)).split(",") if item.strip()
    )


def _executable_name(value: str) -> str:
    name = Path(value).name.casefold()
    return name[:-4] if name.endswith(".exe") else name


def _reject_nested_execution(executable: str, arguments: list[str]) -> None:
    lowered = [argument.casefold() for argument in arguments]
    if executable == "ssh":
        forbidden = (
            "proxycommand",
            "localcommand",
            "permitlocalcommand",
            "knownhostscommand",
            "include=",
        )
        if any(any(token in argument for token in forbidden) for argument in lowered):
            raise ProxyCommandError("Nested SSH command execution is not permitted")
        if any(argument == "-f" or argument.startswith("-f") for argument in lowered):
            raise ProxyCommandError("Custom SSH config files are not permitted")
        # Jump routing has exactly one structured path (the inventory's
        # jump_host chain, R005): the free-form -J / ProxyJump spellings
        # are refused here so no shell string can carry a jump.
        if any(argument.startswith("-j") for argument in lowered) or any(
            "proxyjump" in argument for argument in lowered
        ):
            raise ProxyCommandError(
                "Jump routing must use the structured jump_host chain"
            )
    if executable in {"nc", "ncat"}:
        forbidden_flags = {"-e", "--exec", "-c", "--sh-exec", "--lua-exec"}
        if any(argument in forbidden_flags for argument in lowered):
            raise ProxyCommandError(
                "Proxy executable process-launch flags are not permitted"
            )


def _trusted_directories() -> tuple[Path, ...]:
    configured = _csv("TUNNEL_PROXY_TRUSTED_DIRS", "")
    if configured:
        return tuple(Path(item).expanduser().resolve() for item in configured)
    if os.name == "nt":
        system_root = Path(setting("SYSTEMROOT", r"C:\Windows"))
        program_files = Path(setting("PROGRAMFILES", r"C:\Program Files"))
        return tuple(
            path.resolve()
            for path in (
                system_root / "System32" / "OpenSSH",
                system_root / "System32",
                program_files / "OpenSSH",
                program_files / "Git" / "usr" / "bin",
            )
        )
    return tuple(
        Path(item)
        for item in ("/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin")
    )


def _contained_in(path: Path, roots: tuple[Path, ...]) -> bool:
    # Windows paths are case-insensitive; normcase is a no-op on POSIX.
    target = Path(os.path.normcase(path))
    for root in roots:
        try:
            target.relative_to(os.path.normcase(root))
            return True
        except ValueError:
            continue
    return False


def proxy_command_argv(
    command: str,
    *,
    hostname: str,
    port: int,
    username: str = "",
) -> tuple[str, ...]:
    """Return a validated proxy argv, never a command-shell program string."""
    if (
        not isinstance(command, str)
        or not command.strip()
        or len(command) > _MAX_COMMAND_LENGTH
        or any(char in command for char in ("\x00", "\n", "\r"))
    ):
        raise ProxyCommandError("Invalid proxy command")
    try:
        parts = shlex.split(command, posix=os.name != "nt")
    except ValueError as exc:
        raise ProxyCommandError("Proxy command could not be parsed") from exc
    if not parts or len(parts) > _MAX_ARGUMENTS:
        raise ProxyCommandError("Proxy command argument limit exceeded")

    allowed = {
        _executable_name(name)
        for name in _csv("TUNNEL_PROXY_EXECUTABLES", _DEFAULT_EXECUTABLES)
    }
    executable_name = _executable_name(parts[0])
    if executable_name not in allowed:
        raise ProxyCommandError("Proxy executable is not allowlisted")
    _reject_nested_execution(executable_name, parts[1:])

    trusted_dirs = _trusted_directories()
    search_path = os.pathsep.join(str(path) for path in trusted_dirs)
    resolved_text = shutil.which(parts[0], path=search_path)
    if not resolved_text:
        raise ProxyCommandError(
            "Proxy executable is unavailable in trusted directories"
        )
    resolved = Path(resolved_text).resolve()
    # ``which`` already requires an executable regular file. The explicit root
    # check prevents a caller-supplied absolute path from bypassing our PATH.
    if not _contained_in(resolved, trusted_dirs):
        raise ProxyCommandError("Proxy executable is outside trusted directories")

    replacements = {
        "%h": hostname,
        "%p": str(port),
        "%r": username or "",
    }
    if any(
        not isinstance(value, str)
        or len(value) > 1_024
        or any(char in value for char in ("\x00", "\n", "\r"))
        for value in replacements.values()
    ):
        raise ProxyCommandError("Invalid SSH proxy placeholder value")
    expanded: list[str] = [str(resolved)]
    for argument in parts[1:]:
        for placeholder, value in replacements.items():
            argument = argument.replace(placeholder, value)
        if len(argument) > 4_096:
            raise ProxyCommandError("Proxy command argument is too long")
        expanded.append(argument)
    return tuple(expanded)


def proxy_command_string(argv: tuple[str, ...]) -> str:
    """Quote validated argv for Paramiko's shlex-based ProxyCommand adapter."""
    return shlex.join(argv)


#: A jump chain holds at most this many hops — the target itself included,
#: as ``ssh -J a,b host`` counts three hops (R005).
MAX_JUMP_CHAIN = 3


def resolve_jump_chain(target, lookup):
    """Resolve a structured jump-host chain (R005).

    ``target`` is the target's ``HostConfig``; ``lookup(alias)`` returns
    the hop's ``HostConfig`` (``HostManager.get_host`` — it raises a typed
    ``PermissionError`` for an alias the caller is not entitled to and
    returns ``None`` for an unknown alias). Returns the ordered chain
    ``[target, hop1, hop2, ...]``: at most :data:`MAX_JUMP_CHAIN` hops, no
    alias twice, and no shell text anywhere. A hop may not itself carry a
    free-form proxy command, so jump routing has exactly one structured
    path.
    """
    chain = [target]
    seen: set[str] = set()
    current = target
    while getattr(current, "jump_host", None):
        alias = current.jump_host
        if alias in seen:
            raise ProxyCommandError(
                "Jump chain contains a cycle; every hop must be distinct"
            )
        seen.add(alias)
        hop = lookup(alias)
        if hop is None:
            raise ProxyCommandError(f"Jump host alias is not in the inventory: {alias}")
        if getattr(hop, "proxy_command", None):
            raise ProxyCommandError(
                "A jump hop cannot carry a free-form proxy command; "
                "jump routing has exactly one structured path"
            )
        if len(chain) >= MAX_JUMP_CHAIN:
            raise ProxyCommandError(
                f"Jump chain exceeds the {MAX_JUMP_CHAIN}-hop limit"
            )
        chain.append(hop)
        current = hop
    return chain
