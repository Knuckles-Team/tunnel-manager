#!/usr/bin/env python
import warnings

from fastmcp import Context, FastMCP
from fastmcp.utilities.logging import get_logger
from pydantic import Field

# Filter RequestsDependencyWarning early to prevent log spam
with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    try:
        from requests.exceptions import RequestsDependencyWarning

        warnings.filterwarnings("ignore", category=RequestsDependencyWarning)
    except ImportError:
        pass

# General urllib3/chardet mismatch warnings
warnings.filterwarnings("ignore", message=".*urllib3.*or chardet.*")
warnings.filterwarnings("ignore", message=".*urllib3.*or charset_normalizer.*")

import asyncio
import concurrent.futures
import contextvars
import logging
import os
import shlex
from typing import Any

import yaml
from scion_sdk.config import setting
from scion_sdk.mcp.action_dispatch import resolve_action
from scion_sdk.mcp.concurrency import run_blocking
from scion_sdk.mcp.context import ctx_confirm_destructive, ctx_log
from scion_sdk.privacy import sanitize_tool_response
from scion_sdk.progress import ctx_progress

from tunnel_manager.advanced_file_manager import AdvancedFileManager
from tunnel_manager.connection_pool import POOL
from tunnel_manager.connection_security import (
    describe_error,
    generate_key_pair,
    max_concurrency,
    max_fleet_hosts,
    max_transfer_bytes,
    resolve_secret_ref,
    validate_public_key,
    validate_secret_ref,
    validate_timeout,
)
from tunnel_manager.effects import confirmed_destructive, declare_served_methods
from tunnel_manager.models import HostConfig
from tunnel_manager.operation_manager import operation_manager
from tunnel_manager.routed import call_routed
from tunnel_manager.security_auditor import SecurityAuditor
from tunnel_manager.system_intelligence import SystemIntelligence
from tunnel_manager.tunnel_manager import (
    HostManager,
    Tunnel,
    _known_hosts_file,
    append_known_host_key,
    default_inventory_path,
    fingerprints_match,
    inspect_known_host_key,
    remove_known_host_key,
)

# XDG-compliant default paths. The inventory is shared across the ecosystem
# (the HostManager library, container-manager-mcp, and the ssh-bootstrap skill all
# read $XDG_CONFIG_HOME/scion-sdk/inventory.yml), so the MCP server defaults
# to the SAME file — one inventory, one location. Override with
# $TUNNEL_INVENTORY.
_XDG_CONFIG_HOME = setting("XDG_CONFIG_HOME", os.path.expanduser("~/.config"))
_TM_CONFIG_DIR = os.path.join(_XDG_CONFIG_HOME, "scion-sdk")
_DEFAULT_INVENTORY_PATH = default_inventory_path()

# Ensure config directory exists on import
os.makedirs(_TM_CONFIG_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.DEBUG, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = get_logger("TunnelManager")
# D-CDX-88: HostManager (the alias store tm_remote/tm_hosts authorize
# against) must resolve the SAME inventory file tm_inventory defaults to —
# previously it always used default_inventory_path() and silently ignored
# a $TUNNEL_INVENTORY override, so a deployment pointing tm_inventory at a
# mounted inventory left the alias store reading a different (often empty)
# default file. This is the bridge: one env var, one resolution order, for
# both surfaces.
host_manager = HostManager(
    config_file=setting("TUNNEL_INVENTORY") or _DEFAULT_INVENTORY_PATH
)


def get_client() -> HostManager:
    """Return the process-wide :class:`HostManager` (verbose-surface dependency)."""
    return host_manager


class ResponseBuilder:
    @staticmethod
    def build(
        status: int,
        msg: str,
        details: dict,
        error: str = "",
        stdout: str = "",
        files: list | None = None,
        locations: list | None = None,
        errors: list | None = None,
    ) -> dict:
        return sanitize_tool_response(
            {
                "status_code": status,
                "message": msg,
                "stdout": stdout,
                "stderr": error,
                "files_copied": files or [],
                "locations_copied_to": locations or [],
                "details": details,
                "errors": errors or ([error] if error else []),
            }
        )


def _inventory_password_ref(*sources: dict) -> str | None:
    """Return a validated reference and reject plaintext inventory secrets."""

    reference = None
    for source in sources:
        if not isinstance(source, dict):
            continue
        if "ansible_ssh_pass" in source or "password" in source:
            raise ValueError(
                "plaintext inventory passwords are unsupported; configure password_ref"
            )
        reference = (
            reference
            or source.get("ansible_ssh_pass_ref")
            or source.get("password_ref")
        )
    if not reference:
        return None
    return validate_secret_ref(str(reference))


def _first_value(sources: tuple[dict, ...], *keys: str) -> Any:
    """First truthy ``source[key]`` scanning sources in order, keys within each.

    Preserves the source-major/key-minor precedence of the ``or``-chains this
    replaces (host vars beat group vars beat ``all`` vars) AND their fallback:
    ``a or b or c`` yields ``c`` when nothing is truthy, so with no truthy hit
    this returns the LAST lookup -- ``""`` for a present-but-empty final key,
    not ``None``. Returning ``None`` there changed ``key_path: ""`` into
    ``key_path: None``, which an OLD-vs-NEW inventory sweep caught.
    """
    value = None
    for source in sources:
        for key in keys:
            value = source.get(key)
            if value:
                return value
    return value


def _group_host_pairs(data: Any) -> dict:
    """``alias -> (hvars, g_vars)`` for one Ansible group mapping."""
    if not isinstance(data, dict):
        return {}
    g_vars = data.get("vars", {}) or {}
    g_hosts = data.get("hosts", {}) or {}
    return {alias: (hvars or {}, g_vars) for alias, hvars in g_hosts.items()}


def _ansible_all_group_pairs(all_group: dict) -> dict:
    """``alias -> (hvars, g_vars)`` for the ``all`` group and every child."""
    all_hosts = all_group.get("hosts", {}) or {}
    pairs: dict = {alias: (hvars or {}, {}) for alias, hvars in all_hosts.items()}
    for child_data in (all_group.get("children", {}) or {}).values():
        pairs.update(_group_host_pairs(child_data))
    return pairs


def _ansible_toplevel_group_pairs(inv: dict, group: str) -> dict | None:
    """Pairs for a group defined as a top-level key outside ``all.children``."""
    entry = inv.get(group)
    if not isinstance(entry, dict) or "hosts" not in entry:
        return None
    return _group_host_pairs(entry)


def _ansible_hosts_to_parse(
    inv: dict, all_group: dict, group: str, inventory: str
) -> tuple[dict, dict | None]:
    """Collect the (hvars, g_vars) pairs an Ansible-style group resolves to."""
    children = all_group.get("children", {}) or {}
    if group == "all":
        return _ansible_all_group_pairs(all_group), None
    if group in children:
        return _group_host_pairs(children[group]), None
    pairs = _ansible_toplevel_group_pairs(inv, group)
    if pairs is None:
        return {}, ResponseBuilder.build(
            400,
            "Configured inventory group is invalid",
            {"inventory": inventory, "group": group},
            errors=["Configured inventory group is invalid"],
        )
    return pairs, None


_KEY_PATH_KEYS = ("key_path", "identity_file", "ansible_ssh_private_key_file")


def _build_ansible_entry(alias: str, hvars: dict, g_vars: dict, all_vars: dict) -> dict:
    """One host entry from an Ansible-style (host, group, all) var cascade."""
    sources = (hvars, g_vars, all_vars)
    username = _first_value(sources, "ansible_user", "user") or ""
    port = _first_value(sources, "ansible_port", "port") or 22
    return {
        "hostname": hvars.get("ansible_host") or hvars.get("hostname") or alias,
        "username": username,
        "password_ref": _inventory_password_ref(hvars, g_vars, all_vars),
        "known_hosts_file": _known_hosts_file(hvars, g_vars, all_vars),
        "key_path": _first_value(sources, *_KEY_PATH_KEYS),
        "port": int(port) if port else 22,
        "jump_host": _first_value(sources, "jump_host"),
    }


def _build_ansible_entries(
    hosts_to_parse: dict, all_vars: dict, logger: logging.Logger
) -> list[dict]:
    hosts = []
    for alias, (hvars, g_vars) in hosts_to_parse.items():
        entry = _build_ansible_entry(alias, hvars, g_vars, all_vars)
        if not entry["username"]:
            logger.error("Skipping inventory host without a username")
            continue
        hosts.append(entry)
    return hosts


def _load_ansible_style_hosts(
    inv: dict, group: str, inventory: str, logger: logging.Logger
) -> tuple[list[dict], dict | None]:
    all_group = inv["all"]
    all_vars = all_group.get("vars", {}) or {}
    hosts_to_parse, error = _ansible_hosts_to_parse(inv, all_group, group, inventory)
    if error is not None:
        return [], error
    return _build_ansible_entries(hosts_to_parse, all_vars, logger), None


def _build_legacy_flat_entry(alias: str, hvars: dict) -> dict:
    """One host entry from a flat (non-Ansible) inventory mapping."""
    sources = (hvars,)
    username = _first_value(sources, "user", "username", "ansible_user") or ""
    port = _first_value(sources, "port", "ansible_port") or 22
    return {
        "hostname": hvars.get("hostname") or hvars.get("ansible_host") or alias,
        "username": username,
        "password_ref": _inventory_password_ref(hvars),
        "known_hosts_file": _known_hosts_file(hvars),
        "key_path": _first_value(sources, *_KEY_PATH_KEYS),
        "port": int(port) if port else 22,
        "jump_host": _first_value(sources, "jump_host"),
    }


def _load_legacy_flat_hosts(inv: dict, logger: logging.Logger) -> list[dict]:
    # Treat the entire inv as flat hosts
    hosts = []
    for alias, hvars in inv.items():
        if not isinstance(hvars, dict):
            continue
        entry = _build_legacy_flat_entry(alias, hvars)
        if not entry["username"]:
            logger.error("Skipping inventory host without a username")
            continue
        hosts.append(entry)
    return hosts


def _build_legacy_group_entry(host: str, hvars: dict) -> dict:
    """One host entry from a legacy top-level ``<group>.hosts`` mapping."""
    sources = (hvars,)
    username = _first_value(sources, "ansible_user", "user", "username")
    return {
        "hostname": hvars.get("ansible_host") or hvars.get("hostname") or host,
        "username": username,
        "password_ref": _inventory_password_ref(hvars),
        "known_hosts_file": _known_hosts_file(hvars),
        "key_path": _first_value(
            sources, "ansible_ssh_private_key_file", "key_path", "identity_file"
        ),
        "port": int(_first_value(sources, "ansible_port", "port") or 22),
        "jump_host": _first_value(sources, "jump_host"),
    }


def _load_legacy_group_hosts(
    inv: dict, group: str, logger: logging.Logger
) -> list[dict]:
    # Legacy style with group as a top-level key containing 'hosts'
    hosts = []
    for host, vars in inv[group]["hosts"].items():
        entry = _build_legacy_group_entry(host, vars or {})
        if not entry["username"]:
            logger.error("Skipping inventory host without a username")
            continue
        hosts.append(entry)
    return hosts


def _load_legacy_style_hosts(
    inv: dict, group: str, inventory: str, logger: logging.Logger
) -> tuple[list[dict], dict | None]:
    # Legacy non-Ansible flat inventory (or key-value flat structure)
    if group == "all":
        return _load_legacy_flat_hosts(inv, logger), None
    if (
        group in inv
        and isinstance(inv[group], dict)
        and "hosts" in inv[group]
        and isinstance(inv[group]["hosts"], dict)
    ):
        return _load_legacy_group_hosts(inv, group, logger), None
    return [], ResponseBuilder.build(
        400,
        "Configured inventory group is invalid",
        {"inventory": inventory, "group": group},
        errors=["Configured inventory group is invalid"],
    )


def load_inventory(
    inventory: str, group: str, logger: logging.Logger
) -> tuple[list[dict], dict]:
    try:
        with open(inventory) as f:
            inv = yaml.safe_load(f) or {}

        # Check if it's an Ansible-style inventory
        if "all" in inv and isinstance(inv["all"], dict):
            hosts, error = _load_ansible_style_hosts(inv, group, inventory, logger)
        else:
            hosts, error = _load_legacy_style_hosts(inv, group, inventory, logger)
        if error is not None:
            return [], error

        if not hosts:
            return [], ResponseBuilder.build(
                400,
                "No hosts in configured inventory group",
                {"inventory": inventory, "group": group},
                errors=["No hosts in configured inventory group"],
            )
        if len(hosts) > max_fleet_hosts():
            return [], ResponseBuilder.build(
                400,
                "Configured inventory exceeds the fleet limit",
                {"host_count": len(hosts)},
                errors=["Configured inventory exceeds the fleet limit"],
            )
        return hosts, {}
    except Exception as e:
        logger.error("Load inv fail")
        return [], ResponseBuilder.build(
            500,
            "Load inv fail",
            {"inventory": inventory, "group": group},
            describe_error(e),
        )


#: The caller's explicit ``confirm=true`` for the current destructive request.
_EXPLICIT_CONFIRM: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "tunnel_manager_explicit_confirm", default=False
)


async def confirmed(ctx: Any, action_description: str) -> bool:
    """A destructive action may proceed: the caller passed ``confirm=true``,
    or confirmed through elicitation. A client without elicitation that did not
    pass ``confirm=true`` is refused, never failed with an error."""
    if _EXPLICIT_CONFIRM.get():
        return True
    try:
        return await ctx_confirm_destructive(ctx, action_description) is True
    except Exception as exc:  # no elicitation: refuse, do not fail
        logger.warning("confirmation unavailable (%s); pass confirm=true", exc)
        return False


class UnknownHostAlias(LookupError):
    """A host name that is no inventory alias, with no caller user to reach it raw."""


def _unset(value: Any) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def resolve_target(
    host: str,
    *,
    user: str | None = None,
    password: str | None = None,
    port: int | None = None,
    identity_file: str | None = None,
    certificate_file: str | None = None,
    proxy_command: str | None = None,
    ssh_config_file: str | None = None,
    known_hosts_file: str | None = None,
) -> dict:
    """The one connection resolver for every tool that names a host.

    Each field takes the first set value of: the caller's explicit argument;
    the inventory alias (host vars, then group vars, as :data:`host_manager`
    flattens them); the ``TUNNEL_*`` settings; the built-in default (port 22,
    ``~/.ssh/config``). ``tm_remote``, ``tm_inventory`` on one host,
    ``tm_system``, ``tm_files`` and ``tm_security`` all resolve through here,
    so their connections cannot diverge.

    Raises:
        PermissionError: the caller is not entitled to the alias (the SDK's
            ``EntitlementError``, naming its cause).
        UnknownHostAlias: ``host`` is no alias and the caller gave no user.
    """
    config = host_manager.get_host(host)
    if config is None and _unset(user) and _unset(setting("TUNNEL_USERNAME", "")):
        raise UnknownHostAlias(f"Unknown host alias: {host}")
    alias = config.model_dump() if config is not None else {"hostname": host}
    if config is not None:
        alias["password"] = config.resolved_password()
        alias["identity_file"] = config.identity_file or config.key_path
    env_password_ref = setting("TUNNEL_PASSWORD_REF", "")
    layers = {
        "user": (user, alias.get("user"), setting("TUNNEL_USERNAME", ""), None),
        "password": (
            password,
            alias.get("password"),
            resolve_secret_ref(env_password_ref) if env_password_ref else None,
            None,
        ),
        "port": (port, alias.get("port"), setting("TUNNEL_REMOTE_PORT", ""), 22),
        "identity_file": (
            identity_file,
            alias.get("identity_file"),
            setting("TUNNEL_IDENTITY_FILE", ""),
            None,
        ),
        "certificate_file": (
            certificate_file,
            (alias.get("extra_config") or {}).get("certificate_file"),
            setting("TUNNEL_CERTIFICATE", ""),
            None,
        ),
        "proxy_command": (
            proxy_command,
            alias.get("proxy_command"),
            setting("TUNNEL_PROXY_COMMAND", ""),
            None,
        ),
        "known_hosts_file": (
            known_hosts_file,
            alias.get("known_hosts_file"),
            setting("TUNNEL_KNOWN_HOSTS", ""),
            None,
        ),
        "ssh_config_file": (
            ssh_config_file,
            None,
            setting("TUNNEL_SSH_CONFIG", ""),
            os.path.expanduser("~/.ssh/config"),
        ),
        # The jump route is structured data only (R005): it comes from the
        # alias entry, never from a caller string or an environment setting.
        "jump_host": (None, alias.get("jump_host"), None, None),
    }
    target = {
        field: next((value for value in values if not _unset(value)), None)
        for field, values in layers.items()
    }
    target["port"] = int(target["port"])
    target["hostname"] = alias["hostname"]
    target["alias"] = host
    target["password_ref"] = alias.get("password_ref")
    return target


def open_tunnel(target: dict) -> Tunnel:
    """The pooled :class:`Tunnel` for a :func:`resolve_target` result.

    One live connection per connection identity is reused for the session; see
    :mod:`tunnel_manager.connection_pool`."""
    ssh_config_file = target.get("ssh_config_file") or os.path.expanduser(
        "~/.ssh/config"
    )
    jump_host = target.get("jump_host")
    key = (
        target["hostname"],
        target.get("user"),
        target.get("password"),
        target.get("port") or 22,
        target.get("identity_file"),
        target.get("certificate_file"),
        target.get("proxy_command"),
        target.get("known_hosts_file"),
        repr(jump_host),
        ssh_config_file,
    )
    return POOL.acquire(
        key,
        lambda: Tunnel(
            remote_host=target["hostname"],
            username=target.get("user"),
            password=target.get("password"),
            port=target.get("port") or 22,
            identity_file=target.get("identity_file"),
            certificate_file=target.get("certificate_file"),
            proxy_command=target.get("proxy_command"),
            known_hosts_file=target.get("known_hosts_file"),
            jump_host=jump_host,
            jump_lookup=host_manager.get_host,
            ssh_config_file=ssh_config_file,
        ),
    )


def target_refusal(exc: BaseException, details: dict) -> dict | None:
    """The response for a host that cannot be targeted, the same from every tool.

    ``None`` when ``exc`` is not a targeting refusal.
    """
    if isinstance(exc, UnknownHostAlias):
        return ResponseBuilder.build(400, str(exc), details, errors=[str(exc)])
    if isinstance(exc, PermissionError):
        message = f"Refused: {exc}"
        return ResponseBuilder.build(403, message, details, errors=[str(exc)])
    return None


def resolve_single_host(
    inventory: str, host: str, logger: logging.Logger
) -> tuple[list[dict], dict]:
    """Resolve exactly ONE host for a single-host inventory selector.

    Goes through :func:`resolve_target`, the same resolver and refusals as
    ``tm_remote``. Returns a one-item ``hosts`` list shaped like
    ``load_inventory``'s entries plus an error response (empty on success).
    """
    details = {"inventory": inventory, "host": host}
    try:
        target = resolve_target(host)
    except (UnknownHostAlias, PermissionError) as exc:
        return [], target_refusal(exc, details)
    entry = {
        "hostname": target["hostname"],
        "username": target["user"],
        "password_ref": target["password_ref"],
        "known_hosts_file": target["known_hosts_file"],
        "key_path": target["identity_file"],
        "port": target["port"],
        "target": target,
    }
    return [entry], {}


def _pin_host_key(alias: str) -> dict:
    """The ``tm_pin_host_key`` body: capture, compare, append-on-match only.

    First contact pins the host key against the operator fingerprint (R006):
    the presented key is read through a transport-level key exchange, and
    the entry's known-hosts file changes only when its SHA-256 fingerprint
    matches exactly. A missing fingerprint, a mismatch or a different key
    already on file all refuse without writing. Key material is never
    logged; the trust decision stays with the operator-supplied fingerprint.
    """
    details = {"alias": alias}
    try:
        config = host_manager.get_host(alias)
    except PermissionError as exc:
        return target_refusal(exc, details)
    if config is None:
        message = f"Unknown host alias: {alias}"
        return ResponseBuilder.build(400, message, details, errors=[message])
    if not config.known_hosts_file:
        message = "The inventory entry carries no known_hosts_file to pin into"
        return ResponseBuilder.build(400, message, details, errors=[message])
    fingerprint = (config.host_key_fingerprint or "").strip()
    if not fingerprint:
        message = (
            "The inventory entry carries no host_key_fingerprint; obtain the "
            "SHA-256 fingerprint out of band and add it before pinning"
        )
        return ResponseBuilder.build(409, message, details, errors=[message])

    tunnel = Tunnel(
        remote_host=config.hostname,
        username=config.user,
        port=config.port,
        identity_file=config.identity_file or config.key_path,
        known_hosts_file=config.known_hosts_file,
    )
    try:
        key = tunnel.capture_host_key()
    except Exception as exc:  # an unreachable host is a refusal
        logger.warning(
            "Host key pin could not read the presented key: error_type=%s",
            type(exc).__name__,
        )
        message = "Could not reach the host to read its presented key"
        return ResponseBuilder.build(502, message, details, errors=[message])

    if not fingerprints_match(key, fingerprint):
        message = (
            "Refused: the presented host key does not match the operator "
            "fingerprint; nothing was written"
        )
        return ResponseBuilder.build(409, message, details, errors=[message])

    state = inspect_known_host_key(
        config.known_hosts_file, config.hostname, config.port, key
    )
    if state == "conflict":
        message = (
            "Refused: the known-hosts file already holds a different key for "
            "this host; nothing was written"
        )
        return ResponseBuilder.build(409, message, details, errors=[message])
    if state == "match":
        return ResponseBuilder.build(
            200, "Host key already pinned", {**details, "written": False}
        )
    append_known_host_key(config.known_hosts_file, config.hostname, config.port, key)
    logger.info("Pinned the host key at first contact")
    return ResponseBuilder.build(200, "Host key pinned", {**details, "written": True})


def _update_rotated_identity_by_alias(alias: str, new_key_path: str) -> bool:
    """Point the alias store entry at the rotated identity (R007).

    Returns whether an entitled entry was found; a save failure propagates
    so the caller decides how to report it (R004 atomic rules live in
    :meth:`HostManager.update_host_identity`).
    """
    try:
        config = host_manager.get_host(alias)
    except PermissionError:
        config = None
    if config is None:
        return False
    host_manager.update_host_identity(alias, new_key_path)
    return True


def _update_rotated_identity(entry: dict, new_key_path: str) -> bool:
    """Map an inventory entry to its alias store entry and update it (R007)."""
    hostname = entry.get("hostname")
    alias = next(
        (
            name
            for name, stored in host_manager.hosts.items()
            if stored.get("hostname") == hostname
        ),
        None,
    )
    if alias is None:
        return False
    return _update_rotated_identity_by_alias(alias, new_key_path)


def _resolve_host(
    host_alias: str,
    user: str | None = None,
    password: str | None = None,
    port: int | None = None,
    identity_file: str | None = None,
    certificate_file: str | None = None,
    proxy_command: str | None = None,
    ssh_config_file: str | None = None,
) -> tuple[dict, str | None]:
    """:func:`resolve_target` in the ``(conf, ssh_config_file)`` shape."""
    target = resolve_target(
        host_alias,
        user=user,
        password=password,
        port=port,
        identity_file=identity_file,
        certificate_file=certificate_file,
        proxy_command=proxy_command,
        ssh_config_file=ssh_config_file,
    )
    return target, target["ssh_config_file"]


async def _tm_remote_run_command(
    action,
    host,
    user,
    password_ref,
    password,
    port,
    id_file,
    certificate,
    proxy,
    cfg,
    cmd,
    lpath,
    rpath,
    key,
    key_type,
    new_key,
    lcfg,
    rcfg,
    known_hosts,
    timeout,
    ctx,
) -> dict:
    if not host or not cmd:
        return ResponseBuilder.build(
            400,
            "Need host, cmd",
            {"host": host, "cmd": cmd},
            errors=["Need host, cmd"],
        )
    try:
        conf, final_cfg = _resolve_host(
            host_alias=host,
            user=user,
            password=password,
            port=port,
            identity_file=id_file,
            certificate_file=certificate,
            proxy_command=proxy,
            ssh_config_file=cfg,
        )
        t = open_tunnel(conf)
        if ctx:
            await ctx.report_progress(progress=0, total=100)
        await run_blocking(t.connect)
        out, error = await run_blocking(t.run_command, cmd, timeout=timeout)
        if ctx:
            await ctx.report_progress(progress=100, total=100)
        return ResponseBuilder.build(
            200,
            f"Cmd '{cmd}' done on {host} ({conf['hostname']})",
            {"host": host, "real_host": conf["hostname"], "cmd": cmd},
            error,
            stdout=out,
            files=[],
            locations=[],
            errors=[],
        )
    except PermissionError as e:
        await ctx_log(
            ctx, f"Cmd refused on {host}: {e}", logger=logger, level="warning"
        )
        await ctx_progress(ctx, 100, 100)
        return ResponseBuilder.build(
            403, f"Cmd refused: {e}", {"host": host, "cmd": cmd}, errors=[str(e)]
        )
    except Exception as e:
        await ctx_log(ctx, "Cmd fail", logger=logger, level="error")
        await ctx_progress(ctx, 100, 100)
        return ResponseBuilder.build(
            500, "Cmd fail", {"host": host, "cmd": cmd}, describe_error(e)
        )
    finally:
        if "t" in locals():
            await run_blocking(t.close)


def _validate_upload_request(host: str, lpath: str, rpath: str) -> dict | None:
    """Reject an unusable ``send_file`` request; ``None`` means "go ahead".

    Checks run in the order of the inline block this replaces: presence, then
    file-ness, then the managed transfer-size limit.
    """
    if not host or not lpath or not rpath:
        return ResponseBuilder.build(
            400,
            "Need host, lpath, rpath",
            {"host": host, "lpath": lpath, "rpath": rpath},
            errors=["Need host, lpath, rpath"],
        )
    if not os.path.exists(lpath) or not os.path.isfile(lpath):
        return ResponseBuilder.build(
            400,
            f"Invalid file: {lpath}",
            {"host": host, "lpath": lpath, "rpath": rpath},
            errors=[f"Invalid file: {lpath}"],
        )
    if os.path.getsize(lpath) > max_transfer_bytes():
        return ResponseBuilder.build(
            400,
            "Managed file transfer limit exceeded",
            {},
            errors=["Managed file transfer limit exceeded"],
        )
    return None


async def _tm_remote_send_file(
    action,
    host,
    user,
    password_ref,
    password,
    port,
    id_file,
    certificate,
    proxy,
    cfg,
    cmd,
    lpath,
    rpath,
    key,
    key_type,
    new_key,
    lcfg,
    rcfg,
    known_hosts,
    timeout,
    ctx,
) -> dict:
    _logger = logging.getLogger("TunnelServer")
    _lpath = os.path.abspath(os.path.expanduser(lpath))
    _rpath = os.path.expanduser(rpath)
    invalid = _validate_upload_request(host, _lpath, _rpath)
    if invalid is not None:
        return invalid
    try:
        conf, final_cfg = _resolve_host(
            host_alias=host,
            user=user,
            password=password,
            port=port,
            identity_file=id_file,
            certificate_file=certificate,
            proxy_command=proxy,
            ssh_config_file=cfg,
        )
        t = open_tunnel(conf)
        if ctx:
            await ctx.report_progress(progress=0, total=100)
        await run_blocking(t.send_file, _lpath, _rpath)
        if ctx:
            await ctx.report_progress(progress=100, total=100)
        return ResponseBuilder.build(
            200,
            f"Uploaded to {_rpath}",
            {"host": host, "lpath": _lpath, "rpath": _rpath},
            files=[_lpath],
            locations=[_rpath],
            errors=[],
        )
    except Exception as e:
        await ctx_log(ctx, "Upload fail", logger=_logger, level="error")
        return ResponseBuilder.build(
            500,
            "Upload fail",
            {"host": host, "lpath": _lpath, "rpath": _rpath},
            describe_error(e),
        )
    finally:
        if "t" in locals():
            await run_blocking(t.close)


async def _tm_remote_receive_file(
    action,
    host,
    user,
    password_ref,
    password,
    port,
    id_file,
    certificate,
    proxy,
    cfg,
    cmd,
    lpath,
    rpath,
    key,
    key_type,
    new_key,
    lcfg,
    rcfg,
    known_hosts,
    timeout,
    ctx,
) -> dict:
    _lpath = os.path.abspath(os.path.expanduser(lpath))
    if not host or not rpath or not _lpath:
        return ResponseBuilder.build(
            400,
            "Need host, rpath, lpath",
            {"host": host, "rpath": rpath, "lpath": _lpath},
            errors=["Need host, rpath, lpath"],
        )
    try:
        conf, final_cfg = _resolve_host(
            host_alias=host,
            user=user,
            password=password,
            port=port,
            identity_file=id_file,
            certificate_file=certificate,
            proxy_command=proxy,
            ssh_config_file=cfg,
        )
        t = open_tunnel(conf)
        if ctx:
            await ctx.report_progress(progress=0, total=100)
        await run_blocking(t.receive_file, rpath, _lpath)
        if ctx:
            await ctx.report_progress(progress=100, total=100)
        return ResponseBuilder.build(
            200,
            f"Downloaded to {_lpath}",
            {"host": host, "rpath": rpath, "lpath": _lpath},
            files=[rpath],
            locations=[_lpath],
            errors=[],
        )
    except Exception as e:
        await ctx_log(ctx, "Download fail", logger=logger, level="error")
        return ResponseBuilder.build(
            500,
            "Download fail",
            {"host": host, "rpath": rpath, "lpath": _lpath},
            describe_error(e),
        )
    finally:
        if "t" in locals():
            await run_blocking(t.close)


async def _tm_remote_check_ssh(
    action,
    host,
    user,
    password_ref,
    password,
    port,
    id_file,
    certificate,
    proxy,
    cfg,
    cmd,
    lpath,
    rpath,
    key,
    key_type,
    new_key,
    lcfg,
    rcfg,
    known_hosts,
    timeout,
    ctx,
) -> dict:
    if not host:
        return ResponseBuilder.build(
            400, "Need host", {"host": host}, errors=["Need host"]
        )
    try:
        conf, final_cfg = _resolve_host(
            host_alias=host,
            user=user,
            password=password,
            port=port,
            identity_file=id_file,
            certificate_file=certificate,
            proxy_command=proxy,
            ssh_config_file=cfg,
        )
        t = open_tunnel(conf)
        if ctx:
            await ctx.report_progress(progress=0, total=100)
        success, msg = await run_blocking(t.check_ssh_server)
        if ctx:
            await ctx.report_progress(progress=100, total=100)
        return ResponseBuilder.build(
            200 if success else 400,
            f"SSH check: {msg}",
            {"host": host, "success": success},
            files=[],
            locations=[],
            errors=[] if success else [msg],
        )
    except Exception as e:
        await ctx_log(ctx, "Check fail", logger=logger, level="error")
        return ResponseBuilder.build(
            500, "Check fail", {"host": host}, describe_error(e)
        )
    finally:
        if "t" in locals():
            await run_blocking(t.close)


async def _tm_remote_test_key_auth(
    action,
    host,
    user,
    password_ref,
    password,
    port,
    id_file,
    certificate,
    proxy,
    cfg,
    cmd,
    lpath,
    rpath,
    key,
    key_type,
    new_key,
    lcfg,
    rcfg,
    known_hosts,
    timeout,
    ctx,
) -> dict:
    _key = key or setting("TUNNEL_IDENTITY_FILE", "")
    if not host or not _key:
        return ResponseBuilder.build(
            400,
            "Need host, key",
            {"host": host, "key": _key},
            errors=["Need host, key"],
        )
    try:
        conf, final_cfg = _resolve_host(
            host_alias=host,
            user=user,
            port=port,
            identity_file=id_file,
            certificate_file=certificate,
            proxy_command=proxy,
            ssh_config_file=cfg,
        )
        t = open_tunnel(conf)
        if ctx:
            await ctx.report_progress(progress=0, total=100)
        success, msg = await run_blocking(t.test_key_auth, _key)
        if ctx:
            await ctx.report_progress(progress=100, total=100)
        return ResponseBuilder.build(
            200 if success else 400,
            f"Key test: {msg}",
            {"host": host, "key": _key, "success": success},
            files=[],
            locations=[],
            errors=[] if success else [msg],
        )
    except Exception as e:
        await ctx_log(ctx, "Key test fail", logger=logger, level="error")
        return ResponseBuilder.build(
            500, "Key test fail", {"host": host, "key": _key}, describe_error(e)
        )
    finally:
        if "t" in locals():
            await run_blocking(t.close)


def _validate_passwordless_request(
    host: str, password: str, key_type: str
) -> dict | None:
    """Reject an unusable ``setup_passwordless`` request; ``None`` means proceed."""
    if not host or not password:
        return ResponseBuilder.build(
            400,
            "Need host, password_ref",
            {"host": host},
            errors=["Need host, password_ref"],
        )
    if key_type not in ["rsa", "ed25519"]:
        return ResponseBuilder.build(
            400,
            f"Invalid key_type: {key_type}",
            {"host": host},
            errors=["key_type must be 'rsa' or 'ed25519'"],
        )
    return None


async def _ensure_ssh_keypair(
    key_path: str, key_type: str, probe: str | None = None
) -> None:
    """Generate ``key_path`` with ssh-keygen when ``probe`` is missing.

    ``probe`` defaults to ``key_path + ".pub"`` (what ``tm_remote
    setup_passwordless`` checked); the bulk ``configure_key_auth`` path checks
    the private key itself and passes ``probe=key_path``.
    """
    if os.path.exists(probe or key_path + ".pub"):
        return
    await run_blocking(generate_key_pair, key_path, key_type)


async def _tm_remote_setup_passwordless(
    action,
    host,
    user,
    password_ref,
    password,
    port,
    id_file,
    certificate,
    proxy,
    cfg,
    cmd,
    lpath,
    rpath,
    key,
    key_type,
    new_key,
    lcfg,
    rcfg,
    known_hosts,
    timeout,
    ctx,
) -> dict:
    _key = key or os.path.expanduser("~/.ssh/id_rsa")
    invalid = _validate_passwordless_request(host, password, key_type)
    if invalid is not None:
        return invalid
    try:
        conf, final_cfg = _resolve_host(
            host_alias=host,
            user=user,
            password=password,
            port=port,
            identity_file=id_file,
            certificate_file=certificate,
            proxy_command=proxy,
            ssh_config_file=cfg,
        )
        t = open_tunnel(conf)
        if ctx:
            await ctx.report_progress(progress=0, total=100)
        _key = os.path.expanduser(_key)
        pub_key = _key + ".pub"
        await _ensure_ssh_keypair(_key, key_type)
        await run_blocking(
            t.setup_passwordless_ssh, local_key_path=_key, key_type=key_type
        )
        if ctx:
            await ctx.report_progress(progress=100, total=100)
        return ResponseBuilder.build(
            200,
            f"SSH setup for {user}@{host}",
            {"host": host, "key": _key, "user": user, "key_type": key_type},
            files=[pub_key],
            locations=[f"~/.ssh/authorized_keys on {host}"],
            errors=[],
        )
    except Exception as e:
        await ctx_log(ctx, "SSH setup fail", logger=logger, level="error")
        return ResponseBuilder.build(
            500,
            "SSH setup fail",
            {"host": host, "key_type": key_type},
            describe_error(e),
        )
    finally:
        if "t" in locals():
            await run_blocking(t.close)


async def _tm_remote_copy_ssh_config(
    action,
    host,
    user,
    password_ref,
    password,
    port,
    id_file,
    certificate,
    proxy,
    cfg,
    cmd,
    lpath,
    rpath,
    key,
    key_type,
    new_key,
    lcfg,
    rcfg,
    known_hosts,
    timeout,
    ctx,
) -> dict:
    if not host or not lcfg:
        return ResponseBuilder.build(
            400,
            "Need host, lcfg",
            {"host": host, "lcfg": lcfg, "rcfg": rcfg},
            errors=["Need host, lcfg"],
        )
    try:
        conf, final_cfg = _resolve_host(
            host_alias=host,
            user=user,
            password=password,
            port=port,
            identity_file=id_file,
            certificate_file=certificate,
            proxy_command=proxy,
            ssh_config_file=cfg,
        )
        t = open_tunnel(conf)
        if ctx:
            await ctx.report_progress(progress=0, total=100)
        await run_blocking(t.copy_ssh_config, lcfg, rcfg)
        if ctx:
            await ctx.report_progress(progress=100, total=100)
        return ResponseBuilder.build(
            200,
            f"Copied cfg to {rcfg} on {host}",
            {"host": host, "lcfg": lcfg, "rcfg": rcfg},
            files=[lcfg],
            locations=[rcfg],
            errors=[],
        )
    except Exception as e:
        await ctx_log(ctx, "Copy cfg fail", logger=logger, level="error")
        return ResponseBuilder.build(
            500,
            "Copy cfg fail",
            {"host": host, "lcfg": lcfg, "rcfg": rcfg},
            describe_error(e),
        )
    finally:
        if "t" in locals():
            await run_blocking(t.close)


async def _tm_remote_rotate_key(
    action,
    host,
    user,
    password_ref,
    password,
    port,
    id_file,
    certificate,
    proxy,
    cfg,
    cmd,
    lpath,
    rpath,
    key,
    key_type,
    new_key,
    lcfg,
    rcfg,
    known_hosts,
    timeout,
    ctx,
) -> dict:
    if not host or not new_key:
        return ResponseBuilder.build(
            400,
            "Need host, new_key",
            {"host": host, "new_key": new_key},
            errors=["Need host, new_key"],
        )
    if key_type not in ["rsa", "ed25519"]:
        return ResponseBuilder.build(
            400,
            f"Invalid key_type: {key_type}",
            {"host": host},
            errors=["key_type must be 'rsa' or 'ed25519'"],
        )
    try:
        conf, final_cfg = _resolve_host(
            host_alias=host,
            user=user,
            password=password,
            port=port,
            identity_file=id_file,
            certificate_file=certificate,
            proxy_command=proxy,
            ssh_config_file=cfg,
        )
        t = open_tunnel(conf)
        if ctx:
            await ctx.report_progress(progress=0, total=100)
        _new_key = os.path.expanduser(new_key)
        new_public_key = _new_key + ".pub"
        if not os.path.exists(_new_key):
            if key_type == "rsa":
                await run_blocking(generate_key_pair, _new_key, "rsa")
            else:
                await run_blocking(generate_key_pair, _new_key, "ed25519")
        await run_blocking(t.rotate_ssh_key, _new_key, key_type=key_type)
        identity_updated = None
        try:
            identity_updated = await run_blocking(
                _update_rotated_identity_by_alias, host, _new_key
            )
        except Exception:
            logger.warning("Rotated host identity could not be persisted")
            identity_updated = False
        if ctx:
            await ctx.report_progress(progress=100, total=100)
        return ResponseBuilder.build(
            200,
            f"Rotated {key_type} key to {_new_key} on {host}",
            {
                "host": host,
                "new_key": _new_key,
                "old_key": id_file,
                "key_type": key_type,
                "identity_updated": identity_updated,
            },
            files=[new_public_key],
            locations=[f"~/.ssh/authorized_keys on {host}"],
            errors=[],
        )
    except Exception as e:
        await ctx_log(ctx, "Rotate fail", logger=logger, level="error")
        return ResponseBuilder.build(
            500,
            "Rotate fail",
            {"host": host, "new_key": new_key, "key_type": key_type},
            describe_error(e),
        )
    finally:
        if "t" in locals():
            await run_blocking(t.close)


async def _tm_remote_remove_host_key(
    action,
    host,
    user,
    password_ref,
    password,
    port,
    id_file,
    certificate,
    proxy,
    cfg,
    cmd,
    lpath,
    rpath,
    key,
    key_type,
    new_key,
    lcfg,
    rcfg,
    known_hosts,
    timeout,
    ctx,
) -> dict:
    if not host:
        return ResponseBuilder.build(
            400, "Need host", {"host": host}, errors=["Need host"]
        )
    if not await confirmed(ctx, "remove host key"):
        return {
            "status": "cancelled",
            "message": "Not confirmed: pass confirm=true or confirm when asked",
        }
    try:
        config = host_manager.get_host(host)
        hostname, ssh_port = (config.hostname, config.port) if config else (host, 22)
        if ctx:
            await ctx.report_progress(progress=0, total=100)
        _known_hosts = os.path.expanduser(known_hosts)
        msg = await run_blocking(
            remove_known_host_key, _known_hosts, hostname, ssh_port
        )
        if ctx:
            await ctx.report_progress(progress=100, total=100)
        return ResponseBuilder.build(
            200 if "Removed" in msg else 400,
            msg,
            {"host": host, "known_hosts": _known_hosts},
            files=[],
            locations=[],
            errors=[] if "Removed" in msg else [msg],
        )
    except Exception as e:
        await ctx_log(ctx, "Remove fail", logger=logger, level="error")
        return ResponseBuilder.build(
            500,
            "Remove fail",
            {"host": host, "known_hosts": known_hosts},
            describe_error(e),
        )


async def _tm_remote_unknown_action(action) -> dict:
    return ResponseBuilder.build(
        400,
        f"Unknown action: {action}",
        {"action": action},
        errors=[
            "Valid: run_command, send_file, receive_file, check_ssh, test_key_auth, setup_passwordless, copy_ssh_config, rotate_key, remove_host_key"
        ],
    )


_TM_REMOTE_ACTIONS = {
    "run_command": _tm_remote_run_command,
    "send_file": _tm_remote_send_file,
    "receive_file": _tm_remote_receive_file,
    "check_ssh": _tm_remote_check_ssh,
    "test_key_auth": _tm_remote_test_key_auth,
    "setup_passwordless": _tm_remote_setup_passwordless,
    "copy_ssh_config": _tm_remote_copy_ssh_config,
    "rotate_key": _tm_remote_rotate_key,
    "remove_host_key": _tm_remote_remove_host_key,
}


def register_remote_tools(mcp: FastMCP):
    """Register single-host SSH operations tool."""

    async def _tm_remote_routed(
        action: str = Field(
            description="Action: 'run_command', 'send_file', 'receive_file', 'check_ssh', 'test_key_auth', 'setup_passwordless', 'copy_ssh_config', 'rotate_key', 'remove_host_key'"
        ),
        host: str = Field(
            default=setting("TUNNEL_REMOTE_HOST", ""),
            description="Inventory alias, or a raw hostname with an explicit user.",
        ),
        user: str | None = Field(
            default=None, description="Username; unset uses the inventory alias."
        ),
        password_ref: str | None = Field(
            default=None,
            description="Runtime secret reference for the SSH password; unset uses the alias.",
        ),
        port: int | None = Field(
            default=None, description="Port; unset uses the inventory alias, else 22."
        ),
        id_file: str | None = Field(
            default=None, description="Private key path; unset uses the alias."
        ),
        certificate: str | None = Field(
            default=None, description="Teleport certificate; unset uses the alias."
        ),
        proxy: str | None = Field(
            default=None, description="Teleport proxy; unset uses the alias."
        ),
        cfg: str | None = Field(
            default=None, description="SSH config path; unset uses ~/.ssh/config."
        ),
        cmd: str = Field(default="", description="Shell command (run_command)."),
        lpath: str = Field(
            default="", description="Local file path (send_file/receive_file)."
        ),
        rpath: str = Field(
            default="", description="Remote file path (send_file/receive_file)."
        ),
        key: str = Field(
            default="", description="Key path (test_key_auth/setup_passwordless)."
        ),
        key_type: str = Field(
            default="ed25519",
            description="Key type: rsa or ed25519 (setup_passwordless/rotate_key).",
        ),
        new_key: str = Field(
            default="", description="New private key path (rotate_key)."
        ),
        lcfg: str = Field(
            default="", description="Local SSH config (copy_ssh_config)."
        ),
        rcfg: str = Field(
            default=os.path.expanduser("~/.ssh/config"),
            description="Remote SSH config (copy_ssh_config).",
        ),
        known_hosts: str = Field(
            default=os.path.expanduser("~/.ssh/known_hosts"),
            description="Known hosts path (remove_host_key).",
        ),
        timeout: int = Field(default=60, description="Command timeout in seconds."),
        confirm: bool = Field(
            default=False,
            description="Confirm a destructive action (remove_host_key) without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=""),
    ) -> dict:
        """Single-host SSH operations with shared connection params."""
        _EXPLICIT_CONFIRM.set(bool(confirm))
        resolved = resolve_action(
            action,
            [
                "run_command",
                "send_file",
                "receive_file",
                "check_ssh",
                "test_key_auth",
                "setup_passwordless",
                "copy_ssh_config",
                "rotate_key",
                "remove_host_key",
            ],
            service="tunnel-manager",
        )
        if isinstance(resolved, dict):
            return resolved
        action = resolved
        try:
            password = resolve_secret_ref(password_ref)
        except ValueError:
            return ResponseBuilder.build(
                400,
                "Invalid SSH credential configuration",
                {"credential_ref_configured": bool(password_ref)},
                errors=["A supported runtime secret reference is required"],
            )
        try:
            timeout = validate_timeout(timeout, default=60)
        except ValueError:
            return ResponseBuilder.build(
                400, "Invalid SSH timeout", {}, errors=["Invalid SSH timeout"]
            )
        handler = _TM_REMOTE_ACTIONS.get(action)
        if handler is None:
            return await _tm_remote_unknown_action(action)
        if host and action != "remove_host_key":
            try:
                _resolve_host(host, user=user)
            except (UnknownHostAlias, PermissionError) as exc:
                logger.warning("tm_remote %s refused for %s: %s", action, host, exc)
                return target_refusal(exc, {"host": host, "action": action})
        return await handler(
            action,
            host,
            user,
            password_ref,
            password,
            port,
            id_file,
            certificate,
            proxy,
            cfg,
            cmd,
            lpath,
            rpath,
            key,
            key_type,
            new_key,
            lcfg,
            rcfg,
            known_hosts,
            timeout,
            ctx,
        )

    @mcp.tool(
        name="tm_remote_run_command",
        description="Run command (tm_remote). Single-host SSH operations with shared connection params.",
        tags={"remote_access", "remote", "granular", "gated", "split-action"},
        annotations={
            "title": "Run Command",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    @confirmed_destructive
    async def tm_remote_run_command(
        host: str = Field(
            default=setting("TUNNEL_REMOTE_HOST", ""),
            description="Inventory alias, or a raw hostname with an explicit user.",
        ),
        user: str | None = Field(
            default=None, description="Username; unset uses the inventory alias."
        ),
        password_ref: str | None = Field(
            default=None,
            description="Runtime secret reference for the SSH password; unset uses the alias.",
        ),
        port: int | None = Field(
            default=None, description="Port; unset uses the inventory alias, else 22."
        ),
        id_file: str | None = Field(
            default=None, description="Private key path; unset uses the alias."
        ),
        certificate: str | None = Field(
            default=None, description="Teleport certificate; unset uses the alias."
        ),
        proxy: str | None = Field(
            default=None, description="Teleport proxy; unset uses the alias."
        ),
        cfg: str | None = Field(
            default=None, description="SSH config path; unset uses ~/.ssh/config."
        ),
        cmd: str = Field(default="", description="Shell command (run_command)."),
        lpath: str = Field(
            default="", description="Local file path (send_file/receive_file)."
        ),
        rpath: str = Field(
            default="", description="Remote file path (send_file/receive_file)."
        ),
        key: str = Field(
            default="", description="Key path (test_key_auth/setup_passwordless)."
        ),
        key_type: str = Field(
            default="ed25519",
            description="Key type: rsa or ed25519 (setup_passwordless/rotate_key).",
        ),
        new_key: str = Field(
            default="", description="New private key path (rotate_key)."
        ),
        lcfg: str = Field(
            default="", description="Local SSH config (copy_ssh_config)."
        ),
        rcfg: str = Field(
            default=os.path.expanduser("~/.ssh/config"),
            description="Remote SSH config (copy_ssh_config).",
        ),
        known_hosts: str = Field(
            default=os.path.expanduser("~/.ssh/known_hosts"),
            description="Known hosts path (remove_host_key).",
        ),
        timeout: int = Field(default=60, description="Command timeout in seconds."),
        confirm: bool = Field(
            default=False,
            description="Confirm a destructive action (remove_host_key) without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=""),
    ) -> dict:
        """Run command (one operation of tm_remote)."""
        return await call_routed(
            _tm_remote_routed,
            "run_command",
            {
                "host": host,
                "user": user,
                "password_ref": password_ref,
                "port": port,
                "id_file": id_file,
                "certificate": certificate,
                "proxy": proxy,
                "cfg": cfg,
                "cmd": cmd,
                "lpath": lpath,
                "rpath": rpath,
                "key": key,
                "key_type": key_type,
                "new_key": new_key,
                "lcfg": lcfg,
                "rcfg": rcfg,
                "known_hosts": known_hosts,
                "timeout": timeout,
                "confirm": confirm,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_remote_send_file",
        description="Send file (tm_remote). Single-host SSH operations with shared connection params.",
        tags={"remote_access", "remote", "granular", "gated", "split-action"},
        annotations={
            "title": "Send File",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    @confirmed_destructive
    async def tm_remote_send_file(
        host: str = Field(
            default=setting("TUNNEL_REMOTE_HOST", ""),
            description="Inventory alias, or a raw hostname with an explicit user.",
        ),
        user: str | None = Field(
            default=None, description="Username; unset uses the inventory alias."
        ),
        password_ref: str | None = Field(
            default=None,
            description="Runtime secret reference for the SSH password; unset uses the alias.",
        ),
        port: int | None = Field(
            default=None, description="Port; unset uses the inventory alias, else 22."
        ),
        id_file: str | None = Field(
            default=None, description="Private key path; unset uses the alias."
        ),
        certificate: str | None = Field(
            default=None, description="Teleport certificate; unset uses the alias."
        ),
        proxy: str | None = Field(
            default=None, description="Teleport proxy; unset uses the alias."
        ),
        cfg: str | None = Field(
            default=None, description="SSH config path; unset uses ~/.ssh/config."
        ),
        cmd: str = Field(default="", description="Shell command (run_command)."),
        lpath: str = Field(
            default="", description="Local file path (send_file/receive_file)."
        ),
        rpath: str = Field(
            default="", description="Remote file path (send_file/receive_file)."
        ),
        key: str = Field(
            default="", description="Key path (test_key_auth/setup_passwordless)."
        ),
        key_type: str = Field(
            default="ed25519",
            description="Key type: rsa or ed25519 (setup_passwordless/rotate_key).",
        ),
        new_key: str = Field(
            default="", description="New private key path (rotate_key)."
        ),
        lcfg: str = Field(
            default="", description="Local SSH config (copy_ssh_config)."
        ),
        rcfg: str = Field(
            default=os.path.expanduser("~/.ssh/config"),
            description="Remote SSH config (copy_ssh_config).",
        ),
        known_hosts: str = Field(
            default=os.path.expanduser("~/.ssh/known_hosts"),
            description="Known hosts path (remove_host_key).",
        ),
        timeout: int = Field(default=60, description="Command timeout in seconds."),
        confirm: bool = Field(
            default=False,
            description="Confirm a destructive action (remove_host_key) without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=""),
    ) -> dict:
        """Send file (one operation of tm_remote)."""
        return await call_routed(
            _tm_remote_routed,
            "send_file",
            {
                "host": host,
                "user": user,
                "password_ref": password_ref,
                "port": port,
                "id_file": id_file,
                "certificate": certificate,
                "proxy": proxy,
                "cfg": cfg,
                "cmd": cmd,
                "lpath": lpath,
                "rpath": rpath,
                "key": key,
                "key_type": key_type,
                "new_key": new_key,
                "lcfg": lcfg,
                "rcfg": rcfg,
                "known_hosts": known_hosts,
                "timeout": timeout,
                "confirm": confirm,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_remote_receive_file",
        description="Receive file (tm_remote). Single-host SSH operations with shared connection params.",
        tags={"remote_access", "remote", "granular", "gated", "split-action"},
        annotations={
            "title": "Receive File",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    @confirmed_destructive
    async def tm_remote_receive_file(
        host: str = Field(
            default=setting("TUNNEL_REMOTE_HOST", ""),
            description="Inventory alias, or a raw hostname with an explicit user.",
        ),
        user: str | None = Field(
            default=None, description="Username; unset uses the inventory alias."
        ),
        password_ref: str | None = Field(
            default=None,
            description="Runtime secret reference for the SSH password; unset uses the alias.",
        ),
        port: int | None = Field(
            default=None, description="Port; unset uses the inventory alias, else 22."
        ),
        id_file: str | None = Field(
            default=None, description="Private key path; unset uses the alias."
        ),
        certificate: str | None = Field(
            default=None, description="Teleport certificate; unset uses the alias."
        ),
        proxy: str | None = Field(
            default=None, description="Teleport proxy; unset uses the alias."
        ),
        cfg: str | None = Field(
            default=None, description="SSH config path; unset uses ~/.ssh/config."
        ),
        cmd: str = Field(default="", description="Shell command (run_command)."),
        lpath: str = Field(
            default="", description="Local file path (send_file/receive_file)."
        ),
        rpath: str = Field(
            default="", description="Remote file path (send_file/receive_file)."
        ),
        key: str = Field(
            default="", description="Key path (test_key_auth/setup_passwordless)."
        ),
        key_type: str = Field(
            default="ed25519",
            description="Key type: rsa or ed25519 (setup_passwordless/rotate_key).",
        ),
        new_key: str = Field(
            default="", description="New private key path (rotate_key)."
        ),
        lcfg: str = Field(
            default="", description="Local SSH config (copy_ssh_config)."
        ),
        rcfg: str = Field(
            default=os.path.expanduser("~/.ssh/config"),
            description="Remote SSH config (copy_ssh_config).",
        ),
        known_hosts: str = Field(
            default=os.path.expanduser("~/.ssh/known_hosts"),
            description="Known hosts path (remove_host_key).",
        ),
        timeout: int = Field(default=60, description="Command timeout in seconds."),
        confirm: bool = Field(
            default=False,
            description="Confirm a destructive action (remove_host_key) without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=""),
    ) -> dict:
        """Receive file (one operation of tm_remote)."""
        return await call_routed(
            _tm_remote_routed,
            "receive_file",
            {
                "host": host,
                "user": user,
                "password_ref": password_ref,
                "port": port,
                "id_file": id_file,
                "certificate": certificate,
                "proxy": proxy,
                "cfg": cfg,
                "cmd": cmd,
                "lpath": lpath,
                "rpath": rpath,
                "key": key,
                "key_type": key_type,
                "new_key": new_key,
                "lcfg": lcfg,
                "rcfg": rcfg,
                "known_hosts": known_hosts,
                "timeout": timeout,
                "confirm": confirm,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_remote_check_ssh",
        description="Check ssh (tm_remote). Single-host SSH operations with shared connection params.",
        tags={"remote_access", "remote", "granular", "gated", "split-action"},
        annotations={
            "title": "Check Ssh",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def tm_remote_check_ssh(
        host: str = Field(
            default=setting("TUNNEL_REMOTE_HOST", ""),
            description="Inventory alias, or a raw hostname with an explicit user.",
        ),
        user: str | None = Field(
            default=None, description="Username; unset uses the inventory alias."
        ),
        password_ref: str | None = Field(
            default=None,
            description="Runtime secret reference for the SSH password; unset uses the alias.",
        ),
        port: int | None = Field(
            default=None, description="Port; unset uses the inventory alias, else 22."
        ),
        id_file: str | None = Field(
            default=None, description="Private key path; unset uses the alias."
        ),
        certificate: str | None = Field(
            default=None, description="Teleport certificate; unset uses the alias."
        ),
        proxy: str | None = Field(
            default=None, description="Teleport proxy; unset uses the alias."
        ),
        cfg: str | None = Field(
            default=None, description="SSH config path; unset uses ~/.ssh/config."
        ),
        cmd: str = Field(default="", description="Shell command (run_command)."),
        lpath: str = Field(
            default="", description="Local file path (send_file/receive_file)."
        ),
        rpath: str = Field(
            default="", description="Remote file path (send_file/receive_file)."
        ),
        key: str = Field(
            default="", description="Key path (test_key_auth/setup_passwordless)."
        ),
        key_type: str = Field(
            default="ed25519",
            description="Key type: rsa or ed25519 (setup_passwordless/rotate_key).",
        ),
        new_key: str = Field(
            default="", description="New private key path (rotate_key)."
        ),
        lcfg: str = Field(
            default="", description="Local SSH config (copy_ssh_config)."
        ),
        rcfg: str = Field(
            default=os.path.expanduser("~/.ssh/config"),
            description="Remote SSH config (copy_ssh_config).",
        ),
        known_hosts: str = Field(
            default=os.path.expanduser("~/.ssh/known_hosts"),
            description="Known hosts path (remove_host_key).",
        ),
        timeout: int = Field(default=60, description="Command timeout in seconds."),
        confirm: bool = Field(
            default=False,
            description="Confirm a destructive action (remove_host_key) without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=""),
    ) -> dict:
        """Check ssh (one operation of tm_remote)."""
        return await call_routed(
            _tm_remote_routed,
            "check_ssh",
            {
                "host": host,
                "user": user,
                "password_ref": password_ref,
                "port": port,
                "id_file": id_file,
                "certificate": certificate,
                "proxy": proxy,
                "cfg": cfg,
                "cmd": cmd,
                "lpath": lpath,
                "rpath": rpath,
                "key": key,
                "key_type": key_type,
                "new_key": new_key,
                "lcfg": lcfg,
                "rcfg": rcfg,
                "known_hosts": known_hosts,
                "timeout": timeout,
                "confirm": confirm,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_remote_test_key_auth",
        description="Test key auth (tm_remote). Single-host SSH operations with shared connection params.",
        tags={"remote_access", "remote", "granular", "gated", "split-action"},
        annotations={
            "title": "Test Key Auth",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def tm_remote_test_key_auth(
        host: str = Field(
            default=setting("TUNNEL_REMOTE_HOST", ""),
            description="Inventory alias, or a raw hostname with an explicit user.",
        ),
        user: str | None = Field(
            default=None, description="Username; unset uses the inventory alias."
        ),
        password_ref: str | None = Field(
            default=None,
            description="Runtime secret reference for the SSH password; unset uses the alias.",
        ),
        port: int | None = Field(
            default=None, description="Port; unset uses the inventory alias, else 22."
        ),
        id_file: str | None = Field(
            default=None, description="Private key path; unset uses the alias."
        ),
        certificate: str | None = Field(
            default=None, description="Teleport certificate; unset uses the alias."
        ),
        proxy: str | None = Field(
            default=None, description="Teleport proxy; unset uses the alias."
        ),
        cfg: str | None = Field(
            default=None, description="SSH config path; unset uses ~/.ssh/config."
        ),
        cmd: str = Field(default="", description="Shell command (run_command)."),
        lpath: str = Field(
            default="", description="Local file path (send_file/receive_file)."
        ),
        rpath: str = Field(
            default="", description="Remote file path (send_file/receive_file)."
        ),
        key: str = Field(
            default="", description="Key path (test_key_auth/setup_passwordless)."
        ),
        key_type: str = Field(
            default="ed25519",
            description="Key type: rsa or ed25519 (setup_passwordless/rotate_key).",
        ),
        new_key: str = Field(
            default="", description="New private key path (rotate_key)."
        ),
        lcfg: str = Field(
            default="", description="Local SSH config (copy_ssh_config)."
        ),
        rcfg: str = Field(
            default=os.path.expanduser("~/.ssh/config"),
            description="Remote SSH config (copy_ssh_config).",
        ),
        known_hosts: str = Field(
            default=os.path.expanduser("~/.ssh/known_hosts"),
            description="Known hosts path (remove_host_key).",
        ),
        timeout: int = Field(default=60, description="Command timeout in seconds."),
        confirm: bool = Field(
            default=False,
            description="Confirm a destructive action (remove_host_key) without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=""),
    ) -> dict:
        """Test key auth (one operation of tm_remote)."""
        return await call_routed(
            _tm_remote_routed,
            "test_key_auth",
            {
                "host": host,
                "user": user,
                "password_ref": password_ref,
                "port": port,
                "id_file": id_file,
                "certificate": certificate,
                "proxy": proxy,
                "cfg": cfg,
                "cmd": cmd,
                "lpath": lpath,
                "rpath": rpath,
                "key": key,
                "key_type": key_type,
                "new_key": new_key,
                "lcfg": lcfg,
                "rcfg": rcfg,
                "known_hosts": known_hosts,
                "timeout": timeout,
                "confirm": confirm,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_remote_setup_passwordless",
        description="Setup passwordless (tm_remote). Single-host SSH operations with shared connection params.",
        tags={"remote_access", "remote", "granular", "gated", "split-action"},
        annotations={
            "title": "Setup Passwordless",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    @confirmed_destructive
    async def tm_remote_setup_passwordless(
        host: str = Field(
            default=setting("TUNNEL_REMOTE_HOST", ""),
            description="Inventory alias, or a raw hostname with an explicit user.",
        ),
        user: str | None = Field(
            default=None, description="Username; unset uses the inventory alias."
        ),
        password_ref: str | None = Field(
            default=None,
            description="Runtime secret reference for the SSH password; unset uses the alias.",
        ),
        port: int | None = Field(
            default=None, description="Port; unset uses the inventory alias, else 22."
        ),
        id_file: str | None = Field(
            default=None, description="Private key path; unset uses the alias."
        ),
        certificate: str | None = Field(
            default=None, description="Teleport certificate; unset uses the alias."
        ),
        proxy: str | None = Field(
            default=None, description="Teleport proxy; unset uses the alias."
        ),
        cfg: str | None = Field(
            default=None, description="SSH config path; unset uses ~/.ssh/config."
        ),
        cmd: str = Field(default="", description="Shell command (run_command)."),
        lpath: str = Field(
            default="", description="Local file path (send_file/receive_file)."
        ),
        rpath: str = Field(
            default="", description="Remote file path (send_file/receive_file)."
        ),
        key: str = Field(
            default="", description="Key path (test_key_auth/setup_passwordless)."
        ),
        key_type: str = Field(
            default="ed25519",
            description="Key type: rsa or ed25519 (setup_passwordless/rotate_key).",
        ),
        new_key: str = Field(
            default="", description="New private key path (rotate_key)."
        ),
        lcfg: str = Field(
            default="", description="Local SSH config (copy_ssh_config)."
        ),
        rcfg: str = Field(
            default=os.path.expanduser("~/.ssh/config"),
            description="Remote SSH config (copy_ssh_config).",
        ),
        known_hosts: str = Field(
            default=os.path.expanduser("~/.ssh/known_hosts"),
            description="Known hosts path (remove_host_key).",
        ),
        timeout: int = Field(default=60, description="Command timeout in seconds."),
        confirm: bool = Field(
            default=False,
            description="Confirm a destructive action (remove_host_key) without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=""),
    ) -> dict:
        """Setup passwordless (one operation of tm_remote)."""
        return await call_routed(
            _tm_remote_routed,
            "setup_passwordless",
            {
                "host": host,
                "user": user,
                "password_ref": password_ref,
                "port": port,
                "id_file": id_file,
                "certificate": certificate,
                "proxy": proxy,
                "cfg": cfg,
                "cmd": cmd,
                "lpath": lpath,
                "rpath": rpath,
                "key": key,
                "key_type": key_type,
                "new_key": new_key,
                "lcfg": lcfg,
                "rcfg": rcfg,
                "known_hosts": known_hosts,
                "timeout": timeout,
                "confirm": confirm,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_remote_copy_ssh_config",
        description="Copy ssh config (tm_remote). Single-host SSH operations with shared connection params.",
        tags={"remote_access", "remote", "granular", "gated", "split-action"},
        annotations={
            "title": "Copy Ssh Config",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    @confirmed_destructive
    async def tm_remote_copy_ssh_config(
        host: str = Field(
            default=setting("TUNNEL_REMOTE_HOST", ""),
            description="Inventory alias, or a raw hostname with an explicit user.",
        ),
        user: str | None = Field(
            default=None, description="Username; unset uses the inventory alias."
        ),
        password_ref: str | None = Field(
            default=None,
            description="Runtime secret reference for the SSH password; unset uses the alias.",
        ),
        port: int | None = Field(
            default=None, description="Port; unset uses the inventory alias, else 22."
        ),
        id_file: str | None = Field(
            default=None, description="Private key path; unset uses the alias."
        ),
        certificate: str | None = Field(
            default=None, description="Teleport certificate; unset uses the alias."
        ),
        proxy: str | None = Field(
            default=None, description="Teleport proxy; unset uses the alias."
        ),
        cfg: str | None = Field(
            default=None, description="SSH config path; unset uses ~/.ssh/config."
        ),
        cmd: str = Field(default="", description="Shell command (run_command)."),
        lpath: str = Field(
            default="", description="Local file path (send_file/receive_file)."
        ),
        rpath: str = Field(
            default="", description="Remote file path (send_file/receive_file)."
        ),
        key: str = Field(
            default="", description="Key path (test_key_auth/setup_passwordless)."
        ),
        key_type: str = Field(
            default="ed25519",
            description="Key type: rsa or ed25519 (setup_passwordless/rotate_key).",
        ),
        new_key: str = Field(
            default="", description="New private key path (rotate_key)."
        ),
        lcfg: str = Field(
            default="", description="Local SSH config (copy_ssh_config)."
        ),
        rcfg: str = Field(
            default=os.path.expanduser("~/.ssh/config"),
            description="Remote SSH config (copy_ssh_config).",
        ),
        known_hosts: str = Field(
            default=os.path.expanduser("~/.ssh/known_hosts"),
            description="Known hosts path (remove_host_key).",
        ),
        timeout: int = Field(default=60, description="Command timeout in seconds."),
        confirm: bool = Field(
            default=False,
            description="Confirm a destructive action (remove_host_key) without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=""),
    ) -> dict:
        """Copy ssh config (one operation of tm_remote)."""
        return await call_routed(
            _tm_remote_routed,
            "copy_ssh_config",
            {
                "host": host,
                "user": user,
                "password_ref": password_ref,
                "port": port,
                "id_file": id_file,
                "certificate": certificate,
                "proxy": proxy,
                "cfg": cfg,
                "cmd": cmd,
                "lpath": lpath,
                "rpath": rpath,
                "key": key,
                "key_type": key_type,
                "new_key": new_key,
                "lcfg": lcfg,
                "rcfg": rcfg,
                "known_hosts": known_hosts,
                "timeout": timeout,
                "confirm": confirm,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_remote_rotate_key",
        description="Rotate key (tm_remote). Single-host SSH operations with shared connection params.",
        tags={"remote_access", "remote", "granular", "gated", "split-action"},
        annotations={
            "title": "Rotate Key",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    @confirmed_destructive
    async def tm_remote_rotate_key(
        host: str = Field(
            default=setting("TUNNEL_REMOTE_HOST", ""),
            description="Inventory alias, or a raw hostname with an explicit user.",
        ),
        user: str | None = Field(
            default=None, description="Username; unset uses the inventory alias."
        ),
        password_ref: str | None = Field(
            default=None,
            description="Runtime secret reference for the SSH password; unset uses the alias.",
        ),
        port: int | None = Field(
            default=None, description="Port; unset uses the inventory alias, else 22."
        ),
        id_file: str | None = Field(
            default=None, description="Private key path; unset uses the alias."
        ),
        certificate: str | None = Field(
            default=None, description="Teleport certificate; unset uses the alias."
        ),
        proxy: str | None = Field(
            default=None, description="Teleport proxy; unset uses the alias."
        ),
        cfg: str | None = Field(
            default=None, description="SSH config path; unset uses ~/.ssh/config."
        ),
        cmd: str = Field(default="", description="Shell command (run_command)."),
        lpath: str = Field(
            default="", description="Local file path (send_file/receive_file)."
        ),
        rpath: str = Field(
            default="", description="Remote file path (send_file/receive_file)."
        ),
        key: str = Field(
            default="", description="Key path (test_key_auth/setup_passwordless)."
        ),
        key_type: str = Field(
            default="ed25519",
            description="Key type: rsa or ed25519 (setup_passwordless/rotate_key).",
        ),
        new_key: str = Field(
            default="", description="New private key path (rotate_key)."
        ),
        lcfg: str = Field(
            default="", description="Local SSH config (copy_ssh_config)."
        ),
        rcfg: str = Field(
            default=os.path.expanduser("~/.ssh/config"),
            description="Remote SSH config (copy_ssh_config).",
        ),
        known_hosts: str = Field(
            default=os.path.expanduser("~/.ssh/known_hosts"),
            description="Known hosts path (remove_host_key).",
        ),
        timeout: int = Field(default=60, description="Command timeout in seconds."),
        confirm: bool = Field(
            default=False,
            description="Confirm a destructive action (remove_host_key) without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=""),
    ) -> dict:
        """Rotate key (one operation of tm_remote)."""
        return await call_routed(
            _tm_remote_routed,
            "rotate_key",
            {
                "host": host,
                "user": user,
                "password_ref": password_ref,
                "port": port,
                "id_file": id_file,
                "certificate": certificate,
                "proxy": proxy,
                "cfg": cfg,
                "cmd": cmd,
                "lpath": lpath,
                "rpath": rpath,
                "key": key,
                "key_type": key_type,
                "new_key": new_key,
                "lcfg": lcfg,
                "rcfg": rcfg,
                "known_hosts": known_hosts,
                "timeout": timeout,
                "confirm": confirm,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_remote_remove_host_key",
        description="Remove host key (tm_remote). Single-host SSH operations with shared connection params.",
        tags={"remote_access", "remote", "granular", "gated", "split-action"},
        annotations={
            "title": "Remove Host Key",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    @confirmed_destructive
    async def tm_remote_remove_host_key(
        host: str = Field(
            default=setting("TUNNEL_REMOTE_HOST", ""),
            description="Inventory alias, or a raw hostname with an explicit user.",
        ),
        user: str | None = Field(
            default=None, description="Username; unset uses the inventory alias."
        ),
        password_ref: str | None = Field(
            default=None,
            description="Runtime secret reference for the SSH password; unset uses the alias.",
        ),
        port: int | None = Field(
            default=None, description="Port; unset uses the inventory alias, else 22."
        ),
        id_file: str | None = Field(
            default=None, description="Private key path; unset uses the alias."
        ),
        certificate: str | None = Field(
            default=None, description="Teleport certificate; unset uses the alias."
        ),
        proxy: str | None = Field(
            default=None, description="Teleport proxy; unset uses the alias."
        ),
        cfg: str | None = Field(
            default=None, description="SSH config path; unset uses ~/.ssh/config."
        ),
        cmd: str = Field(default="", description="Shell command (run_command)."),
        lpath: str = Field(
            default="", description="Local file path (send_file/receive_file)."
        ),
        rpath: str = Field(
            default="", description="Remote file path (send_file/receive_file)."
        ),
        key: str = Field(
            default="", description="Key path (test_key_auth/setup_passwordless)."
        ),
        key_type: str = Field(
            default="ed25519",
            description="Key type: rsa or ed25519 (setup_passwordless/rotate_key).",
        ),
        new_key: str = Field(
            default="", description="New private key path (rotate_key)."
        ),
        lcfg: str = Field(
            default="", description="Local SSH config (copy_ssh_config)."
        ),
        rcfg: str = Field(
            default=os.path.expanduser("~/.ssh/config"),
            description="Remote SSH config (copy_ssh_config).",
        ),
        known_hosts: str = Field(
            default=os.path.expanduser("~/.ssh/known_hosts"),
            description="Known hosts path (remove_host_key).",
        ),
        timeout: int = Field(default=60, description="Command timeout in seconds."),
        confirm: bool = Field(
            default=False,
            description="Confirm a destructive action (remove_host_key) without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=""),
    ) -> dict:
        """Remove host key (one operation of tm_remote)."""
        return await call_routed(
            _tm_remote_routed,
            "remove_host_key",
            {
                "host": host,
                "user": user,
                "password_ref": password_ref,
                "port": port,
                "id_file": id_file,
                "certificate": certificate,
                "proxy": proxy,
                "cfg": cfg,
                "cmd": cmd,
                "lpath": lpath,
                "rpath": rpath,
                "key": key,
                "key_type": key_type,
                "new_key": new_key,
                "lcfg": lcfg,
                "rcfg": rcfg,
                "known_hosts": known_hosts,
                "timeout": timeout,
                "confirm": confirm,
                "ctx": ctx,
            },
        )


def _host_error_status(exc: BaseException) -> str:
    """Classify a per-host failure so the caller can tell an authorization
    denial (BUG-CX-034) from an ordinary fault instead of losing that
    distinction the moment it's folded into ``errors``."""
    return "denied" if isinstance(exc, PermissionError) else "failed"


def _host_error_detail(exc: BaseException) -> str:
    """The exception type AND its message -- never just the type name, which
    on its own discards exactly the detail (e.g. *which* alias/path was
    denied) a caller needs to act on a per-host failure (BUG-CX-034)."""
    detail = str(exc)
    return f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__


def _parallel_error_result(
    exc: Exception, hostname: str = "unknown", **extra: Any
) -> dict:
    """The per-host result recorded when a pooled future itself raised
    (i.e. the worker let an exception escape instead of catching it into its
    own per-host dict) -- this is the "silently swallowed" path from
    BUG-CX-034. Preserves the offending host (when known from the submitted
    job), the real exception message, and whether it was an authorization
    denial rather than reducing everything to a bare exception class name."""
    return {
        "hostname": hostname,
        "status": _host_error_status(exc),
        "message": "Parallel error",
        "errors": [_host_error_detail(exc)],
        **extra,
    }


class _HostResults:
    """Accumulate one bulk ``tm_inventory`` action's per-host worker results.

    ``on_success(acc, result)`` records the artefacts a successful host
    produced. When it is ``None`` every result's ``errors`` are collected
    regardless of status -- which is what ``run_command``'s original loop did.
    ``error_extra(exc)`` supplies the action-specific keys of the synthetic
    result recorded for a pooled future that raised.

    ``denied`` tracks whether any recorded failure was an authorization
    denial (a per-host ``PermissionError``, surfaced by a worker as
    ``status: "denied"``); :attr:`status_code` uses it so a bulk action
    response is HTTP 403 when every failure was a denial and 500 only for a
    genuine internal fault, instead of collapsing both into the same generic
    500 (BUG-CX-034).
    """

    def __init__(self, on_success=None, error_extra=None, seed=None) -> None:
        self.results: list = list(seed) if seed else []
        self.files: list = []
        self.locations: list = []
        self.errors: list = []
        self.denied = False
        self._on_success = on_success
        self._error_extra = error_extra

    def record(self, result: dict) -> None:
        self.results.append(result)
        if self._on_success is not None and result["status"] == "success":
            self._on_success(self, result)
        else:
            self.errors.extend(result["errors"])
        if result["status"] == "denied":
            self.denied = True

    def parallel_error(self, exc: Exception, hostname: str = "unknown") -> None:
        extra = self._error_extra(exc) if self._error_extra else {}
        result = _parallel_error_result(exc, hostname=hostname, **extra)
        self.results.append(result)
        self.errors.append(_host_error_detail(exc))
        if result["status"] == "denied":
            self.denied = True

    @property
    def status_code(self) -> int:
        """200 when every host succeeded; 403 when every failure was an
        authorization denial; 500 when at least one failure was a genuine
        fault. Replaces the ``200 if not errors else 500`` shape that made a
        denied host indistinguishable from an internal error (BUG-CX-034)."""
        if not self.errors:
            return 200
        return 403 if self.denied else 500


async def _fan_out_serial(hosts: list, worker, ctx, results: _HostResults) -> None:
    """Await ``worker`` once per host, in order, reporting progress as it goes."""
    total = len(hosts)
    for i, h in enumerate(hosts, 1):
        results.record(await worker(h))
        if ctx:
            await ctx.report_progress(progress=i, total=total)


async def _fan_out_parallel(
    hosts: list, worker, ctx, max_threads: int, results: _HostResults
) -> None:
    """Run ``worker`` for every host in a thread pool, each in its own loop.

    A future that itself raised is recorded through ``results.parallel_error``
    and reports no progress -- exactly as the inline loops this replaces did.
    The submitting host is tracked per future (BUG-CX-034) so that path no
    longer has to fall back to reporting ``hostname: "unknown"``.
    """
    total = len(hosts)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as ex:
        future_hosts = {
            ex.submit(lambda h: asyncio.run(worker(h)), h): h for h in hosts
        }
        for i, future in enumerate(concurrent.futures.as_completed(future_hosts), 1):
            try:
                results.record(future.result())
                if ctx:
                    await ctx.report_progress(progress=i, total=total)
            except Exception as e:
                results.parallel_error(
                    e, hostname=future_hosts[future].get("hostname", "unknown")
                )


async def _fan_out_over_hosts(
    hosts: list, worker, ctx, parallel: bool, max_threads: int, results: _HostResults
) -> None:
    """Fan ``worker`` out over ``hosts`` -- pooled or serial -- into ``results``."""
    if parallel:
        await _fan_out_parallel(hosts, worker, ctx, max_threads, results)
    else:
        await _fan_out_serial(hosts, worker, ctx, results)


def _run_command_preview(target: dict, resolved_hosts: list) -> dict:
    """The ``preview=True`` response for ``tm_inventory run_command``."""
    scope = (
        f" (host={target['host']})" if target["host"] else f" (group={target['group']})"
    )
    return ResponseBuilder.build(
        200,
        f"Preview: '{target['cmd']}' would run on {len(resolved_hosts)} host(s)"
        + scope,
        {**target, "resolved_hosts": resolved_hosts, "preview": True},
        errors=[],
    )


def _run_command_response(
    target: dict, resolved_hosts: list, collected: _HostResults
) -> dict:
    """The completed-run response for ``tm_inventory run_command``."""
    label = f"host={target['host']}" if target["host"] else f"group={target['group']}"
    cmd = target["cmd"]
    msg = (
        f"Cmd '{cmd}' done on {label}"
        if not collected.errors
        else f"Cmd '{cmd}' failed for some in {label}"
    )
    return ResponseBuilder.build(
        collected.status_code,
        msg,
        {
            **target,
            "resolved_hosts": resolved_hosts,
            "host_results": collected.results,
        },
        error="; ".join(collected.errors),
        files=[],
        locations=[],
        errors=collected.errors,
    )


def _validate_inventory_upload(action: str, lpath: str, rpath: str) -> dict | None:
    """Reject an unusable bulk ``send_file`` request; ``None`` means proceed.

    Same order as the inline block it replaces: presence, file-ness, size limit.
    """
    if not lpath or not rpath:
        return ResponseBuilder.build(
            400,
            "Need lpath, rpath",
            {"action": action},
            errors=["Need lpath, rpath"],
        )
    if not os.path.exists(lpath) or not os.path.isfile(lpath):
        return ResponseBuilder.build(
            400,
            f"Invalid file: {lpath}",
            {"action": action},
            errors=[f"Invalid file: {lpath}"],
        )
    if os.path.getsize(lpath) > max_transfer_bytes():
        return ResponseBuilder.build(
            400,
            "Managed file transfer limit exceeded",
            {},
            errors=["Managed file transfer limit exceeded"],
        )
    return None


async def _tm_inventory_configure_key_auth(
    action,
    inventory,
    group,
    host,
    preview,
    parallel,
    max_threads,
    cmd,
    key,
    key_type,
    key_pfx,
    cfg,
    rmt_cfg,
    lpath,
    rpath,
    lpath_prefix,
    timeout,
    ctx,
) -> dict:
    if key_type not in ["rsa", "ed25519"]:
        return ResponseBuilder.build(
            400,
            f"Invalid key_type: {key_type}",
            {"action": action},
            errors=["key_type must be 'rsa' or 'ed25519'"],
        )
    try:
        _key = os.path.expanduser(key)
        pub_key = _key + ".pub"
        await _ensure_ssh_keypair(_key, key_type, probe=_key)
        with open(pub_key) as f:
            pub = validate_public_key(f.read())
        hosts, error = load_inventory(inventory, group, logger)
        if error:
            return error
        total = len(hosts)
        if ctx:
            await ctx.report_progress(progress=0, total=total)

        async def setup_host(h: dict) -> dict:
            host, _user = h["hostname"], h["username"]
            kpath = h.get("key_path", _key)
            try:
                t = Tunnel(
                    config=HostConfig(
                        hostname=host,
                        user=_user,
                        port=h.get("port", 22),
                        password_ref=h.get("password_ref"),
                        known_hosts_file=h.get("known_hosts_file"),
                        jump_host=h.get("jump_host"),
                    ),
                    jump_lookup=host_manager.get_host,
                )
                await run_blocking(
                    t.setup_passwordless_ssh,
                    local_key_path=kpath,
                    key_type=key_type,
                )
                await run_blocking(t.connect)
                await run_blocking(
                    t.run_command,
                    f"printf '%s\\n' {shlex.quote(pub)} >> ~/.ssh/authorized_keys",
                )
                await run_blocking(t.run_command, "chmod 600 ~/.ssh/authorized_keys")
                res, msg = await run_blocking(t.test_key_auth, kpath)
                return {
                    "hostname": host,
                    "status": "success",
                    "message": f"SSH setup for {_user}@{host} with {key_type} key",
                    "errors": [] if res else [msg],
                }
            except Exception as e:
                return {
                    "hostname": host,
                    "status": _host_error_status(e),
                    "message": "Setup fail",
                    "errors": [_host_error_detail(e)],
                }
            finally:
                if "t" in locals():
                    await run_blocking(t.close)

        def on_success(acc: _HostResults, r: dict) -> None:
            acc.files.append(pub_key)
            acc.locations.append(f"~/.ssh/authorized_keys on {r['hostname']}")

        collected = _HostResults(on_success)
        await _fan_out_over_hosts(
            hosts, setup_host, ctx, parallel, max_threads, collected
        )
        msg = (
            f"SSH setup done for {group}"
            if not collected.errors
            else f"SSH setup failed for some in {group}"
        )
        return ResponseBuilder.build(
            collected.status_code,
            msg,
            {
                "inventory": inventory,
                "group": group,
                "key_type": key_type,
                "host_results": collected.results,
            },
            stdout="; ".join(collected.errors),
            files=collected.files,
            locations=collected.locations,
            errors=collected.errors,
        )
    except Exception as e:
        await ctx_log(ctx, "Setup all fail", logger=logger, level="error")
        return ResponseBuilder.build(
            500,
            "Setup all fail",
            {"inventory": inventory, "group": group, "key_type": key_type},
            describe_error(e),
        )


async def _tm_inventory_mesh_bootstrap(
    action,
    inventory,
    group,
    host,
    preview,
    parallel,
    max_threads,
    cmd,
    key,
    key_type,
    key_pfx,
    cfg,
    rmt_cfg,
    lpath,
    rpath,
    lpath_prefix,
    timeout,
    ctx,
) -> dict:
    if key_type not in ["rsa", "ed25519"]:
        return ResponseBuilder.build(
            400,
            f"Invalid key_type: {key_type}",
            {"action": action},
            errors=["key_type must be 'rsa' or 'ed25519'"],
        )
    try:
        res = await asyncio.to_thread(
            Tunnel.setup_full_mesh_ssh,
            inventory=inventory,
            key_path=key,
            key_type=key_type,
            group=group,
            parallel=parallel,
            max_threads=max_threads,
        )

        status_code = 200 if res["status"] == "success" else 500
        msg = (
            "Full-mesh SSH bootstrap completed successfully"
            if status_code == 200
            else "Full-mesh SSH bootstrap failed for some hosts"
        )

        return ResponseBuilder.build(
            status_code,
            msg,
            {
                "inventory": inventory,
                "group": group,
                "key_type": key_type,
                "host_results": res["host_results"],
            },
            stdout="; ".join(res["errors"]),
            errors=res["errors"],
        )
    except Exception as e:
        await ctx_log(ctx, "Mesh bootstrap fail", logger=logger, level="error")
        return ResponseBuilder.build(
            500,
            "Mesh bootstrap fail",
            {"inventory": inventory, "group": group, "key_type": key_type},
            describe_error(e),
        )


async def _tm_inventory_run_command(
    action,
    inventory,
    group,
    host,
    preview,
    parallel,
    max_threads,
    cmd,
    key,
    key_type,
    key_pfx,
    cfg,
    rmt_cfg,
    lpath,
    rpath,
    lpath_prefix,
    timeout,
    ctx,
) -> dict:
    if not cmd:
        return ResponseBuilder.build(
            400, "Need cmd", {"action": action, "cmd": cmd}, errors=["Need cmd"]
        )
    try:
        if host:
            hosts, error = resolve_single_host(inventory, host, logger)
        else:
            hosts, error = load_inventory(inventory, group, logger)
        if error:
            return error
        resolved_hosts = [h["hostname"] for h in hosts]
        total = len(hosts)
        if preview:
            return _run_command_preview(
                {"inventory": inventory, "group": group, "host": host, "cmd": cmd},
                resolved_hosts,
            )
        if ctx:
            await ctx.report_progress(progress=0, total=total)

        async def run_host(h: dict) -> dict:
            await ctx_progress(ctx, 0, 100)
            host = h["hostname"]
            try:
                t = (
                    open_tunnel(h["target"])
                    if "target" in h
                    else Tunnel(
                        config=HostConfig(
                            hostname=host,
                            user=h["username"],
                            port=h.get("port", 22),
                            password_ref=h.get("password_ref"),
                            identity_file=h.get("key_path"),
                            known_hosts_file=h.get("known_hosts_file"),
                        )
                    )
                )
                out, error = await run_blocking(t.run_command, cmd, timeout=timeout)
                return {
                    "hostname": host,
                    "status": "success",
                    "message": f"Cmd '{cmd}' done on {host}",
                    "stdout": out,
                    "stderr": error,
                    "errors": [],
                }
            except Exception as e:
                return {
                    "hostname": host,
                    "status": _host_error_status(e),
                    "message": "Cmd fail",
                    "stdout": "",
                    "stderr": _host_error_detail(e),
                    "errors": [_host_error_detail(e)],
                }
            finally:
                if "t" in locals():
                    await run_blocking(t.close)

        collected = _HostResults(
            error_extra=lambda e: {"stdout": "", "stderr": describe_error(e)}
        )
        await _fan_out_over_hosts(
            hosts, run_host, ctx, parallel, max_threads, collected
        )
        return _run_command_response(
            {"inventory": inventory, "group": group, "host": host, "cmd": cmd},
            resolved_hosts,
            collected,
        )
    except Exception as e:
        await ctx_log(ctx, "Cmd all fail", logger=logger, level="error")
        await ctx_progress(ctx, 100, 100)
        return ResponseBuilder.build(
            500,
            "Cmd all fail",
            {"inventory": inventory, "group": group, "host": host, "cmd": cmd},
            describe_error(e),
        )


async def _tm_inventory_copy_ssh_config(
    action,
    inventory,
    group,
    host,
    preview,
    parallel,
    max_threads,
    cmd,
    key,
    key_type,
    key_pfx,
    cfg,
    rmt_cfg,
    lpath,
    rpath,
    lpath_prefix,
    timeout,
    ctx,
) -> dict:
    if not cfg:
        return ResponseBuilder.build(
            400, "Need cfg", {"action": action}, errors=["Need cfg"]
        )
    if not os.path.exists(cfg):
        return ResponseBuilder.build(
            400,
            f"No cfg file: {cfg}",
            {"action": action},
            errors=[f"No cfg file: {cfg}"],
        )
    try:
        hosts, error = load_inventory(inventory, group, logger)
        if error:
            return error
        total = len(hosts)
        if ctx:
            await ctx.report_progress(progress=0, total=total)

        async def copy_host(h: dict) -> dict:
            try:
                t = Tunnel(
                    config=HostConfig(
                        hostname=h["hostname"],
                        user=h["username"],
                        port=h.get("port", 22),
                        password_ref=h.get("password_ref"),
                        identity_file=h.get("key_path"),
                        known_hosts_file=h.get("known_hosts_file"),
                        jump_host=h.get("jump_host"),
                    ),
                    jump_lookup=host_manager.get_host,
                )
                await run_blocking(t.copy_ssh_config, cfg, rmt_cfg)
                return {
                    "hostname": h["hostname"],
                    "status": "success",
                    "message": f"Copied cfg to {rmt_cfg}",
                    "errors": [],
                }
            except Exception as e:
                return {
                    "hostname": h["hostname"],
                    "status": _host_error_status(e),
                    "message": "Copy fail",
                    "errors": [_host_error_detail(e)],
                }
            finally:
                if "t" in locals():
                    await run_blocking(t.close)

        def on_success(acc: _HostResults, r: dict) -> None:
            acc.files.append(cfg)
            acc.locations.append(f"{rmt_cfg} on {r['hostname']}")

        collected = _HostResults(on_success)
        await _fan_out_over_hosts(
            hosts, copy_host, ctx, parallel, max_threads, collected
        )
        msg = (
            f"Copied cfg to {group}"
            if not collected.errors
            else f"Copy failed for some in {group}"
        )
        return ResponseBuilder.build(
            collected.status_code,
            msg,
            {
                "inventory": inventory,
                "group": group,
                "cfg": cfg,
                "rmt_cfg": rmt_cfg,
                "host_results": collected.results,
            },
            error="; ".join(collected.errors),
            files=collected.files,
            locations=collected.locations,
            errors=collected.errors,
        )
    except Exception as e:
        await ctx_log(ctx, "Copy all fail", logger=logger, level="error")
        return ResponseBuilder.build(
            500,
            "Copy all fail",
            {
                "inventory": inventory,
                "group": group,
                "cfg": cfg,
                "rmt_cfg": rmt_cfg,
            },
            describe_error(e),
        )


async def _tm_inventory_rotate_key(
    action,
    inventory,
    group,
    host,
    preview,
    parallel,
    max_threads,
    cmd,
    key,
    key_type,
    key_pfx,
    cfg,
    rmt_cfg,
    lpath,
    rpath,
    lpath_prefix,
    timeout,
    ctx,
) -> dict:
    if key_type not in ["rsa", "ed25519"]:
        return ResponseBuilder.build(
            400,
            f"Invalid key_type: {key_type}",
            {"action": action},
            errors=["key_type must be 'rsa' or 'ed25519'"],
        )
    try:
        hosts, error = load_inventory(inventory, group, logger)
        if error:
            return error
        total = len(hosts)
        if ctx:
            await ctx.report_progress(progress=0, total=total)

        async def rotate_host(h: dict) -> dict:
            _key = os.path.expanduser(key_pfx + h["hostname"])
            try:
                t = Tunnel(
                    config=HostConfig(
                        hostname=h["hostname"],
                        user=h["username"],
                        port=h.get("port", 22),
                        password_ref=h.get("password_ref"),
                        identity_file=h.get("key_path"),
                        known_hosts_file=h.get("known_hosts_file"),
                        jump_host=h.get("jump_host"),
                    ),
                    jump_lookup=host_manager.get_host,
                )
                await run_blocking(t.rotate_ssh_key, _key, key_type=key_type)
                identity_note = ""
                try:
                    await run_blocking(_update_rotated_identity, h, _key)
                except Exception as update_exc:
                    identity_note = (
                        " The inventory identity was not updated: "
                        + _host_error_detail(update_exc)
                    )
                return {
                    "hostname": h["hostname"],
                    "status": "success",
                    "message": f"Rotated {key_type} key to {_key}{identity_note}",
                    "errors": [],
                    "new_key_path": _key,
                }
            except Exception as e:
                return {
                    "hostname": h["hostname"],
                    "status": _host_error_status(e),
                    "message": "Rotate fail",
                    "errors": [_host_error_detail(e)],
                    "new_key_path": _key,
                }
            finally:
                if "t" in locals():
                    await run_blocking(t.close)

        def on_success(acc: _HostResults, r: dict) -> None:
            acc.files.append(r["new_key_path"] + ".pub")
            acc.locations.append(f"~/.ssh/authorized_keys on {r['hostname']}")

        collected = _HostResults(
            on_success, error_extra=lambda _e: {"new_key_path": None}
        )
        await _fan_out_over_hosts(
            hosts, rotate_host, ctx, parallel, max_threads, collected
        )
        msg = (
            f"Rotated {key_type} keys for {group}"
            if not collected.errors
            else f"Rotate failed for some in {group}"
        )
        return ResponseBuilder.build(
            collected.status_code,
            msg,
            {
                "inventory": inventory,
                "group": group,
                "key_prefix": key_pfx,
                "key_type": key_type,
                "host_results": collected.results,
            },
            error="; ".join(collected.errors),
            files=collected.files,
            locations=collected.locations,
            errors=collected.errors,
        )
    except Exception as e:
        await ctx_log(ctx, "Rotate all fail", logger=logger, level="error")
        return ResponseBuilder.build(
            500,
            "Rotate all fail",
            {
                "inventory": inventory,
                "group": group,
                "key_pfx": key_pfx,
                "key_type": key_type,
            },
            error=describe_error(e),
        )


async def _tm_inventory_send_file(
    action,
    inventory,
    group,
    host,
    preview,
    parallel,
    max_threads,
    cmd,
    key,
    key_type,
    key_pfx,
    cfg,
    rmt_cfg,
    lpath,
    rpath,
    lpath_prefix,
    timeout,
    ctx,
) -> dict:
    _lpath = os.path.abspath(os.path.expanduser(lpath))
    _rpath = os.path.expanduser(rpath)
    invalid = _validate_inventory_upload(action, _lpath, _rpath)
    if invalid is not None:
        return invalid
    try:
        hosts, error = load_inventory(inventory, group, logger)
        if error:
            return error
        total = len(hosts)
        if ctx:
            await ctx.report_progress(progress=0, total=total)

        async def send_host(h: dict) -> dict:
            host = h["hostname"]
            try:
                t = Tunnel(
                    config=HostConfig(
                        hostname=host,
                        user=h["username"],
                        port=h.get("port", 22),
                        password_ref=h.get("password_ref"),
                        identity_file=h.get("key_path"),
                        known_hosts_file=h.get("known_hosts_file"),
                        jump_host=h.get("jump_host"),
                    ),
                    jump_lookup=host_manager.get_host,
                )
                await run_blocking(t.send_file, _lpath, _rpath)
                return {
                    "hostname": host,
                    "status": "success",
                    "message": f"Uploaded {_lpath} to {_rpath}",
                    "errors": [],
                }
            except Exception as e:
                return {
                    "hostname": host,
                    "status": _host_error_status(e),
                    "message": "Upload fail",
                    "errors": [_host_error_detail(e)],
                }
            finally:
                if "t" in locals():
                    await run_blocking(t.close)

        def on_success(acc: _HostResults, r: dict) -> None:
            acc.locations.append(f"{_rpath} on {r['hostname']}")

        collected = _HostResults(on_success, seed=[_lpath])
        await _fan_out_over_hosts(
            hosts, send_host, ctx, parallel, max_threads, collected
        )
        msg = (
            f"Uploaded {_lpath} to {group}"
            if not collected.errors
            else f"Upload failed for some in {group}"
        )
        return ResponseBuilder.build(
            collected.status_code,
            msg,
            {
                "inventory": inventory,
                "group": group,
                "local_path": _lpath,
                "remote_path": _rpath,
                "host_results": collected.results,
            },
            error="; ".join(collected.errors),
            files=collected.files,
            locations=collected.locations,
            errors=collected.errors,
        )
    except Exception as e:
        await ctx_log(ctx, "Upload all fail", logger=logger, level="error")
        return ResponseBuilder.build(
            500,
            "Upload all fail",
            {
                "inventory": inventory,
                "group": group,
                "lpath": _lpath,
                "rpath": _rpath,
            },
            describe_error(e),
        )


async def _tm_inventory_receive_file(
    action,
    inventory,
    group,
    host,
    preview,
    parallel,
    max_threads,
    cmd,
    key,
    key_type,
    key_pfx,
    cfg,
    rmt_cfg,
    lpath,
    rpath,
    lpath_prefix,
    timeout,
    ctx,
) -> dict:
    if not rpath or not lpath_prefix:
        return ResponseBuilder.build(
            400,
            "Need rpath, lpath_prefix",
            {"action": action},
            errors=["Need rpath, lpath_prefix"],
        )
    try:
        os.makedirs(lpath_prefix, exist_ok=True)
        hosts, error = load_inventory(inventory, group, logger)
        if error:
            return error
        total = len(hosts)
        if ctx:
            await ctx.report_progress(progress=0, total=total)

        async def receive_host(h: dict) -> dict:
            host = h["hostname"]
            _lpath = os.path.join(lpath_prefix, host, os.path.basename(rpath))
            os.makedirs(os.path.dirname(_lpath), exist_ok=True)
            try:
                t = Tunnel(
                    config=HostConfig(
                        hostname=host,
                        user=h["username"],
                        port=h.get("port", 22),
                        password_ref=h.get("password_ref"),
                        identity_file=h.get("key_path"),
                        known_hosts_file=h.get("known_hosts_file"),
                        jump_host=h.get("jump_host"),
                    ),
                    jump_lookup=host_manager.get_host,
                )
                await run_blocking(t.receive_file, rpath, _lpath)
                return {
                    "hostname": host,
                    "status": "success",
                    "message": f"Downloaded {rpath} to {_lpath}",
                    "errors": [],
                    "local_path": _lpath,
                }
            except Exception as e:
                return {
                    "hostname": host,
                    "status": _host_error_status(e),
                    "message": "Download fail",
                    "errors": [_host_error_detail(e)],
                    "local_path": _lpath,
                }
            finally:
                if "t" in locals():
                    await run_blocking(t.close)

        def on_success(acc: _HostResults, r: dict) -> None:
            acc.files.append(rpath)
            acc.locations.append(r["local_path"])

        collected = _HostResults(
            on_success, error_extra=lambda _e: {"local_path": None}
        )
        await _fan_out_over_hosts(
            hosts, receive_host, ctx, parallel, max_threads, collected
        )
        msg = (
            f"Downloaded {rpath} from {group}"
            if not collected.errors
            else f"Download failed for some in {group}"
        )
        return ResponseBuilder.build(
            collected.status_code,
            msg,
            {
                "inventory": inventory,
                "group": group,
                "rpath": rpath,
                "lpath_prefix": lpath_prefix,
                "host_results": collected.results,
            },
            error="; ".join(collected.errors),
            files=collected.files,
            locations=collected.locations,
            errors=collected.errors,
        )
    except Exception as e:
        await ctx_log(ctx, "Download all fail", logger=logger, level="error")
        return ResponseBuilder.build(
            500,
            "Download all fail",
            {
                "inventory": inventory,
                "group": group,
                "rpath": rpath,
                "lpath_prefix": lpath_prefix,
            },
            describe_error(e),
        )


async def _tm_inventory_unknown_action(action) -> dict:
    return ResponseBuilder.build(
        400,
        f"Unknown action: {action}",
        {"action": action},
        errors=[
            "Valid: configure_key_auth, run_command, copy_ssh_config, rotate_key, send_file, receive_file"
        ],
    )


_TM_INVENTORY_ACTIONS = {
    "configure_key_auth": _tm_inventory_configure_key_auth,
    "mesh_bootstrap": _tm_inventory_mesh_bootstrap,
    "run_command": _tm_inventory_run_command,
    "copy_ssh_config": _tm_inventory_copy_ssh_config,
    "rotate_key": _tm_inventory_rotate_key,
    "send_file": _tm_inventory_send_file,
    "receive_file": _tm_inventory_receive_file,
}


def register_inventory_tools(mcp: FastMCP):
    """Register bulk inventory operations tool."""

    async def _tm_inventory_routed(
        action: str = Field(
            description="Action: 'configure_key_auth', 'mesh_bootstrap', 'run_command', 'copy_ssh_config', 'rotate_key', 'send_file', 'receive_file'"
        ),
        inventory: str = Field(
            default=setting("TUNNEL_INVENTORY", _DEFAULT_INVENTORY_PATH),
            description="YAML inventory path (default: $XDG_CONFIG_HOME/scion-sdk/inventory.yml).",
        ),
        group: str = Field(
            default=setting("TUNNEL_INVENTORY_GROUP", "all"),
            description="Target group.",
        ),
        host: str = Field(
            default="",
            description=(
                "run_command only. Optional single-host alias to target instead of "
                "the whole 'group' fan-out — the safe way to reach ONE inventory "
                "host (e.g. 'gb10') without running against 'homelab'. Resolved and "
                "authorized through the same alias store tm_remote/tm_hosts use, so "
                "the two are one source of truth: an unknown or unauthorized alias "
                "is rejected outright, never silently skipped. Takes precedence over "
                "'group' when set."
            ),
        ),
        preview: bool = Field(
            default=False,
            description=(
                "run_command only. If true, resolve the exact target host(s) for "
                "'host'/'group' and return them in 'resolved_hosts' WITHOUT running "
                "'cmd' — lets a caller verify scope before executing for real (no "
                "surprise fan-out). The real (non-preview) response also always "
                "includes 'resolved_hosts' for the same reason."
            ),
        ),
        parallel: bool = Field(
            default=bool(setting("TUNNEL_PARALLEL", False)),
            description="Run parallel.",
        ),
        max_threads: int = Field(
            default=int(setting("TUNNEL_MAX_THREADS", 6)),
            description="Max threads.",
        ),
        cmd: str = Field(default="", description="Shell command (run_command)."),
        key: str = Field(
            default=setting(
                "TUNNEL_IDENTITY_FILE", os.path.expanduser("~/.ssh/id_shared")
            ),
            description="Shared key path (configure_key_auth).",
        ),
        key_type: str = Field(
            default="ed25519", description="Key type: rsa or ed25519."
        ),
        key_pfx: str = Field(
            default=os.path.expanduser("~/.ssh/id_"),
            description="Prefix for new keys (rotate_key).",
        ),
        cfg: str = Field(
            default="", description="Local SSH config path (copy_ssh_config)."
        ),
        rmt_cfg: str = Field(
            default=os.path.expanduser("~/.ssh/config"),
            description="Remote config path (copy_ssh_config).",
        ),
        lpath: str = Field(default="", description="Local file path (send_file)."),
        rpath: str = Field(
            default="", description="Remote file path (send_file/receive_file)."
        ),
        lpath_prefix: str = Field(
            default="", description="Local dir prefix (receive_file)."
        ),
        timeout: int = Field(default=60, description="Command timeout in seconds."),
        ctx: Context = Field(description="MCP context.", default=""),
    ) -> dict:
        """Bulk inventory operations against YAML host groups."""
        resolved = resolve_action(
            action,
            [
                "configure_key_auth",
                "mesh_bootstrap",
                "run_command",
                "copy_ssh_config",
                "rotate_key",
                "send_file",
                "receive_file",
            ],
            service="tunnel-manager",
        )
        if isinstance(resolved, dict):
            return resolved
        action = resolved
        if isinstance(max_threads, bool):
            return ResponseBuilder.build(
                400,
                "Invalid fleet concurrency",
                {},
                errors=["Invalid fleet concurrency"],
            )
        max_threads = max(1, min(int(max_threads), max_concurrency()))
        try:
            timeout = validate_timeout(timeout, default=60)
        except ValueError:
            return ResponseBuilder.build(
                400, "Invalid SSH timeout", {}, errors=["Invalid SSH timeout"]
            )
        if not inventory:
            return ResponseBuilder.build(
                400, "Need inventory", {"action": action}, errors=["Need inventory"]
            )

        handler = _TM_INVENTORY_ACTIONS.get(action)
        if handler is None:
            return await _tm_inventory_unknown_action(action)
        return await handler(
            action,
            inventory,
            group,
            host,
            preview,
            parallel,
            max_threads,
            cmd,
            key,
            key_type,
            key_pfx,
            cfg,
            rmt_cfg,
            lpath,
            rpath,
            lpath_prefix,
            timeout,
            ctx,
        )

    @mcp.tool(
        name="tm_inventory_configure_key_auth",
        description="Configure key auth (tm_inventory). Bulk inventory operations against YAML host groups.",
        tags={"inventory_ops", "inventory", "granular", "gated", "split-action"},
        annotations={
            "title": "Configure Key Auth",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    @confirmed_destructive
    async def tm_inventory_configure_key_auth(
        inventory: str = Field(
            default=setting("TUNNEL_INVENTORY", _DEFAULT_INVENTORY_PATH),
            description="YAML inventory path (default: $XDG_CONFIG_HOME/scion-sdk/inventory.yml).",
        ),
        group: str = Field(
            default=setting("TUNNEL_INVENTORY_GROUP", "all"),
            description="Target group.",
        ),
        host: str = Field(
            default="",
            description=(
                "run_command only. Optional single-host alias to target instead of "
                "the whole 'group' fan-out — the safe way to reach ONE inventory "
                "host (e.g. 'gb10') without running against 'homelab'. Resolved and "
                "authorized through the same alias store tm_remote/tm_hosts use, so "
                "the two are one source of truth: an unknown or unauthorized alias "
                "is rejected outright, never silently skipped. Takes precedence over "
                "'group' when set."
            ),
        ),
        preview: bool = Field(
            default=False,
            description=(
                "run_command only. If true, resolve the exact target host(s) for "
                "'host'/'group' and return them in 'resolved_hosts' WITHOUT running "
                "'cmd' — lets a caller verify scope before executing for real (no "
                "surprise fan-out). The real (non-preview) response also always "
                "includes 'resolved_hosts' for the same reason."
            ),
        ),
        parallel: bool = Field(
            default=bool(setting("TUNNEL_PARALLEL", False)),
            description="Run parallel.",
        ),
        max_threads: int = Field(
            default=int(setting("TUNNEL_MAX_THREADS", 6)),
            description="Max threads.",
        ),
        cmd: str = Field(default="", description="Shell command (run_command)."),
        key: str = Field(
            default=setting(
                "TUNNEL_IDENTITY_FILE", os.path.expanduser("~/.ssh/id_shared")
            ),
            description="Shared key path (configure_key_auth).",
        ),
        key_type: str = Field(
            default="ed25519", description="Key type: rsa or ed25519."
        ),
        key_pfx: str = Field(
            default=os.path.expanduser("~/.ssh/id_"),
            description="Prefix for new keys (rotate_key).",
        ),
        cfg: str = Field(
            default="", description="Local SSH config path (copy_ssh_config)."
        ),
        rmt_cfg: str = Field(
            default=os.path.expanduser("~/.ssh/config"),
            description="Remote config path (copy_ssh_config).",
        ),
        lpath: str = Field(default="", description="Local file path (send_file)."),
        rpath: str = Field(
            default="", description="Remote file path (send_file/receive_file)."
        ),
        lpath_prefix: str = Field(
            default="", description="Local dir prefix (receive_file)."
        ),
        timeout: int = Field(default=60, description="Command timeout in seconds."),
        confirm: bool = Field(
            default=False,
            description="Confirm this destructive call without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=""),
    ) -> dict:
        """Configure key auth (one operation of tm_inventory)."""
        return await call_routed(
            _tm_inventory_routed,
            "configure_key_auth",
            {
                "inventory": inventory,
                "group": group,
                "host": host,
                "preview": preview,
                "parallel": parallel,
                "max_threads": max_threads,
                "cmd": cmd,
                "key": key,
                "key_type": key_type,
                "key_pfx": key_pfx,
                "cfg": cfg,
                "rmt_cfg": rmt_cfg,
                "lpath": lpath,
                "rpath": rpath,
                "lpath_prefix": lpath_prefix,
                "timeout": timeout,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_inventory_mesh_bootstrap",
        description="Mesh bootstrap (tm_inventory). Bulk inventory operations against YAML host groups.",
        tags={"inventory_ops", "inventory", "granular", "gated", "split-action"},
        annotations={
            "title": "Mesh Bootstrap",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    @confirmed_destructive
    async def tm_inventory_mesh_bootstrap(
        inventory: str = Field(
            default=setting("TUNNEL_INVENTORY", _DEFAULT_INVENTORY_PATH),
            description="YAML inventory path (default: $XDG_CONFIG_HOME/scion-sdk/inventory.yml).",
        ),
        group: str = Field(
            default=setting("TUNNEL_INVENTORY_GROUP", "all"),
            description="Target group.",
        ),
        host: str = Field(
            default="",
            description=(
                "run_command only. Optional single-host alias to target instead of "
                "the whole 'group' fan-out — the safe way to reach ONE inventory "
                "host (e.g. 'gb10') without running against 'homelab'. Resolved and "
                "authorized through the same alias store tm_remote/tm_hosts use, so "
                "the two are one source of truth: an unknown or unauthorized alias "
                "is rejected outright, never silently skipped. Takes precedence over "
                "'group' when set."
            ),
        ),
        preview: bool = Field(
            default=False,
            description=(
                "run_command only. If true, resolve the exact target host(s) for "
                "'host'/'group' and return them in 'resolved_hosts' WITHOUT running "
                "'cmd' — lets a caller verify scope before executing for real (no "
                "surprise fan-out). The real (non-preview) response also always "
                "includes 'resolved_hosts' for the same reason."
            ),
        ),
        parallel: bool = Field(
            default=bool(setting("TUNNEL_PARALLEL", False)),
            description="Run parallel.",
        ),
        max_threads: int = Field(
            default=int(setting("TUNNEL_MAX_THREADS", 6)),
            description="Max threads.",
        ),
        cmd: str = Field(default="", description="Shell command (run_command)."),
        key: str = Field(
            default=setting(
                "TUNNEL_IDENTITY_FILE", os.path.expanduser("~/.ssh/id_shared")
            ),
            description="Shared key path (configure_key_auth).",
        ),
        key_type: str = Field(
            default="ed25519", description="Key type: rsa or ed25519."
        ),
        key_pfx: str = Field(
            default=os.path.expanduser("~/.ssh/id_"),
            description="Prefix for new keys (rotate_key).",
        ),
        cfg: str = Field(
            default="", description="Local SSH config path (copy_ssh_config)."
        ),
        rmt_cfg: str = Field(
            default=os.path.expanduser("~/.ssh/config"),
            description="Remote config path (copy_ssh_config).",
        ),
        lpath: str = Field(default="", description="Local file path (send_file)."),
        rpath: str = Field(
            default="", description="Remote file path (send_file/receive_file)."
        ),
        lpath_prefix: str = Field(
            default="", description="Local dir prefix (receive_file)."
        ),
        timeout: int = Field(default=60, description="Command timeout in seconds."),
        confirm: bool = Field(
            default=False,
            description="Confirm this destructive call without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=""),
    ) -> dict:
        """Mesh bootstrap (one operation of tm_inventory)."""
        return await call_routed(
            _tm_inventory_routed,
            "mesh_bootstrap",
            {
                "inventory": inventory,
                "group": group,
                "host": host,
                "preview": preview,
                "parallel": parallel,
                "max_threads": max_threads,
                "cmd": cmd,
                "key": key,
                "key_type": key_type,
                "key_pfx": key_pfx,
                "cfg": cfg,
                "rmt_cfg": rmt_cfg,
                "lpath": lpath,
                "rpath": rpath,
                "lpath_prefix": lpath_prefix,
                "timeout": timeout,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_inventory_run_command",
        description="Run command (tm_inventory). Bulk inventory operations against YAML host groups.",
        tags={"inventory_ops", "inventory", "granular", "gated", "split-action"},
        annotations={
            "title": "Run Command",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    @confirmed_destructive
    async def tm_inventory_run_command(
        inventory: str = Field(
            default=setting("TUNNEL_INVENTORY", _DEFAULT_INVENTORY_PATH),
            description="YAML inventory path (default: $XDG_CONFIG_HOME/scion-sdk/inventory.yml).",
        ),
        group: str = Field(
            default=setting("TUNNEL_INVENTORY_GROUP", "all"),
            description="Target group.",
        ),
        host: str = Field(
            default="",
            description=(
                "run_command only. Optional single-host alias to target instead of "
                "the whole 'group' fan-out — the safe way to reach ONE inventory "
                "host (e.g. 'gb10') without running against 'homelab'. Resolved and "
                "authorized through the same alias store tm_remote/tm_hosts use, so "
                "the two are one source of truth: an unknown or unauthorized alias "
                "is rejected outright, never silently skipped. Takes precedence over "
                "'group' when set."
            ),
        ),
        preview: bool = Field(
            default=False,
            description=(
                "run_command only. If true, resolve the exact target host(s) for "
                "'host'/'group' and return them in 'resolved_hosts' WITHOUT running "
                "'cmd' — lets a caller verify scope before executing for real (no "
                "surprise fan-out). The real (non-preview) response also always "
                "includes 'resolved_hosts' for the same reason."
            ),
        ),
        parallel: bool = Field(
            default=bool(setting("TUNNEL_PARALLEL", False)),
            description="Run parallel.",
        ),
        max_threads: int = Field(
            default=int(setting("TUNNEL_MAX_THREADS", 6)),
            description="Max threads.",
        ),
        cmd: str = Field(default="", description="Shell command (run_command)."),
        key: str = Field(
            default=setting(
                "TUNNEL_IDENTITY_FILE", os.path.expanduser("~/.ssh/id_shared")
            ),
            description="Shared key path (configure_key_auth).",
        ),
        key_type: str = Field(
            default="ed25519", description="Key type: rsa or ed25519."
        ),
        key_pfx: str = Field(
            default=os.path.expanduser("~/.ssh/id_"),
            description="Prefix for new keys (rotate_key).",
        ),
        cfg: str = Field(
            default="", description="Local SSH config path (copy_ssh_config)."
        ),
        rmt_cfg: str = Field(
            default=os.path.expanduser("~/.ssh/config"),
            description="Remote config path (copy_ssh_config).",
        ),
        lpath: str = Field(default="", description="Local file path (send_file)."),
        rpath: str = Field(
            default="", description="Remote file path (send_file/receive_file)."
        ),
        lpath_prefix: str = Field(
            default="", description="Local dir prefix (receive_file)."
        ),
        timeout: int = Field(default=60, description="Command timeout in seconds."),
        confirm: bool = Field(
            default=False,
            description="Confirm this destructive call without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=""),
    ) -> dict:
        """Run command (one operation of tm_inventory)."""
        return await call_routed(
            _tm_inventory_routed,
            "run_command",
            {
                "inventory": inventory,
                "group": group,
                "host": host,
                "preview": preview,
                "parallel": parallel,
                "max_threads": max_threads,
                "cmd": cmd,
                "key": key,
                "key_type": key_type,
                "key_pfx": key_pfx,
                "cfg": cfg,
                "rmt_cfg": rmt_cfg,
                "lpath": lpath,
                "rpath": rpath,
                "lpath_prefix": lpath_prefix,
                "timeout": timeout,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_inventory_copy_ssh_config",
        description="Copy ssh config (tm_inventory). Bulk inventory operations against YAML host groups.",
        tags={"inventory_ops", "inventory", "granular", "gated", "split-action"},
        annotations={
            "title": "Copy Ssh Config",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    @confirmed_destructive
    async def tm_inventory_copy_ssh_config(
        inventory: str = Field(
            default=setting("TUNNEL_INVENTORY", _DEFAULT_INVENTORY_PATH),
            description="YAML inventory path (default: $XDG_CONFIG_HOME/scion-sdk/inventory.yml).",
        ),
        group: str = Field(
            default=setting("TUNNEL_INVENTORY_GROUP", "all"),
            description="Target group.",
        ),
        host: str = Field(
            default="",
            description=(
                "run_command only. Optional single-host alias to target instead of "
                "the whole 'group' fan-out — the safe way to reach ONE inventory "
                "host (e.g. 'gb10') without running against 'homelab'. Resolved and "
                "authorized through the same alias store tm_remote/tm_hosts use, so "
                "the two are one source of truth: an unknown or unauthorized alias "
                "is rejected outright, never silently skipped. Takes precedence over "
                "'group' when set."
            ),
        ),
        preview: bool = Field(
            default=False,
            description=(
                "run_command only. If true, resolve the exact target host(s) for "
                "'host'/'group' and return them in 'resolved_hosts' WITHOUT running "
                "'cmd' — lets a caller verify scope before executing for real (no "
                "surprise fan-out). The real (non-preview) response also always "
                "includes 'resolved_hosts' for the same reason."
            ),
        ),
        parallel: bool = Field(
            default=bool(setting("TUNNEL_PARALLEL", False)),
            description="Run parallel.",
        ),
        max_threads: int = Field(
            default=int(setting("TUNNEL_MAX_THREADS", 6)),
            description="Max threads.",
        ),
        cmd: str = Field(default="", description="Shell command (run_command)."),
        key: str = Field(
            default=setting(
                "TUNNEL_IDENTITY_FILE", os.path.expanduser("~/.ssh/id_shared")
            ),
            description="Shared key path (configure_key_auth).",
        ),
        key_type: str = Field(
            default="ed25519", description="Key type: rsa or ed25519."
        ),
        key_pfx: str = Field(
            default=os.path.expanduser("~/.ssh/id_"),
            description="Prefix for new keys (rotate_key).",
        ),
        cfg: str = Field(
            default="", description="Local SSH config path (copy_ssh_config)."
        ),
        rmt_cfg: str = Field(
            default=os.path.expanduser("~/.ssh/config"),
            description="Remote config path (copy_ssh_config).",
        ),
        lpath: str = Field(default="", description="Local file path (send_file)."),
        rpath: str = Field(
            default="", description="Remote file path (send_file/receive_file)."
        ),
        lpath_prefix: str = Field(
            default="", description="Local dir prefix (receive_file)."
        ),
        timeout: int = Field(default=60, description="Command timeout in seconds."),
        confirm: bool = Field(
            default=False,
            description="Confirm this destructive call without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=""),
    ) -> dict:
        """Copy ssh config (one operation of tm_inventory)."""
        return await call_routed(
            _tm_inventory_routed,
            "copy_ssh_config",
            {
                "inventory": inventory,
                "group": group,
                "host": host,
                "preview": preview,
                "parallel": parallel,
                "max_threads": max_threads,
                "cmd": cmd,
                "key": key,
                "key_type": key_type,
                "key_pfx": key_pfx,
                "cfg": cfg,
                "rmt_cfg": rmt_cfg,
                "lpath": lpath,
                "rpath": rpath,
                "lpath_prefix": lpath_prefix,
                "timeout": timeout,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_inventory_rotate_key",
        description="Rotate key (tm_inventory). Bulk inventory operations against YAML host groups.",
        tags={"inventory_ops", "inventory", "granular", "gated", "split-action"},
        annotations={
            "title": "Rotate Key",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    @confirmed_destructive
    async def tm_inventory_rotate_key(
        inventory: str = Field(
            default=setting("TUNNEL_INVENTORY", _DEFAULT_INVENTORY_PATH),
            description="YAML inventory path (default: $XDG_CONFIG_HOME/scion-sdk/inventory.yml).",
        ),
        group: str = Field(
            default=setting("TUNNEL_INVENTORY_GROUP", "all"),
            description="Target group.",
        ),
        host: str = Field(
            default="",
            description=(
                "run_command only. Optional single-host alias to target instead of "
                "the whole 'group' fan-out — the safe way to reach ONE inventory "
                "host (e.g. 'gb10') without running against 'homelab'. Resolved and "
                "authorized through the same alias store tm_remote/tm_hosts use, so "
                "the two are one source of truth: an unknown or unauthorized alias "
                "is rejected outright, never silently skipped. Takes precedence over "
                "'group' when set."
            ),
        ),
        preview: bool = Field(
            default=False,
            description=(
                "run_command only. If true, resolve the exact target host(s) for "
                "'host'/'group' and return them in 'resolved_hosts' WITHOUT running "
                "'cmd' — lets a caller verify scope before executing for real (no "
                "surprise fan-out). The real (non-preview) response also always "
                "includes 'resolved_hosts' for the same reason."
            ),
        ),
        parallel: bool = Field(
            default=bool(setting("TUNNEL_PARALLEL", False)),
            description="Run parallel.",
        ),
        max_threads: int = Field(
            default=int(setting("TUNNEL_MAX_THREADS", 6)),
            description="Max threads.",
        ),
        cmd: str = Field(default="", description="Shell command (run_command)."),
        key: str = Field(
            default=setting(
                "TUNNEL_IDENTITY_FILE", os.path.expanduser("~/.ssh/id_shared")
            ),
            description="Shared key path (configure_key_auth).",
        ),
        key_type: str = Field(
            default="ed25519", description="Key type: rsa or ed25519."
        ),
        key_pfx: str = Field(
            default=os.path.expanduser("~/.ssh/id_"),
            description="Prefix for new keys (rotate_key).",
        ),
        cfg: str = Field(
            default="", description="Local SSH config path (copy_ssh_config)."
        ),
        rmt_cfg: str = Field(
            default=os.path.expanduser("~/.ssh/config"),
            description="Remote config path (copy_ssh_config).",
        ),
        lpath: str = Field(default="", description="Local file path (send_file)."),
        rpath: str = Field(
            default="", description="Remote file path (send_file/receive_file)."
        ),
        lpath_prefix: str = Field(
            default="", description="Local dir prefix (receive_file)."
        ),
        timeout: int = Field(default=60, description="Command timeout in seconds."),
        confirm: bool = Field(
            default=False,
            description="Confirm this destructive call without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=""),
    ) -> dict:
        """Rotate key (one operation of tm_inventory)."""
        return await call_routed(
            _tm_inventory_routed,
            "rotate_key",
            {
                "inventory": inventory,
                "group": group,
                "host": host,
                "preview": preview,
                "parallel": parallel,
                "max_threads": max_threads,
                "cmd": cmd,
                "key": key,
                "key_type": key_type,
                "key_pfx": key_pfx,
                "cfg": cfg,
                "rmt_cfg": rmt_cfg,
                "lpath": lpath,
                "rpath": rpath,
                "lpath_prefix": lpath_prefix,
                "timeout": timeout,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_inventory_send_file",
        description="Send file (tm_inventory). Bulk inventory operations against YAML host groups.",
        tags={"inventory_ops", "inventory", "granular", "gated", "split-action"},
        annotations={
            "title": "Send File",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    @confirmed_destructive
    async def tm_inventory_send_file(
        inventory: str = Field(
            default=setting("TUNNEL_INVENTORY", _DEFAULT_INVENTORY_PATH),
            description="YAML inventory path (default: $XDG_CONFIG_HOME/scion-sdk/inventory.yml).",
        ),
        group: str = Field(
            default=setting("TUNNEL_INVENTORY_GROUP", "all"),
            description="Target group.",
        ),
        host: str = Field(
            default="",
            description=(
                "run_command only. Optional single-host alias to target instead of "
                "the whole 'group' fan-out — the safe way to reach ONE inventory "
                "host (e.g. 'gb10') without running against 'homelab'. Resolved and "
                "authorized through the same alias store tm_remote/tm_hosts use, so "
                "the two are one source of truth: an unknown or unauthorized alias "
                "is rejected outright, never silently skipped. Takes precedence over "
                "'group' when set."
            ),
        ),
        preview: bool = Field(
            default=False,
            description=(
                "run_command only. If true, resolve the exact target host(s) for "
                "'host'/'group' and return them in 'resolved_hosts' WITHOUT running "
                "'cmd' — lets a caller verify scope before executing for real (no "
                "surprise fan-out). The real (non-preview) response also always "
                "includes 'resolved_hosts' for the same reason."
            ),
        ),
        parallel: bool = Field(
            default=bool(setting("TUNNEL_PARALLEL", False)),
            description="Run parallel.",
        ),
        max_threads: int = Field(
            default=int(setting("TUNNEL_MAX_THREADS", 6)),
            description="Max threads.",
        ),
        cmd: str = Field(default="", description="Shell command (run_command)."),
        key: str = Field(
            default=setting(
                "TUNNEL_IDENTITY_FILE", os.path.expanduser("~/.ssh/id_shared")
            ),
            description="Shared key path (configure_key_auth).",
        ),
        key_type: str = Field(
            default="ed25519", description="Key type: rsa or ed25519."
        ),
        key_pfx: str = Field(
            default=os.path.expanduser("~/.ssh/id_"),
            description="Prefix for new keys (rotate_key).",
        ),
        cfg: str = Field(
            default="", description="Local SSH config path (copy_ssh_config)."
        ),
        rmt_cfg: str = Field(
            default=os.path.expanduser("~/.ssh/config"),
            description="Remote config path (copy_ssh_config).",
        ),
        lpath: str = Field(default="", description="Local file path (send_file)."),
        rpath: str = Field(
            default="", description="Remote file path (send_file/receive_file)."
        ),
        lpath_prefix: str = Field(
            default="", description="Local dir prefix (receive_file)."
        ),
        timeout: int = Field(default=60, description="Command timeout in seconds."),
        confirm: bool = Field(
            default=False,
            description="Confirm this destructive call without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=""),
    ) -> dict:
        """Send file (one operation of tm_inventory)."""
        return await call_routed(
            _tm_inventory_routed,
            "send_file",
            {
                "inventory": inventory,
                "group": group,
                "host": host,
                "preview": preview,
                "parallel": parallel,
                "max_threads": max_threads,
                "cmd": cmd,
                "key": key,
                "key_type": key_type,
                "key_pfx": key_pfx,
                "cfg": cfg,
                "rmt_cfg": rmt_cfg,
                "lpath": lpath,
                "rpath": rpath,
                "lpath_prefix": lpath_prefix,
                "timeout": timeout,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_inventory_receive_file",
        description="Receive file (tm_inventory). Bulk inventory operations against YAML host groups.",
        tags={"inventory_ops", "inventory", "granular", "gated", "split-action"},
        annotations={
            "title": "Receive File",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    @confirmed_destructive
    async def tm_inventory_receive_file(
        inventory: str = Field(
            default=setting("TUNNEL_INVENTORY", _DEFAULT_INVENTORY_PATH),
            description="YAML inventory path (default: $XDG_CONFIG_HOME/scion-sdk/inventory.yml).",
        ),
        group: str = Field(
            default=setting("TUNNEL_INVENTORY_GROUP", "all"),
            description="Target group.",
        ),
        host: str = Field(
            default="",
            description=(
                "run_command only. Optional single-host alias to target instead of "
                "the whole 'group' fan-out — the safe way to reach ONE inventory "
                "host (e.g. 'gb10') without running against 'homelab'. Resolved and "
                "authorized through the same alias store tm_remote/tm_hosts use, so "
                "the two are one source of truth: an unknown or unauthorized alias "
                "is rejected outright, never silently skipped. Takes precedence over "
                "'group' when set."
            ),
        ),
        preview: bool = Field(
            default=False,
            description=(
                "run_command only. If true, resolve the exact target host(s) for "
                "'host'/'group' and return them in 'resolved_hosts' WITHOUT running "
                "'cmd' — lets a caller verify scope before executing for real (no "
                "surprise fan-out). The real (non-preview) response also always "
                "includes 'resolved_hosts' for the same reason."
            ),
        ),
        parallel: bool = Field(
            default=bool(setting("TUNNEL_PARALLEL", False)),
            description="Run parallel.",
        ),
        max_threads: int = Field(
            default=int(setting("TUNNEL_MAX_THREADS", 6)),
            description="Max threads.",
        ),
        cmd: str = Field(default="", description="Shell command (run_command)."),
        key: str = Field(
            default=setting(
                "TUNNEL_IDENTITY_FILE", os.path.expanduser("~/.ssh/id_shared")
            ),
            description="Shared key path (configure_key_auth).",
        ),
        key_type: str = Field(
            default="ed25519", description="Key type: rsa or ed25519."
        ),
        key_pfx: str = Field(
            default=os.path.expanduser("~/.ssh/id_"),
            description="Prefix for new keys (rotate_key).",
        ),
        cfg: str = Field(
            default="", description="Local SSH config path (copy_ssh_config)."
        ),
        rmt_cfg: str = Field(
            default=os.path.expanduser("~/.ssh/config"),
            description="Remote config path (copy_ssh_config).",
        ),
        lpath: str = Field(default="", description="Local file path (send_file)."),
        rpath: str = Field(
            default="", description="Remote file path (send_file/receive_file)."
        ),
        lpath_prefix: str = Field(
            default="", description="Local dir prefix (receive_file)."
        ),
        timeout: int = Field(default=60, description="Command timeout in seconds."),
        confirm: bool = Field(
            default=False,
            description="Confirm this destructive call without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=""),
    ) -> dict:
        """Receive file (one operation of tm_inventory)."""
        return await call_routed(
            _tm_inventory_routed,
            "receive_file",
            {
                "inventory": inventory,
                "group": group,
                "host": host,
                "preview": preview,
                "parallel": parallel,
                "max_threads": max_threads,
                "cmd": cmd,
                "key": key,
                "key_type": key_type,
                "key_pfx": key_pfx,
                "cfg": cfg,
                "rmt_cfg": rmt_cfg,
                "lpath": lpath,
                "rpath": rpath,
                "lpath_prefix": lpath_prefix,
                "timeout": timeout,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_pin_host_key",
        description=(
            "Pin an inventory host's SSH key at first contact: read the key "
            "the host presents and append it to the entry's known-hosts file "
            "only when its SHA-256 fingerprint exactly matches the "
            "operator-supplied host_key_fingerprint. A mismatch, a missing "
            "fingerprint or a different key already on file refuses without "
            "writing. Never logs a key."
        ),
        tags={"inventory", "granular", "gated", "host-key"},
        annotations={
            "title": "Pin Host Key",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    @confirmed_destructive
    async def tm_pin_host_key(
        alias: str = Field(description="Inventory host alias to pin."),
        confirm: bool = Field(
            default=False,
            description="Confirm this destructive call without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """First-contact pin against the operator fingerprint (one host)."""
        return await run_blocking(_pin_host_key, alias)


async def _tm_operations_start(
    action: str,
    operation_id: str,
    operation_type: str,
    total_steps: int,
    details: dict,
    ctx,
) -> dict:
    """``tm_operations`` ``start``."""
    if not operation_type:
        return ResponseBuilder.build(
            400,
            "Need operation_type",
            {"action": action},
            errors=["Need operation_type"],
        )
    try:
        op_id = await run_blocking(
            operation_manager.create_operation,
            operation_type=operation_type,
            total_steps=total_steps,
            details=details,
        )
        return ResponseBuilder.build(
            200,
            "Operation started",
            {"operation_id": op_id, "operation_type": operation_type},
        )
    except Exception as e:
        await ctx_log(ctx, "Failed to start operation", logger=logger, level="error")
        return ResponseBuilder.build(
            500,
            "Failed to start operation",
            {"operation_type": operation_type},
            describe_error(e),
        )


async def _tm_operations_get_progress(
    action: str,
    operation_id: str,
    operation_type: str,
    total_steps: int,
    details: dict,
    ctx,
) -> dict:
    """``tm_operations`` ``get_progress``."""
    if not operation_id:
        return ResponseBuilder.build(
            400,
            "Need operation_id",
            {"action": action},
            errors=["Need operation_id"],
        )
    try:
        status = await run_blocking(
            operation_manager.get_operation_status, operation_id
        )
        if status is None:
            return ResponseBuilder.build(
                404,
                "Operation not found",
                {"operation_id": operation_id},
                errors=["Operation not found"],
            )
        return ResponseBuilder.build(
            200,
            "Operation progress retrieved",
            {"operation_id": operation_id, "status": status},
        )
    except Exception as e:
        await ctx_log(
            ctx, "Failed to get operation progress", logger=logger, level="error"
        )
        return ResponseBuilder.build(
            500,
            "Failed to get operation progress",
            {"operation_id": operation_id},
            describe_error(e),
        )


async def _tm_operations_cancel(
    action: str,
    operation_id: str,
    operation_type: str,
    total_steps: int,
    details: dict,
    ctx,
) -> dict:
    """``tm_operations`` ``cancel``, with the destructive-operation confirmation."""
    if not operation_id:
        return ResponseBuilder.build(
            400,
            "Need operation_id",
            {"action": action},
            errors=["Need operation_id"],
        )
    if not await confirmed(ctx, "cancel operation"):
        return {
            "status": "cancelled",
            "message": "Not confirmed: pass confirm=true or confirm when asked",
        }
    await ctx_progress(ctx, 0, 100)
    try:
        success = await run_blocking(
            operation_manager.request_cancellation, operation_id
        )
        if success:
            return ResponseBuilder.build(
                200,
                "Operation cancellation requested",
                {"operation_id": operation_id},
            )
        else:
            return ResponseBuilder.build(
                400,
                "Failed to cancel",
                {"operation_id": operation_id},
                errors=["Operation not found or already completed"],
            )
    except Exception as e:
        await ctx_log(ctx, "Failed to cancel operation", logger=logger, level="error")
        return ResponseBuilder.build(
            500,
            "Failed to cancel operation",
            {"operation_id": operation_id},
            describe_error(e),
        )


async def _tm_operations_get_metrics(
    action: str,
    operation_id: str,
    operation_type: str,
    total_steps: int,
    details: dict,
    ctx,
) -> dict:
    """``tm_operations`` ``get_metrics``."""
    if not operation_id:
        return ResponseBuilder.build(
            400,
            "Need operation_id",
            {"action": action},
            errors=["Need operation_id"],
        )
    try:
        metrics = await run_blocking(
            operation_manager.get_resource_metrics, operation_id
        )
        return ResponseBuilder.build(
            200,
            "Resource metrics retrieved",
            {
                "operation_id": operation_id,
                "metrics": metrics,
                "metric_count": len(metrics),
            },
        )
    except Exception as e:
        await ctx_log(
            ctx, "Failed to get resource metrics", logger=logger, level="error"
        )
        return ResponseBuilder.build(
            500,
            "Failed to get resource metrics",
            {"operation_id": operation_id},
            describe_error(e),
        )


async def _tm_operations_list_sessions(
    action: str,
    operation_id: str,
    operation_type: str,
    total_steps: int,
    details: dict,
    ctx,
) -> dict:
    """``tm_operations`` ``list_sessions``."""
    try:
        sessions = await run_blocking(operation_manager.list_active_sessions)
        return ResponseBuilder.build(
            200,
            "Active sessions listed",
            {
                "sessions": sessions["sessions"],
                "total_sessions": sessions["total_sessions"],
            },
        )
    except Exception as e:
        await ctx_log(
            ctx, "Failed to list active sessions", logger=logger, level="error"
        )
        return ResponseBuilder.build(
            500, "Failed to list active sessions", {}, describe_error(e)
        )


_TM_OPERATIONS_ACTIONS = {
    "start": _tm_operations_start,
    "get_progress": _tm_operations_get_progress,
    "cancel": _tm_operations_cancel,
    "get_metrics": _tm_operations_get_metrics,
    "list_sessions": _tm_operations_list_sessions,
}


def register_operations_tools(mcp: FastMCP):
    """Register operation lifecycle and session management tool."""

    async def _tm_operations_routed(
        action: str = Field(
            description="Action: 'start', 'get_progress', 'cancel', 'get_metrics', 'list_sessions'"
        ),
        operation_id: str = Field(
            default="", description="Operation ID (get_progress/cancel/get_metrics)."
        ),
        operation_type: str = Field(
            default="", description="Type of operation (start)."
        ),
        total_steps: int = Field(default=0, description="Total steps (start)."),
        details: dict = Field(
            description="Additional details (start).", default_factory=dict
        ),
        confirm: bool = Field(
            default=False,
            description="Confirm a destructive action (cancel) without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """Operation lifecycle and session management."""
        _EXPLICIT_CONFIRM.set(bool(confirm))
        resolved = resolve_action(
            action,
            ["start", "get_progress", "cancel", "get_metrics", "list_sessions"],
            service="tunnel-manager",
        )
        if isinstance(resolved, dict):
            return resolved
        action = resolved
        handler = _TM_OPERATIONS_ACTIONS.get(action)
        if handler is None:
            return ResponseBuilder.build(
                400,
                f"Unknown action: {action}",
                {"action": action},
                errors=[
                    "Valid: start, get_progress, cancel, get_metrics, list_sessions"
                ],
            )
        return await handler(
            action, operation_id, operation_type, total_steps, details, ctx
        )

    @mcp.tool(
        name="tm_operation_start",
        description="Start (tm_operations). Operation lifecycle and session management.",
        tags={
            "operations",
            "granular",
            "gated",
            "operation_management",
            "split-action",
        },
        annotations={
            "title": "Start",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    @confirmed_destructive
    async def tm_operation_start(
        operation_id: str = Field(
            default="", description="Operation ID (get_progress/cancel/get_metrics)."
        ),
        operation_type: str = Field(
            default="", description="Type of operation (start)."
        ),
        total_steps: int = Field(default=0, description="Total steps (start)."),
        details: dict = Field(
            description="Additional details (start).", default_factory=dict
        ),
        confirm: bool = Field(
            default=False,
            description="Confirm a destructive action (cancel) without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """Start (one operation of tm_operations)."""
        return await call_routed(
            _tm_operations_routed,
            "start",
            {
                "operation_id": operation_id,
                "operation_type": operation_type,
                "total_steps": total_steps,
                "details": details,
                "confirm": confirm,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_operation_get_progress",
        description="Get progress (tm_operations). Operation lifecycle and session management.",
        tags={
            "operations",
            "granular",
            "gated",
            "operation_management",
            "split-action",
        },
        annotations={
            "title": "Get Progress",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def tm_operation_get_progress(
        operation_id: str = Field(
            default="", description="Operation ID (get_progress/cancel/get_metrics)."
        ),
        operation_type: str = Field(
            default="", description="Type of operation (start)."
        ),
        total_steps: int = Field(default=0, description="Total steps (start)."),
        details: dict = Field(
            description="Additional details (start).", default_factory=dict
        ),
        confirm: bool = Field(
            default=False,
            description="Confirm a destructive action (cancel) without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """Get progress (one operation of tm_operations)."""
        return await call_routed(
            _tm_operations_routed,
            "get_progress",
            {
                "operation_id": operation_id,
                "operation_type": operation_type,
                "total_steps": total_steps,
                "details": details,
                "confirm": confirm,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_operation_cancel",
        description="Cancel (tm_operations). Operation lifecycle and session management.",
        tags={
            "operations",
            "granular",
            "gated",
            "operation_management",
            "split-action",
        },
        annotations={
            "title": "Cancel",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    @confirmed_destructive
    async def tm_operation_cancel(
        operation_id: str = Field(
            default="", description="Operation ID (get_progress/cancel/get_metrics)."
        ),
        operation_type: str = Field(
            default="", description="Type of operation (start)."
        ),
        total_steps: int = Field(default=0, description="Total steps (start)."),
        details: dict = Field(
            description="Additional details (start).", default_factory=dict
        ),
        confirm: bool = Field(
            default=False,
            description="Confirm a destructive action (cancel) without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """Cancel (one operation of tm_operations)."""
        return await call_routed(
            _tm_operations_routed,
            "cancel",
            {
                "operation_id": operation_id,
                "operation_type": operation_type,
                "total_steps": total_steps,
                "details": details,
                "confirm": confirm,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_operation_get_metrics",
        description="Get metrics (tm_operations). Operation lifecycle and session management.",
        tags={
            "operations",
            "granular",
            "gated",
            "operation_management",
            "split-action",
        },
        annotations={
            "title": "Get Metrics",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def tm_operation_get_metrics(
        operation_id: str = Field(
            default="", description="Operation ID (get_progress/cancel/get_metrics)."
        ),
        operation_type: str = Field(
            default="", description="Type of operation (start)."
        ),
        total_steps: int = Field(default=0, description="Total steps (start)."),
        details: dict = Field(
            description="Additional details (start).", default_factory=dict
        ),
        confirm: bool = Field(
            default=False,
            description="Confirm a destructive action (cancel) without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """Get metrics (one operation of tm_operations)."""
        return await call_routed(
            _tm_operations_routed,
            "get_metrics",
            {
                "operation_id": operation_id,
                "operation_type": operation_type,
                "total_steps": total_steps,
                "details": details,
                "confirm": confirm,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_operation_list_sessions",
        description="List sessions (tm_operations). Operation lifecycle and session management.",
        tags={
            "operations",
            "granular",
            "gated",
            "operation_management",
            "split-action",
        },
        annotations={
            "title": "List Sessions",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def tm_operation_list_sessions(
        operation_id: str = Field(
            default="", description="Operation ID (get_progress/cancel/get_metrics)."
        ),
        operation_type: str = Field(
            default="", description="Type of operation (start)."
        ),
        total_steps: int = Field(default=0, description="Total steps (start)."),
        details: dict = Field(
            description="Additional details (start).", default_factory=dict
        ),
        confirm: bool = Field(
            default=False,
            description="Confirm a destructive action (cancel) without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """List sessions (one operation of tm_operations)."""
        return await call_routed(
            _tm_operations_routed,
            "list_sessions",
            {
                "operation_id": operation_id,
                "operation_type": operation_type,
                "total_steps": total_steps,
                "details": details,
                "confirm": confirm,
                "ctx": ctx,
            },
        )


async def _tm_system_get_info(
    intelligence, remote_host: str, log_paths: list, patterns: list
) -> dict:
    """``tm_system`` ``get_info``."""
    result = await run_blocking(intelligence.get_system_info)
    return ResponseBuilder.build(
        200,
        "System information retrieved",
        {"host": remote_host, "system_info": result},
    )


async def _tm_system_discover_services(
    intelligence, remote_host: str, log_paths: list, patterns: list
) -> dict:
    """``tm_system`` ``discover_services``."""
    result = await run_blocking(intelligence.discover_services)
    return ResponseBuilder.build(
        200,
        "Services discovered",
        {"host": remote_host, "services": result},
    )


async def _tm_system_analyze_logs(
    intelligence, remote_host: str, log_paths: list, patterns: list
) -> dict:
    """``tm_system`` ``analyze_logs``."""
    if not log_paths or not patterns:
        return ResponseBuilder.build(
            400,
            "Need log_paths and patterns",
            {"host": remote_host},
            errors=["Need log_paths and patterns"],
        )
    result = await run_blocking(intelligence.analyze_logs, log_paths, patterns)
    return ResponseBuilder.build(
        200,
        "Log analysis completed",
        {"host": remote_host, "analysis": result},
    )


async def _tm_system_network_topology(
    intelligence, remote_host: str, log_paths: list, patterns: list
) -> dict:
    """``tm_system`` ``network_topology``."""
    result = await run_blocking(intelligence.network_topology)
    return ResponseBuilder.build(
        200,
        "Network topology mapped",
        {"host": remote_host, "topology": result},
    )


async def _tm_system_get_hardware(
    intelligence, remote_host: str, log_paths: list, patterns: list
) -> dict:
    """``tm_system`` ``get_hardware`` — the arbora inventory-build probe.

    Returns the probe object itself (schema ``inventory-probe-system/v1``),
    not a ResponseBuilder envelope: the contract names the tool result as
    one object. A host that cannot be reached carries ``reachable`` false.
    """
    return await run_blocking(intelligence.get_hardware_inventory)


_TM_SYSTEM_ACTIONS = {
    "get_info": _tm_system_get_info,
    "discover_services": _tm_system_discover_services,
    "analyze_logs": _tm_system_analyze_logs,
    "network_topology": _tm_system_network_topology,
    "get_hardware": _tm_system_get_hardware,
}


async def _tm_system_dispatch(
    action: str, intelligence, remote_host: str, log_paths: list, patterns: list
) -> dict:
    """Route one ``tm_system`` action onto an already-built SystemIntelligence."""
    handler = _TM_SYSTEM_ACTIONS.get(action)
    if handler is None:
        return ResponseBuilder.build(
            400,
            f"Unknown action: {action}",
            {"action": action},
            errors=[
                "Valid: get_info, discover_services, analyze_logs, "
                "network_topology, get_hardware"
            ],
        )
    return await handler(intelligence, remote_host, log_paths, patterns)


def register_system_tools(mcp: FastMCP):
    """Register remote system intelligence tool."""

    async def _tm_system_routed(
        action: str = Field(
            description=(
                "Action: 'get_info', 'discover_services', 'analyze_logs', "
                "'network_topology', 'get_hardware'"
            )
        ),
        remote_host: str = Field(description="Remote host."),
        username: str = Field(default="", description="SSH username."),
        password_ref: str = Field(
            default="", description="Runtime secret reference for the SSH password."
        ),
        credential_ref: str = Field(
            default="",
            description=(
                "Runtime credential reference for the SSH connection "
                "(tm_system_get_hardware)."
            ),
        ),
        identity_file: str = Field(default="", description="SSH identity file path."),
        log_paths: list[str] = Field(
            default=[], description="Log file paths (analyze_logs)."
        ),
        patterns: list[str] = Field(
            default=[], description="Search patterns (analyze_logs)."
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """Remote system intelligence via SSH."""
        resolved = resolve_action(
            action,
            [
                "get_info",
                "discover_services",
                "analyze_logs",
                "network_topology",
                "get_hardware",
            ],
            service="tunnel-manager",
        )
        if isinstance(resolved, dict):
            return resolved
        action = resolved
        try:
            password = resolve_secret_ref(password_ref or credential_ref)
            tunnel = open_tunnel(
                resolve_target(
                    remote_host,
                    user=username,
                    password=password,
                    identity_file=identity_file,
                )
            )
            intelligence = SystemIntelligence(tunnel)

            return await _tm_system_dispatch(
                action, intelligence, remote_host, log_paths, patterns
            )
        except Exception as e:
            refusal = target_refusal(e, {"host": remote_host, "action": action})
            if refusal is not None:
                logger.warning("refused for %s: %s", remote_host, e)
                return refusal
            await ctx_log(
                ctx, "System intelligence fail ({action})", logger=logger, level="error"
            )
            return ResponseBuilder.build(
                500,
                f"System intelligence fail ({action})",
                {"host": remote_host},
                describe_error(e),
            )

    @mcp.tool(
        name="tm_system_get_info",
        description="Get info (tm_system). Remote system intelligence via SSH.",
        tags={"system", "granular", "gated", "split-action", "system_intelligence"},
        annotations={
            "title": "Get Info",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def tm_system_get_info(
        remote_host: str = Field(description="Remote host."),
        username: str = Field(default="", description="SSH username."),
        password_ref: str = Field(
            default="", description="Runtime secret reference for the SSH password."
        ),
        identity_file: str = Field(default="", description="SSH identity file path."),
        log_paths: list[str] = Field(
            default=[], description="Log file paths (analyze_logs)."
        ),
        patterns: list[str] = Field(
            default=[], description="Search patterns (analyze_logs)."
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """Get info (one operation of tm_system)."""
        return await call_routed(
            _tm_system_routed,
            "get_info",
            {
                "remote_host": remote_host,
                "username": username,
                "password_ref": password_ref,
                "identity_file": identity_file,
                "log_paths": log_paths,
                "patterns": patterns,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_system_get_hardware",
        description=(
            "Read the host's hardware facts for the inventory build "
            "(tm_system). Fixed read-only commands; the result is one "
            "inventory-probe-system/v1 object and never a credential."
        ),
        tags={"system", "granular", "gated", "split-action", "system_intelligence"},
        annotations={
            "title": "Get Hardware",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def tm_system_get_hardware(
        remote_host: str = Field(description="Remote host (the first address)."),
        credential_ref: str = Field(
            description="Runtime credential reference for the SSH connection."
        ),
        username: str = Field(default="", description="SSH username."),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """Read the hardware facts (one operation of tm_system)."""
        return await call_routed(
            _tm_system_routed,
            "get_hardware",
            {
                "remote_host": remote_host,
                "credential_ref": credential_ref,
                "username": username,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_system_discover_services",
        description="Discover services (tm_system). Remote system intelligence via SSH.",
        tags={"system", "granular", "gated", "split-action", "system_intelligence"},
        annotations={
            "title": "Discover Services",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def tm_system_discover_services(
        remote_host: str = Field(description="Remote host."),
        username: str = Field(default="", description="SSH username."),
        password_ref: str = Field(
            default="", description="Runtime secret reference for the SSH password."
        ),
        identity_file: str = Field(default="", description="SSH identity file path."),
        log_paths: list[str] = Field(
            default=[], description="Log file paths (analyze_logs)."
        ),
        patterns: list[str] = Field(
            default=[], description="Search patterns (analyze_logs)."
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """Discover services (one operation of tm_system)."""
        return await call_routed(
            _tm_system_routed,
            "discover_services",
            {
                "remote_host": remote_host,
                "username": username,
                "password_ref": password_ref,
                "identity_file": identity_file,
                "log_paths": log_paths,
                "patterns": patterns,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_system_analyze_logs",
        description="Analyze logs (tm_system). Remote system intelligence via SSH.",
        tags={"system", "granular", "gated", "split-action", "system_intelligence"},
        annotations={
            "title": "Analyze Logs",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def tm_system_analyze_logs(
        remote_host: str = Field(description="Remote host."),
        username: str = Field(default="", description="SSH username."),
        password_ref: str = Field(
            default="", description="Runtime secret reference for the SSH password."
        ),
        identity_file: str = Field(default="", description="SSH identity file path."),
        log_paths: list[str] = Field(
            default=[], description="Log file paths (analyze_logs)."
        ),
        patterns: list[str] = Field(
            default=[], description="Search patterns (analyze_logs)."
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """Analyze logs (one operation of tm_system)."""
        return await call_routed(
            _tm_system_routed,
            "analyze_logs",
            {
                "remote_host": remote_host,
                "username": username,
                "password_ref": password_ref,
                "identity_file": identity_file,
                "log_paths": log_paths,
                "patterns": patterns,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_system_network_topology",
        description="Network topology (tm_system). Remote system intelligence via SSH.",
        tags={"system", "granular", "gated", "split-action", "system_intelligence"},
        annotations={
            "title": "Network Topology",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    async def tm_system_network_topology(
        remote_host: str = Field(description="Remote host."),
        username: str = Field(default="", description="SSH username."),
        password_ref: str = Field(
            default="", description="Runtime secret reference for the SSH password."
        ),
        identity_file: str = Field(default="", description="SSH identity file path."),
        log_paths: list[str] = Field(
            default=[], description="Log file paths (analyze_logs)."
        ),
        patterns: list[str] = Field(
            default=[], description="Search patterns (analyze_logs)."
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """Network topology (one operation of tm_system)."""
        return await call_routed(
            _tm_system_routed,
            "network_topology",
            {
                "remote_host": remote_host,
                "username": username,
                "password_ref": password_ref,
                "identity_file": identity_file,
                "log_paths": log_paths,
                "patterns": patterns,
                "ctx": ctx,
            },
        )


def _file_manager(conn: dict) -> AdvancedFileManager:
    """Build the AdvancedFileManager every ``tm_files`` action works through.

    ``conn`` carries remote_host/username/password/identity_file; blank means
    unset, and :func:`resolve_target` fills unset fields from the alias.
    """
    return AdvancedFileManager(
        open_tunnel(
            resolve_target(
                conn["remote_host"],
                user=conn["username"],
                password=conn["password"],
                identity_file=conn["identity_file"],
            )
        )
    )


def _recursive_ops_options(operation: str, params: dict) -> dict:
    """Per-operation option bag for ``recursive_ops``."""
    if operation == "chmod":
        return {"mode": params["mode"]}
    if operation == "chown":
        return {"owner": params["owner"], "group": params["group"]}
    return {}


async def _tm_files_recursive_ops(action: str, conn: dict, params: dict, ctx) -> dict:
    """``tm_files`` ``recursive_ops``."""
    remote_host = conn["remote_host"]
    operation = params["operation"]
    source = params["source"]
    if not remote_host or not operation or not source:
        return ResponseBuilder.build(
            400,
            "Need remote_host, operation, source",
            {"action": action},
            errors=["Need remote_host, operation, source"],
        )
    try:
        fm = _file_manager(conn)
        options = _recursive_ops_options(operation, params)
        result = await run_blocking(
            fm.recursive_file_operations,
            operation,
            source,
            params["destination"],
            options,
        )
        return ResponseBuilder.build(
            200 if result["success"] else 500,
            f"Recursive {operation} completed",
            {"host": remote_host, "operation": operation, "result": result},
            error=result.get("error", ""),
            errors=result.get("errors", []),
        )
    except Exception as e:
        await ctx_log(ctx, "Recursive file ops fail", logger=logger, level="error")
        return ResponseBuilder.build(
            500,
            "Recursive file ops fail",
            {"host": remote_host, "operation": operation},
            describe_error(e),
        )


async def _tm_files_content_search(action: str, conn: dict, params: dict, ctx) -> dict:
    """``tm_files`` ``content_search``."""
    remote_host = conn["remote_host"]
    search_paths = params["search_paths"]
    pattern = params["pattern"]
    if not remote_host or not search_paths or not pattern:
        return ResponseBuilder.build(
            400,
            "Need remote_host, search_paths, pattern",
            {"action": action},
            errors=["Need remote_host, search_paths, pattern"],
        )
    try:
        fm = _file_manager(conn)
        options = {
            "case_sensitive": params["case_sensitive"],
            "recursive": params["recursive"],
            "max_results": params["max_results"],
        }
        result = await run_blocking(
            fm.file_content_search, search_paths, pattern, options
        )
        return ResponseBuilder.build(
            200 if result["success"] else 500,
            "File content search completed",
            {"host": remote_host, "pattern": pattern, "result": result},
            error=result.get("error", ""),
        )
    except Exception as e:
        await ctx_log(ctx, "File content search fail", logger=logger, level="error")
        return ResponseBuilder.build(
            500,
            "File content search fail",
            {"host": remote_host, "pattern": pattern},
            describe_error(e),
        )


async def _tm_files_watch(action: str, conn: dict, params: dict, ctx) -> dict:
    """``tm_files`` ``watch``."""
    remote_host = conn["remote_host"]
    watch_paths = params["watch_paths"]
    if not remote_host or not watch_paths:
        return ResponseBuilder.build(
            400,
            "Need remote_host, watch_paths",
            {"action": action},
            errors=["Need remote_host, watch_paths"],
        )
    try:
        fm = _file_manager(conn)
        result = await run_blocking(
            fm.file_watch_monitor, watch_paths, params["duration"]
        )
        return ResponseBuilder.build(
            200 if result["success"] else 500,
            "File monitoring completed",
            {"host": remote_host, "watch_paths": watch_paths, "result": result},
            error=result.get("error", ""),
        )
    except Exception as e:
        await ctx_log(ctx, "File watch fail", logger=logger, level="error")
        return ResponseBuilder.build(
            500,
            "File watch fail",
            {"host": remote_host, "watch_paths": watch_paths},
            describe_error(e),
        )


async def _tm_files_diff_compare(action: str, conn: dict, params: dict, ctx) -> dict:
    """``tm_files`` ``diff_compare`` (connects to ``host1``, not remote_host)."""
    file_path = params["file_path"]
    host1 = params["host1"]
    host2 = params["host2"]
    if not file_path or not host1 or not host2:
        return ResponseBuilder.build(
            400,
            "Need file_path, host1, host2",
            {"action": action},
            errors=["Need file_path, host1, host2"],
        )
    try:
        fm = _file_manager({**conn, "remote_host": host1})
        other = open_tunnel(
            resolve_target(
                host2,
                user=conn["username"],
                password=conn["password"],
                identity_file=conn["identity_file"],
            )
        )
        result = await run_blocking(
            fm.file_diff_compare, host1, host2, file_path, other
        )
        return ResponseBuilder.build(
            200 if result["success"] else 500,
            "File comparison completed",
            {
                "file": file_path,
                "host1": host1,
                "host2": host2,
                "result": result,
            },
            error=result.get("error", ""),
        )
    except Exception as e:
        await ctx_log(ctx, "File diff fail", logger=logger, level="error")
        return ResponseBuilder.build(
            500,
            "File diff fail",
            {"file": file_path, "host1": host1, "host2": host2},
            describe_error(e),
        )


async def _tm_files_backup(action: str, conn: dict, params: dict, ctx) -> dict:
    """``tm_files`` ``backup``."""
    remote_host = conn["remote_host"]
    backup_paths = params["backup_paths"]
    backup_dest = params["backup_dest"]
    if not remote_host or not backup_paths or not backup_dest:
        return ResponseBuilder.build(
            400,
            "Need remote_host, backup_paths, backup_dest",
            {"action": action},
            errors=["Need remote_host, backup_paths, backup_dest"],
        )
    try:
        fm = _file_manager(conn)
        options = {
            "compression": params["compression"],
            "incremental": params["incremental"],
        }
        result = await run_blocking(fm.smart_backup, backup_paths, backup_dest, options)
        return ResponseBuilder.build(
            200 if result["success"] else 500,
            "Backup completed",
            {
                "host": remote_host,
                "backup_paths": backup_paths,
                "result": result,
            },
            error=result.get("error", ""),
        )
    except Exception as e:
        await ctx_log(ctx, "Backup fail", logger=logger, level="error")
        return ResponseBuilder.build(
            500,
            "Backup fail",
            {"host": remote_host, "backup_paths": backup_paths},
            describe_error(e),
        )


_TM_FILES_ACTIONS = {
    "recursive_ops": _tm_files_recursive_ops,
    "content_search": _tm_files_content_search,
    "watch": _tm_files_watch,
    "diff_compare": _tm_files_diff_compare,
    "backup": _tm_files_backup,
}


def register_file_tools(mcp: FastMCP):
    """Register advanced file operations tool."""

    async def _tm_files_routed(
        action: str = Field(
            description="Action: 'recursive_ops', 'content_search', 'watch', 'diff_compare', 'backup'"
        ),
        remote_host: str = Field(default="", description="Remote host."),
        username: str = Field(default="", description="SSH username."),
        password_ref: str = Field(
            default="", description="Runtime secret reference for the SSH password."
        ),
        identity_file: str = Field(default="", description="SSH identity file path."),
        operation: str = Field(
            default="",
            description="Operation type: copy, move, delete, list, chmod, chown (recursive_ops).",
        ),
        source: str = Field(default="", description="Source path (recursive_ops)."),
        destination: str = Field(
            default="", description="Destination path (recursive_ops/copy/move)."
        ),
        mode: str = Field(
            default="755", description="Permission mode (recursive_ops/chmod)."
        ),
        owner: str = Field(default="", description="Owner (recursive_ops/chown)."),
        group: str = Field(default="", description="Group (recursive_ops/chown)."),
        search_paths: list[str] = Field(
            default=[], description="Directories to search (content_search)."
        ),
        pattern: str = Field(
            default="", description="Search pattern (content_search)."
        ),
        case_sensitive: bool = Field(
            default=False, description="Case-sensitive (content_search)."
        ),
        recursive: bool = Field(
            default=True, description="Recursive search (content_search)."
        ),
        max_results: int = Field(
            default=1000, description="Max results (content_search)."
        ),
        watch_paths: list[str] = Field(
            default=[], description="Paths to monitor (watch)."
        ),
        duration: int = Field(default=60, description="Monitor duration secs (watch)."),
        file_path: str = Field(
            default="", description="File path to compare (diff_compare)."
        ),
        host1: str = Field(default="", description="First host (diff_compare)."),
        host2: str = Field(default="", description="Second host (diff_compare)."),
        backup_paths: list[str] = Field(
            default=[], description="Paths to backup (backup)."
        ),
        backup_dest: str = Field(
            default="", description="Backup destination (backup)."
        ),
        compression: bool = Field(
            default=True, description="Enable compression (backup)."
        ),
        incremental: bool = Field(
            default=False, description="Incremental backup (backup)."
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """Advanced file operations on remote hosts."""
        resolved = resolve_action(
            action,
            ["recursive_ops", "content_search", "watch", "diff_compare", "backup"],
            service="tunnel-manager",
        )
        if isinstance(resolved, dict):
            return resolved
        action = resolved
        try:
            password = resolve_secret_ref(password_ref)
        except ValueError:
            return ResponseBuilder.build(
                400,
                "Invalid SSH credential configuration",
                {"credential_ref_configured": bool(password_ref)},
                errors=["A supported runtime secret reference is required"],
            )
        for named in {remote_host, host1, host2} - {""}:
            try:
                resolve_target(named, user=username)
            except (UnknownHostAlias, PermissionError) as exc:
                logger.warning("tm_files %s refused for %s: %s", action, named, exc)
                return target_refusal(exc, {"host": named, "action": action})
        handler = _TM_FILES_ACTIONS.get(action)
        if handler is None:
            return ResponseBuilder.build(
                400,
                f"Unknown action: {action}",
                {"action": action},
                errors=[
                    "Valid: recursive_ops, content_search, watch, diff_compare, backup"
                ],
            )
        return await handler(
            action,
            {
                "remote_host": remote_host,
                "username": username,
                "password": password,
                "identity_file": identity_file,
            },
            {
                "operation": operation,
                "source": source,
                "destination": destination,
                "mode": mode,
                "owner": owner,
                "group": group,
                "search_paths": search_paths,
                "pattern": pattern,
                "case_sensitive": case_sensitive,
                "recursive": recursive,
                "max_results": max_results,
                "watch_paths": watch_paths,
                "duration": duration,
                "file_path": file_path,
                "host1": host1,
                "host2": host2,
                "backup_paths": backup_paths,
                "backup_dest": backup_dest,
                "compression": compression,
                "incremental": incremental,
            },
            ctx,
        )

    @mcp.tool(
        name="tm_file_recursive_ops",
        description="Recursive ops (tm_files). Advanced file operations on remote hosts.",
        tags={"advanced_file_operations", "granular", "gated", "split-action", "files"},
        annotations={
            "title": "Recursive Ops",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    @confirmed_destructive
    async def tm_file_recursive_ops(
        remote_host: str = Field(default="", description="Remote host."),
        username: str = Field(default="", description="SSH username."),
        password_ref: str = Field(
            default="", description="Runtime secret reference for the SSH password."
        ),
        identity_file: str = Field(default="", description="SSH identity file path."),
        operation: str = Field(
            default="",
            description="Operation type: copy, move, delete, list, chmod, chown (recursive_ops).",
        ),
        source: str = Field(default="", description="Source path (recursive_ops)."),
        destination: str = Field(
            default="", description="Destination path (recursive_ops/copy/move)."
        ),
        mode: str = Field(
            default="755", description="Permission mode (recursive_ops/chmod)."
        ),
        owner: str = Field(default="", description="Owner (recursive_ops/chown)."),
        group: str = Field(default="", description="Group (recursive_ops/chown)."),
        search_paths: list[str] = Field(
            default=[], description="Directories to search (content_search)."
        ),
        pattern: str = Field(
            default="", description="Search pattern (content_search)."
        ),
        case_sensitive: bool = Field(
            default=False, description="Case-sensitive (content_search)."
        ),
        recursive: bool = Field(
            default=True, description="Recursive search (content_search)."
        ),
        max_results: int = Field(
            default=1000, description="Max results (content_search)."
        ),
        watch_paths: list[str] = Field(
            default=[], description="Paths to monitor (watch)."
        ),
        duration: int = Field(default=60, description="Monitor duration secs (watch)."),
        file_path: str = Field(
            default="", description="File path to compare (diff_compare)."
        ),
        host1: str = Field(default="", description="First host (diff_compare)."),
        host2: str = Field(default="", description="Second host (diff_compare)."),
        backup_paths: list[str] = Field(
            default=[], description="Paths to backup (backup)."
        ),
        backup_dest: str = Field(
            default="", description="Backup destination (backup)."
        ),
        compression: bool = Field(
            default=True, description="Enable compression (backup)."
        ),
        incremental: bool = Field(
            default=False, description="Incremental backup (backup)."
        ),
        confirm: bool = Field(
            default=False,
            description="Confirm this destructive call without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """Recursive ops (one operation of tm_files)."""
        return await call_routed(
            _tm_files_routed,
            "recursive_ops",
            {
                "remote_host": remote_host,
                "username": username,
                "password_ref": password_ref,
                "identity_file": identity_file,
                "operation": operation,
                "source": source,
                "destination": destination,
                "mode": mode,
                "owner": owner,
                "group": group,
                "search_paths": search_paths,
                "pattern": pattern,
                "case_sensitive": case_sensitive,
                "recursive": recursive,
                "max_results": max_results,
                "watch_paths": watch_paths,
                "duration": duration,
                "file_path": file_path,
                "host1": host1,
                "host2": host2,
                "backup_paths": backup_paths,
                "backup_dest": backup_dest,
                "compression": compression,
                "incremental": incremental,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_file_content_search",
        description="Content search (tm_files). Advanced file operations on remote hosts.",
        tags={"advanced_file_operations", "granular", "gated", "split-action", "files"},
        annotations={
            "title": "Content Search",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def tm_file_content_search(
        remote_host: str = Field(default="", description="Remote host."),
        username: str = Field(default="", description="SSH username."),
        password_ref: str = Field(
            default="", description="Runtime secret reference for the SSH password."
        ),
        identity_file: str = Field(default="", description="SSH identity file path."),
        operation: str = Field(
            default="",
            description="Operation type: copy, move, delete, list, chmod, chown (recursive_ops).",
        ),
        source: str = Field(default="", description="Source path (recursive_ops)."),
        destination: str = Field(
            default="", description="Destination path (recursive_ops/copy/move)."
        ),
        mode: str = Field(
            default="755", description="Permission mode (recursive_ops/chmod)."
        ),
        owner: str = Field(default="", description="Owner (recursive_ops/chown)."),
        group: str = Field(default="", description="Group (recursive_ops/chown)."),
        search_paths: list[str] = Field(
            default=[], description="Directories to search (content_search)."
        ),
        pattern: str = Field(
            default="", description="Search pattern (content_search)."
        ),
        case_sensitive: bool = Field(
            default=False, description="Case-sensitive (content_search)."
        ),
        recursive: bool = Field(
            default=True, description="Recursive search (content_search)."
        ),
        max_results: int = Field(
            default=1000, description="Max results (content_search)."
        ),
        watch_paths: list[str] = Field(
            default=[], description="Paths to monitor (watch)."
        ),
        duration: int = Field(default=60, description="Monitor duration secs (watch)."),
        file_path: str = Field(
            default="", description="File path to compare (diff_compare)."
        ),
        host1: str = Field(default="", description="First host (diff_compare)."),
        host2: str = Field(default="", description="Second host (diff_compare)."),
        backup_paths: list[str] = Field(
            default=[], description="Paths to backup (backup)."
        ),
        backup_dest: str = Field(
            default="", description="Backup destination (backup)."
        ),
        compression: bool = Field(
            default=True, description="Enable compression (backup)."
        ),
        incremental: bool = Field(
            default=False, description="Incremental backup (backup)."
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """Content search (one operation of tm_files)."""
        return await call_routed(
            _tm_files_routed,
            "content_search",
            {
                "remote_host": remote_host,
                "username": username,
                "password_ref": password_ref,
                "identity_file": identity_file,
                "operation": operation,
                "source": source,
                "destination": destination,
                "mode": mode,
                "owner": owner,
                "group": group,
                "search_paths": search_paths,
                "pattern": pattern,
                "case_sensitive": case_sensitive,
                "recursive": recursive,
                "max_results": max_results,
                "watch_paths": watch_paths,
                "duration": duration,
                "file_path": file_path,
                "host1": host1,
                "host2": host2,
                "backup_paths": backup_paths,
                "backup_dest": backup_dest,
                "compression": compression,
                "incremental": incremental,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_file_watch",
        description="Watch (tm_files). Advanced file operations on remote hosts.",
        tags={"advanced_file_operations", "granular", "gated", "split-action", "files"},
        annotations={
            "title": "Watch",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    async def tm_file_watch(
        remote_host: str = Field(default="", description="Remote host."),
        username: str = Field(default="", description="SSH username."),
        password_ref: str = Field(
            default="", description="Runtime secret reference for the SSH password."
        ),
        identity_file: str = Field(default="", description="SSH identity file path."),
        operation: str = Field(
            default="",
            description="Operation type: copy, move, delete, list, chmod, chown (recursive_ops).",
        ),
        source: str = Field(default="", description="Source path (recursive_ops)."),
        destination: str = Field(
            default="", description="Destination path (recursive_ops/copy/move)."
        ),
        mode: str = Field(
            default="755", description="Permission mode (recursive_ops/chmod)."
        ),
        owner: str = Field(default="", description="Owner (recursive_ops/chown)."),
        group: str = Field(default="", description="Group (recursive_ops/chown)."),
        search_paths: list[str] = Field(
            default=[], description="Directories to search (content_search)."
        ),
        pattern: str = Field(
            default="", description="Search pattern (content_search)."
        ),
        case_sensitive: bool = Field(
            default=False, description="Case-sensitive (content_search)."
        ),
        recursive: bool = Field(
            default=True, description="Recursive search (content_search)."
        ),
        max_results: int = Field(
            default=1000, description="Max results (content_search)."
        ),
        watch_paths: list[str] = Field(
            default=[], description="Paths to monitor (watch)."
        ),
        duration: int = Field(default=60, description="Monitor duration secs (watch)."),
        file_path: str = Field(
            default="", description="File path to compare (diff_compare)."
        ),
        host1: str = Field(default="", description="First host (diff_compare)."),
        host2: str = Field(default="", description="Second host (diff_compare)."),
        backup_paths: list[str] = Field(
            default=[], description="Paths to backup (backup)."
        ),
        backup_dest: str = Field(
            default="", description="Backup destination (backup)."
        ),
        compression: bool = Field(
            default=True, description="Enable compression (backup)."
        ),
        incremental: bool = Field(
            default=False, description="Incremental backup (backup)."
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """Watch (one operation of tm_files)."""
        return await call_routed(
            _tm_files_routed,
            "watch",
            {
                "remote_host": remote_host,
                "username": username,
                "password_ref": password_ref,
                "identity_file": identity_file,
                "operation": operation,
                "source": source,
                "destination": destination,
                "mode": mode,
                "owner": owner,
                "group": group,
                "search_paths": search_paths,
                "pattern": pattern,
                "case_sensitive": case_sensitive,
                "recursive": recursive,
                "max_results": max_results,
                "watch_paths": watch_paths,
                "duration": duration,
                "file_path": file_path,
                "host1": host1,
                "host2": host2,
                "backup_paths": backup_paths,
                "backup_dest": backup_dest,
                "compression": compression,
                "incremental": incremental,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_file_diff_compare",
        description="Diff compare (tm_files). Advanced file operations on remote hosts.",
        tags={"advanced_file_operations", "granular", "gated", "split-action", "files"},
        annotations={
            "title": "Diff Compare",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def tm_file_diff_compare(
        remote_host: str = Field(default="", description="Remote host."),
        username: str = Field(default="", description="SSH username."),
        password_ref: str = Field(
            default="", description="Runtime secret reference for the SSH password."
        ),
        identity_file: str = Field(default="", description="SSH identity file path."),
        operation: str = Field(
            default="",
            description="Operation type: copy, move, delete, list, chmod, chown (recursive_ops).",
        ),
        source: str = Field(default="", description="Source path (recursive_ops)."),
        destination: str = Field(
            default="", description="Destination path (recursive_ops/copy/move)."
        ),
        mode: str = Field(
            default="755", description="Permission mode (recursive_ops/chmod)."
        ),
        owner: str = Field(default="", description="Owner (recursive_ops/chown)."),
        group: str = Field(default="", description="Group (recursive_ops/chown)."),
        search_paths: list[str] = Field(
            default=[], description="Directories to search (content_search)."
        ),
        pattern: str = Field(
            default="", description="Search pattern (content_search)."
        ),
        case_sensitive: bool = Field(
            default=False, description="Case-sensitive (content_search)."
        ),
        recursive: bool = Field(
            default=True, description="Recursive search (content_search)."
        ),
        max_results: int = Field(
            default=1000, description="Max results (content_search)."
        ),
        watch_paths: list[str] = Field(
            default=[], description="Paths to monitor (watch)."
        ),
        duration: int = Field(default=60, description="Monitor duration secs (watch)."),
        file_path: str = Field(
            default="", description="File path to compare (diff_compare)."
        ),
        host1: str = Field(default="", description="First host (diff_compare)."),
        host2: str = Field(default="", description="Second host (diff_compare)."),
        backup_paths: list[str] = Field(
            default=[], description="Paths to backup (backup)."
        ),
        backup_dest: str = Field(
            default="", description="Backup destination (backup)."
        ),
        compression: bool = Field(
            default=True, description="Enable compression (backup)."
        ),
        incremental: bool = Field(
            default=False, description="Incremental backup (backup)."
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """Diff compare (one operation of tm_files)."""
        return await call_routed(
            _tm_files_routed,
            "diff_compare",
            {
                "remote_host": remote_host,
                "username": username,
                "password_ref": password_ref,
                "identity_file": identity_file,
                "operation": operation,
                "source": source,
                "destination": destination,
                "mode": mode,
                "owner": owner,
                "group": group,
                "search_paths": search_paths,
                "pattern": pattern,
                "case_sensitive": case_sensitive,
                "recursive": recursive,
                "max_results": max_results,
                "watch_paths": watch_paths,
                "duration": duration,
                "file_path": file_path,
                "host1": host1,
                "host2": host2,
                "backup_paths": backup_paths,
                "backup_dest": backup_dest,
                "compression": compression,
                "incremental": incremental,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_file_backup",
        description="Backup (tm_files). Advanced file operations on remote hosts.",
        tags={"advanced_file_operations", "granular", "gated", "split-action", "files"},
        annotations={
            "title": "Backup",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    @confirmed_destructive
    async def tm_file_backup(
        remote_host: str = Field(default="", description="Remote host."),
        username: str = Field(default="", description="SSH username."),
        password_ref: str = Field(
            default="", description="Runtime secret reference for the SSH password."
        ),
        identity_file: str = Field(default="", description="SSH identity file path."),
        operation: str = Field(
            default="",
            description="Operation type: copy, move, delete, list, chmod, chown (recursive_ops).",
        ),
        source: str = Field(default="", description="Source path (recursive_ops)."),
        destination: str = Field(
            default="", description="Destination path (recursive_ops/copy/move)."
        ),
        mode: str = Field(
            default="755", description="Permission mode (recursive_ops/chmod)."
        ),
        owner: str = Field(default="", description="Owner (recursive_ops/chown)."),
        group: str = Field(default="", description="Group (recursive_ops/chown)."),
        search_paths: list[str] = Field(
            default=[], description="Directories to search (content_search)."
        ),
        pattern: str = Field(
            default="", description="Search pattern (content_search)."
        ),
        case_sensitive: bool = Field(
            default=False, description="Case-sensitive (content_search)."
        ),
        recursive: bool = Field(
            default=True, description="Recursive search (content_search)."
        ),
        max_results: int = Field(
            default=1000, description="Max results (content_search)."
        ),
        watch_paths: list[str] = Field(
            default=[], description="Paths to monitor (watch)."
        ),
        duration: int = Field(default=60, description="Monitor duration secs (watch)."),
        file_path: str = Field(
            default="", description="File path to compare (diff_compare)."
        ),
        host1: str = Field(default="", description="First host (diff_compare)."),
        host2: str = Field(default="", description="Second host (diff_compare)."),
        backup_paths: list[str] = Field(
            default=[], description="Paths to backup (backup)."
        ),
        backup_dest: str = Field(
            default="", description="Backup destination (backup)."
        ),
        compression: bool = Field(
            default=True, description="Enable compression (backup)."
        ),
        incremental: bool = Field(
            default=False, description="Incremental backup (backup)."
        ),
        confirm: bool = Field(
            default=False,
            description="Confirm this destructive call without elicitation.",
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """Backup (one operation of tm_files)."""
        return await call_routed(
            _tm_files_routed,
            "backup",
            {
                "remote_host": remote_host,
                "username": username,
                "password_ref": password_ref,
                "identity_file": identity_file,
                "operation": operation,
                "source": source,
                "destination": destination,
                "mode": mode,
                "owner": owner,
                "group": group,
                "search_paths": search_paths,
                "pattern": pattern,
                "case_sensitive": case_sensitive,
                "recursive": recursive,
                "max_results": max_results,
                "watch_paths": watch_paths,
                "duration": duration,
                "file_path": file_path,
                "host1": host1,
                "host2": host2,
                "backup_paths": backup_paths,
                "backup_dest": backup_dest,
                "compression": compression,
                "incremental": incremental,
                "ctx": ctx,
            },
        )


async def _tm_security_audit(
    auditor, remote_host: str, scope: list, standard: str, scan_type: str
) -> dict:
    """``tm_security`` ``security_audit``."""
    result = await run_blocking(auditor.security_audit, scope if scope else None)
    return ResponseBuilder.build(
        200 if result["success"] else 500,
        f"Security audit completed with score: {result['score']}/100",
        {"host": remote_host, "audit_result": result},
        error=result.get("error", ""),
        errors=result.get("audit_errors", []),
    )


async def _tm_security_compliance_check(
    auditor, remote_host: str, scope: list, standard: str, scan_type: str
) -> dict:
    """``tm_security`` ``compliance_check``."""
    result = await run_blocking(auditor.compliance_check, standard)
    return ResponseBuilder.build(
        200 if result["success"] else 500,
        "Compliance check completed: "
        f"{result.get('details', {}).get('compliance_percentage', 0):.1f}% compliant",
        {
            "host": remote_host,
            "standard": standard,
            "compliance_result": result,
        },
        error=result.get("error", ""),
        errors=result.get("check_errors", []),
    )


async def _tm_security_vulnerability_scan(
    auditor, remote_host: str, scope: list, standard: str, scan_type: str
) -> dict:
    """``tm_security`` ``vulnerability_scan``."""
    result = await run_blocking(auditor.vulnerability_scan, scan_type)
    return ResponseBuilder.build(
        200 if result["success"] else 500,
        f"Vulnerability scan completed: {len(result['vulnerabilities'])} vulnerabilities found",
        {
            "host": remote_host,
            "scan_type": scan_type,
            "scan_result": result,
        },
        error=result.get("error", ""),
        errors=result.get("scan_errors", []),
    )


async def _tm_security_access_control_audit(
    auditor, remote_host: str, scope: list, standard: str, scan_type: str
) -> dict:
    """``tm_security`` ``access_control_audit``."""
    result = await run_blocking(auditor.access_control_audit)
    return ResponseBuilder.build(
        200 if result["success"] else 500,
        f"Access control audit completed: {result['users_audited']} users audited",
        {"host": remote_host, "audit_result": result},
        error=result.get("error", ""),
        errors=result.get("audit_errors", []),
    )


_TM_SECURITY_ACTIONS = {
    "security_audit": _tm_security_audit,
    "compliance_check": _tm_security_compliance_check,
    "vulnerability_scan": _tm_security_vulnerability_scan,
    "access_control_audit": _tm_security_access_control_audit,
}


async def _tm_security_dispatch(
    action: str, auditor, remote_host: str, scope: list, standard: str, scan_type: str
) -> dict:
    """Route one ``tm_security`` action onto an already-built SecurityAuditor."""
    handler = _TM_SECURITY_ACTIONS.get(action)
    if handler is None:
        return ResponseBuilder.build(
            400,
            f"Unknown action: {action}",
            {"action": action},
            errors=[
                "Valid: security_audit, compliance_check, vulnerability_scan, access_control_audit"
            ],
        )
    return await handler(auditor, remote_host, scope, standard, scan_type)


def register_security_tools(mcp: FastMCP):
    """Register security scanning and compliance tool."""

    async def _tm_security_routed(
        action: str = Field(
            description="Action: 'security_audit', 'compliance_check', 'vulnerability_scan', 'access_control_audit'"
        ),
        remote_host: str = Field(description="Remote host to audit."),
        username: str = Field(default="", description="SSH username."),
        password_ref: str = Field(
            default="", description="Runtime secret reference for the SSH password."
        ),
        identity_file: str = Field(default="", description="SSH identity file path."),
        scope: list[str] = Field(
            default=[], description="Security areas to audit (security_audit)."
        ),
        standard: str = Field(
            default="cis_benchmark",
            description="Compliance standard: cis_benchmark, pci_dss, hipaa (compliance_check).",
        ),
        scan_type: str = Field(
            default="basic",
            description="Scan type: basic, package, config (vulnerability_scan).",
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """Security scanning and compliance."""
        resolved = resolve_action(
            action,
            [
                "security_audit",
                "compliance_check",
                "vulnerability_scan",
                "access_control_audit",
            ],
            service="tunnel-manager",
        )
        if isinstance(resolved, dict):
            return resolved
        action = resolved
        try:
            password = resolve_secret_ref(password_ref)
            tunnel = open_tunnel(
                resolve_target(
                    remote_host,
                    user=username,
                    password=password,
                    identity_file=identity_file,
                )
            )
            auditor = SecurityAuditor(tunnel)

            return await _tm_security_dispatch(
                action, auditor, remote_host, scope, standard, scan_type
            )
        except Exception as e:
            refusal = target_refusal(e, {"host": remote_host, "action": action})
            if refusal is not None:
                logger.warning("refused for %s: %s", remote_host, e)
                return refusal
            await ctx_log(
                ctx, "Security audit fail ({action})", logger=logger, level="error"
            )
            return ResponseBuilder.build(
                500,
                f"Security audit fail ({action})",
                {"host": remote_host},
                describe_error(e),
            )

    @mcp.tool(
        name="tm_security_security_audit",
        description="Security audit (tm_security). Security scanning and compliance.",
        tags={"security_auditing", "granular", "gated", "split-action", "security"},
        annotations={
            "title": "Security Audit",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def tm_security_security_audit(
        remote_host: str = Field(description="Remote host to audit."),
        username: str = Field(default="", description="SSH username."),
        password_ref: str = Field(
            default="", description="Runtime secret reference for the SSH password."
        ),
        identity_file: str = Field(default="", description="SSH identity file path."),
        scope: list[str] = Field(
            default=[], description="Security areas to audit (security_audit)."
        ),
        standard: str = Field(
            default="cis_benchmark",
            description="Compliance standard: cis_benchmark, pci_dss, hipaa (compliance_check).",
        ),
        scan_type: str = Field(
            default="basic",
            description="Scan type: basic, package, config (vulnerability_scan).",
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """Security audit (one operation of tm_security)."""
        return await call_routed(
            _tm_security_routed,
            "security_audit",
            {
                "remote_host": remote_host,
                "username": username,
                "password_ref": password_ref,
                "identity_file": identity_file,
                "scope": scope,
                "standard": standard,
                "scan_type": scan_type,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_security_compliance_check",
        description="Compliance check (tm_security). Security scanning and compliance.",
        tags={"security_auditing", "granular", "gated", "split-action", "security"},
        annotations={
            "title": "Compliance Check",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def tm_security_compliance_check(
        remote_host: str = Field(description="Remote host to audit."),
        username: str = Field(default="", description="SSH username."),
        password_ref: str = Field(
            default="", description="Runtime secret reference for the SSH password."
        ),
        identity_file: str = Field(default="", description="SSH identity file path."),
        scope: list[str] = Field(
            default=[], description="Security areas to audit (security_audit)."
        ),
        standard: str = Field(
            default="cis_benchmark",
            description="Compliance standard: cis_benchmark, pci_dss, hipaa (compliance_check).",
        ),
        scan_type: str = Field(
            default="basic",
            description="Scan type: basic, package, config (vulnerability_scan).",
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """Compliance check (one operation of tm_security)."""
        return await call_routed(
            _tm_security_routed,
            "compliance_check",
            {
                "remote_host": remote_host,
                "username": username,
                "password_ref": password_ref,
                "identity_file": identity_file,
                "scope": scope,
                "standard": standard,
                "scan_type": scan_type,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_security_vulnerability_scan",
        description="Vulnerability scan (tm_security). Security scanning and compliance.",
        tags={"security_auditing", "granular", "gated", "split-action", "security"},
        annotations={
            "title": "Vulnerability Scan",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def tm_security_vulnerability_scan(
        remote_host: str = Field(description="Remote host to audit."),
        username: str = Field(default="", description="SSH username."),
        password_ref: str = Field(
            default="", description="Runtime secret reference for the SSH password."
        ),
        identity_file: str = Field(default="", description="SSH identity file path."),
        scope: list[str] = Field(
            default=[], description="Security areas to audit (security_audit)."
        ),
        standard: str = Field(
            default="cis_benchmark",
            description="Compliance standard: cis_benchmark, pci_dss, hipaa (compliance_check).",
        ),
        scan_type: str = Field(
            default="basic",
            description="Scan type: basic, package, config (vulnerability_scan).",
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """Vulnerability scan (one operation of tm_security)."""
        return await call_routed(
            _tm_security_routed,
            "vulnerability_scan",
            {
                "remote_host": remote_host,
                "username": username,
                "password_ref": password_ref,
                "identity_file": identity_file,
                "scope": scope,
                "standard": standard,
                "scan_type": scan_type,
                "ctx": ctx,
            },
        )

    @mcp.tool(
        name="tm_security_access_control_audit",
        description="Access control audit (tm_security). Security scanning and compliance.",
        tags={"security_auditing", "granular", "gated", "split-action", "security"},
        annotations={
            "title": "Access Control Audit",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def tm_security_access_control_audit(
        remote_host: str = Field(description="Remote host to audit."),
        username: str = Field(default="", description="SSH username."),
        password_ref: str = Field(
            default="", description="Runtime secret reference for the SSH password."
        ),
        identity_file: str = Field(default="", description="SSH identity file path."),
        scope: list[str] = Field(
            default=[], description="Security areas to audit (security_audit)."
        ),
        standard: str = Field(
            default="cis_benchmark",
            description="Compliance standard: cis_benchmark, pci_dss, hipaa (compliance_check).",
        ),
        scan_type: str = Field(
            default="basic",
            description="Scan type: basic, package, config (vulnerability_scan).",
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """Access control audit (one operation of tm_security)."""
        return await call_routed(
            _tm_security_routed,
            "access_control_audit",
            {
                "remote_host": remote_host,
                "username": username,
                "password_ref": password_ref,
                "identity_file": identity_file,
                "scope": scope,
                "standard": standard,
                "scan_type": scan_type,
                "ctx": ctx,
            },
        )


def register_method_declarations(mcp: FastMCP):
    """Declare the served functions of the destructive host-inventory methods."""
    declare_served_methods(mcp, HostManager, prefix="tunnel_manager")


def register_ingest_tools(mcp: FastMCP):
    """Register the Wire-First native KG ingestion tool."""

    @mcp.tool(
        annotations={
            "title": "Ingest Hosts to Knowledge Graph",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
        },
        tags={"kg_ingest"},
    )
    async def tunnel_ingest_hosts(
        group: str = Field(
            default="all",
            description="HostGroup name to attach the ingested hosts to.",
        ),
        ctx: Context = Field(description="MCP context.", default=None),
    ) -> dict:
        """List the managed SSH inventory and push it into the medulla KG.

        Maps each alias → a typed ``:Host`` node (+ ``:HostGroup`` / ``:SshKey`` and
        their ``:inGroup`` / ``:usesKey`` links). Best-effort: no-ops cleanly when no
        KG engine is reachable.
        """
        from tunnel_manager.kg_ingest import ingest_hosts

        hosts = await run_blocking(host_manager.list_hosts)
        result = await ingest_hosts(hosts, group=group or "all")
        if result is None:
            return {
                "status": "skipped",
                "message": "No KG engine reachable (or empty inventory).",
                "hosts": len(hosts),
            }
        return {"status": "success", "hosts": len(hosts), **result}
