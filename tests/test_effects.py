"""Every served tool declares its effect (CONN-TUNNEL-MANAGER-SDK-R005.4).

The two tables name all served tools. A tool in neither fails the
enumeration, so a new tool cannot ship unclassified.
"""

from __future__ import annotations

from typing import Any

import pytest
from fastmcp import Client
from mcp.shared.exceptions import MCPError
from scion_sdk.connector import build_server
from scion_sdk.mcp.call_context import APPROVAL_META_KEY
from scion_sdk.mcp.destructive import is_declared_destructive
from scion_sdk.mcp.tool_surface import registered_tools

from tunnel_manager import mcp_server

pytestmark = pytest.mark.spec("CONN-TUNNEL-MANAGER-SDK-R005.4")

APPROVED = {APPROVAL_META_KEY: "approval-under-test"}

#: Methods of the host inventory that change it; the SDK builds their tools.
INVENTORY_WRITES = frozenset(
    {
        "tunnel_manager_add_host",
        "tunnel_manager_remove_host",
        "tunnel_manager_save_inventory",
        "tunnel_manager_update_host_identity",
    }
)

#: Hand-written tools that run a command, write a file, or change a key, a host
#: or an operation record.
DESTRUCTIVE_TOOLS = frozenset(
    {
        "tm_file_backup",
        "tm_file_recursive_ops",
        "tm_inventory_configure_key_auth",
        "tm_inventory_copy_ssh_config",
        "tm_inventory_mesh_bootstrap",
        "tm_inventory_receive_file",
        "tm_inventory_rotate_key",
        "tm_inventory_run_command",
        "tm_inventory_send_file",
        "tm_operation_cancel",
        "tm_operation_start",
        "tm_pin_host_key",
        "tm_remote_copy_ssh_config",
        "tm_remote_receive_file",
        "tm_remote_remove_host_key",
        "tm_remote_rotate_key",
        "tm_remote_run_command",
        "tm_remote_send_file",
        "tm_remote_setup_passwordless",
    }
)

READ_TOOLS = frozenset(
    {
        "tm_file_content_search",
        "tm_file_diff_compare",
        "tm_file_watch",
        "tm_operation_get_metrics",
        "tm_operation_get_progress",
        "tm_operation_list_sessions",
        "tm_remote_check_ssh",
        "tm_remote_test_key_auth",
        "tm_security_access_control_audit",
        "tm_security_compliance_check",
        "tm_security_security_audit",
        "tm_security_vulnerability_scan",
        "tm_system_analyze_logs",
        "tm_system_discover_services",
        "tm_system_get_hardware",
        "tm_system_get_info",
        "tm_system_network_topology",
        "tunnel_ingest_hosts",
        "tunnel_manager_get_host",
        "tunnel_manager_list_hosts",
        "tunnel_manager_load_inventory",
    }
)


@pytest.fixture
def server():
    _args, mcp = build_server("tunnel_manager", command_args=[])
    return mcp


@pytest.fixture
def ran(monkeypatch) -> list[str]:
    """Record what a hand-written tool would have run, and run nothing."""
    calls: list[str] = []

    async def routed(fn: Any, action: str, given: dict[str, Any]) -> dict:
        calls.append(action)
        return {"status": "ran"}

    def pin(alias: str) -> dict:
        calls.append("pin_host_key")
        return {"status": "ran"}

    monkeypatch.setattr(mcp_server, "call_routed", routed)
    monkeypatch.setattr(mcp_server, "_pin_host_key", pin)
    monkeypatch.delenv("SCION_ALLOW_DESTRUCTIVE", raising=False)
    return calls


def test_every_served_tool_has_its_declared_effect(server):
    served = registered_tools(server)
    destructive = DESTRUCTIVE_TOOLS | INVENTORY_WRITES

    assert not destructive & READ_TOOLS
    assert set(served) == destructive | READ_TOOLS
    for name, tool in served.items():
        changes = name in destructive
        assert is_declared_destructive(tool.fn) is changes, name
        assert tool.annotations.destructive_hint is changes, name
        assert tool.annotations.read_only_hint is not changes, name


@pytest.mark.parametrize("name", sorted(DESTRUCTIVE_TOOLS))
async def test_a_destructive_tool_runs_nothing_until_confirmed(server, ran, name):
    arguments = {"alias": "host"} if name == "tm_pin_host_key" else {}
    async with Client(server) as client:
        with pytest.raises(MCPError, match="approval_required"):
            await client.call_tool(name, {**arguments, "confirm": True})
        refused = await client.call_tool(name, arguments, meta=APPROVED)
        assert refused.structured_content["cancelled"] is True
        assert refused.structured_content["status"] == "cancelled"
        assert "confirm=true" in refused.structured_content["message"]
        assert ran == []

        await client.call_tool(name, {**arguments, "confirm": True}, meta=APPROVED)
    assert len(ran) == 1


async def test_a_preview_of_a_command_needs_no_confirmation(server, ran):
    async with Client(server) as client:
        await client.call_tool(
            "tm_inventory_run_command",
            {"cmd": "uptime", "preview": True},
            meta=APPROVED,
        )
    assert ran == ["run_command"]


@pytest.mark.parametrize(
    "name",
    sorted(
        name
        for name in DESTRUCTIVE_TOOLS
        if name.startswith("tm_inventory_") and name != "tm_inventory_run_command"
    ),
)
async def test_an_ignored_preview_does_not_skip_the_confirmation(server, ran, name):
    async with Client(server) as client:
        refused = await client.call_tool(name, {"preview": True}, meta=APPROVED)
    assert refused.structured_content["cancelled"] is True
    assert ran == []
