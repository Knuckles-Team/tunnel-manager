"""CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R008: every tool is served once, in the tm_<group>_<action> scheme."""

from __future__ import annotations

import json
from pathlib import Path

import anyio
import pytest
from fastmcp import Client
from scion_sdk.connector._serve import build_server

pytestmark = pytest.mark.spec("CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R008")

FIRST_GENERATION = (
    "tunnel_manager_add_host",
    "tunnel_manager_get_host",
    "tunnel_manager_list_hosts",
    "tunnel_manager_load_inventory",
    "tunnel_manager_remove_host",
    "tunnel_manager_save_inventory",
    "tunnel_manager_update_host_identity",
    "tunnel_ingest_hosts",
    "tm_pin_host_key",
)
SURVIVORS = (
    "tm_hosts_add_host",
    "tm_hosts_get_host",
    "tm_hosts_list_hosts",
    "tm_hosts_load_inventory",
    "tm_hosts_remove_host",
    "tm_hosts_save_inventory",
    "tm_hosts_update_host_identity",
    "tm_hosts_ingest_hosts",
    "tm_hosts_pin_host_key",
)
PACKAGE = Path(__file__).resolve().parents[1] / "tunnel_manager"


def _served() -> set[str]:
    async def listed() -> set[str]:
        _, mcp = build_server("tunnel_manager", command_args=["--transport", "stdio"])
        async with Client(mcp) as client:
            return {tool.name for tool in await client.list_tools()}

    return anyio.run(listed)


def test_every_served_tool_is_in_the_tm_scheme() -> None:
    served = _served()
    assert sorted(name for name in served if not name.startswith("tm_")) == []
    assert not served & set(FIRST_GENERATION)
    assert set(SURVIVORS) <= served


def test_no_prompt_or_contract_names_a_first_generation_tool() -> None:
    text = (PACKAGE / "connector_contracts.py").read_text(encoding="utf-8")
    for prompt in sorted((PACKAGE / "prompts").glob("*.json")):
        text += json.dumps(json.loads(prompt.read_text(encoding="utf-8")))
    assert [name for name in FIRST_GENERATION if f'"{name}"' in text] == []


#: Every tool the previous PyPI release served.
PREVIOUS_RELEASE_TOOLS = (
    "tm_file_backup",
    "tm_file_content_search",
    "tm_file_diff_compare",
    "tm_file_recursive_ops",
    "tm_file_watch",
    "tm_inventory_configure_key_auth",
    "tm_inventory_copy_ssh_config",
    "tm_inventory_mesh_bootstrap",
    "tm_inventory_receive_file",
    "tm_inventory_rotate_key",
    "tm_inventory_run_command",
    "tm_inventory_send_file",
    "tm_operation_cancel",
    "tm_operation_get_metrics",
    "tm_operation_get_progress",
    "tm_operation_list_sessions",
    "tm_operation_start",
    "tm_remote_check_ssh",
    "tm_remote_copy_ssh_config",
    "tm_remote_receive_file",
    "tm_remote_remove_host_key",
    "tm_remote_rotate_key",
    "tm_remote_run_command",
    "tm_remote_send_file",
    "tm_remote_setup_passwordless",
    "tm_remote_test_key_auth",
    "tm_security_access_control_audit",
    "tm_security_compliance_check",
    "tm_security_security_audit",
    "tm_security_vulnerability_scan",
    "tm_system_analyze_logs",
    "tm_system_discover_services",
    "tm_system_get_info",
    "tm_system_network_topology",
    "tunnel_ingest_hosts",
    "tunnel_manager_add_host",
    "tunnel_manager_get_host",
    "tunnel_manager_list_hosts",
    "tunnel_manager_load_inventory",
    "tunnel_manager_remove_host",
    "tunnel_manager_save_inventory",
)
#: The previous-release tools this release no longer serves, and the served tool that replaces each
#: (None: removed with no successor).
RETIRED_TOOLS = {
    "tunnel_manager_add_host": "tm_hosts_add_host",
    "tunnel_manager_get_host": "tm_hosts_get_host",
    "tunnel_manager_list_hosts": "tm_hosts_list_hosts",
    "tunnel_manager_load_inventory": "tm_hosts_load_inventory",
    "tunnel_manager_remove_host": "tm_hosts_remove_host",
    "tunnel_manager_save_inventory": "tm_hosts_save_inventory",
    "tunnel_ingest_hosts": "tm_hosts_ingest_hosts",
}


def test_retired_tool_names_point_to_their_successors() -> None:
    """Each lost name is declared retired, no longer served, and its successor is served."""
    from scion_sdk.connector_builder.check_tool_parity import (
        declared_retired_tools,
        lost_tools,
    )

    served = _served()
    retired = declared_retired_tools(Path(__file__).resolve().parents[1])
    assert set(RETIRED_TOOLS) <= retired
    assert not set(RETIRED_TOOLS) & served
    assert {new for new in RETIRED_TOOLS.values() if new} <= served
    # The previous release served every old name; with the declaration none is a lost tool,
    # and the declared names are exactly the lost ones.
    assert lost_tools(set(PREVIOUS_RELEASE_TOOLS), served, retired) == []
    assert lost_tools(set(PREVIOUS_RELEASE_TOOLS), served, set()) == sorted(
        RETIRED_TOOLS
    )
