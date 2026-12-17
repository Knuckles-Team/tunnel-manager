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
