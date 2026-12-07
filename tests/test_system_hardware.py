"""Hardware-facts proofs for the arbora inventory build (rows R008.2/.3/.4).

The probe (:meth:`SystemIntelligence.get_hardware_inventory`) runs only the
fixed read-only commands the row names; the served tool returns the
``inventory-probe-system/v1`` object itself. The served tests replay the
recorded command output under ``tests/fixtures/`` through a fake transport.
"""

from __future__ import annotations

import asyncio
import inspect
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastmcp import Client
from scion_sdk.connector import build_server

from tunnel_manager.system_intelligence import (
    HARDWARE_PROBE_COMMAND_TEMPLATES,
    HARDWARE_PROBE_COMMANDS,
    HARDWARE_PROBE_SCHEMA,
    SystemIntelligence,
)

REPLAY = json.loads(
    (Path(__file__).parent / "fixtures" / "system_hardware_replay.json").read_text()
)

#: A credential reference the probe must never echo back.
CREDENTIAL_REF = "env://FG2A_TEST_CREDENTIAL"


class _ReplayTunnel:
    """Fake transport replaying the recorded command output."""

    def __init__(self, replay: dict | None = None):
        self.replay = REPLAY if replay is None else replay
        self.commands: list[str] = []

    @property
    def remote_host(self) -> str:
        return "host.invalid"

    def connect(self) -> None:
        return None

    def close(self) -> None:
        return None

    def run_command(self, command, timeout=None):
        self.commands.append(command)
        entry = self.replay.get(command)
        if entry is None:
            raise AssertionError(f"unexpected command: {command}")
        return SimpleNamespace(
            success=entry["exit"] == 0, stdout=entry["stdout"], stderr=""
        )


class _UnreachableTunnel:
    """A host whose SSH route is gone."""

    def connect(self):
        raise ConnectionRefusedError("no route to host")

    def run_command(self, command, timeout=None):
        raise ConnectionRefusedError("no route to host")


@pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R008.2")
def test_hardware_payload_matches_the_probe_schema():
    """The collected facts are exactly the arbora probe object."""
    tunnel = _ReplayTunnel()
    payload = SystemIntelligence(tunnel).get_hardware_inventory()

    assert payload["schema"] == HARDWARE_PROBE_SCHEMA == "inventory-probe-system/v1"
    assert payload["reachable"] is True
    assert set(payload) == {
        "schema",
        "reachable",
        "system",
        "os",
        "processors",
        "memory_modules",
        "memory_total_bytes",
        "storage_devices",
        "network_interfaces",
        "network_bonds",
        "accelerators",
    }
    assert payload["system"] == {
        "uuid": "4c4c4544-0046-4b10-8035-c2c04f19a633",
        "serial": "7X2ABC3",
        "manufacturer": "Dell Inc.",
        "model": "PowerEdge R750",
    }
    assert payload["processors"] == [
        {
            "socket": 0,
            "model": "Intel(R) Xeon(R) Gold 6348 CPU @ 2.60GHz",
            "cores": 16,
            "threads": 2,
        }
    ]
    assert payload["memory_modules"] == [
        {
            "slot": "DIMM 0000",
            "size_bytes": 32 * 1024**3,
            "serial": "12345678",
            "model": "M393A4K40DB3-CWE",
        }
    ]
    assert payload["memory_total_bytes"] == 32752256 * 1024

    devices = {device["name"]: device for device in payload["storage_devices"]}
    assert set(devices) == {"sda", "nvme0n1", "sdb"}  # partitions are not devices
    assert devices["sda"]["medium"] == "ssd"
    assert devices["nvme0n1"]["medium"] == "nvme"
    assert devices["sdb"]["medium"] == "hdd"
    assert devices["sdb"]["size_bytes"] == 6001175126016

    interfaces = {item["name"]: item for item in payload["network_interfaces"]}
    assert set(interfaces) == {"eth0", "eth1", "lo", "bond0"}
    assert interfaces["eth0"] == {
        "name": "eth0",
        "mac": "02:00:00:00:00:01",
        "speed_megabits": 1000,
        "link": "up",
    }
    assert interfaces["eth1"]["link"] == "down"
    assert interfaces["eth1"]["speed_megabits"] is None
    assert interfaces["lo"]["link"] == "unknown"

    assert payload["network_bonds"] == [
        {
            "name": "bond0",
            "mode": "fault-tolerance (active-backup)",
            "members": ["eth0", "eth1"],
        }
    ]

    accelerators = payload["accelerators"]
    assert accelerators[0] == {
        "kind": "gpu",
        "model": "NVIDIA A100-SXM4-40GB",
        "memory_bytes": 40960 * 1024 * 1024,
        "serial": "0321222012345",
        "pci_address": "00:04.0",
    }
    # The lspci display controller joins when nvidia-smi does not cover it.
    assert {
        "kind": "gpu",
        "model": "HD Graphics P630 (Integrated Graphics Processor)",
        "memory_bytes": None,
        "serial": None,
        "pci_address": "00:02.0",
    } in accelerators
    for accelerator in accelerators:
        assert accelerator["kind"] in {"gpu", "fpga", "tpu", "dpu", "other"}


@pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R008.2")
def test_unreachable_host_returns_reachable_false():
    """A host that cannot connect returns the schema with reachable false."""
    payload = SystemIntelligence(_UnreachableTunnel()).get_hardware_inventory()
    assert payload == {"schema": HARDWARE_PROBE_SCHEMA, "reachable": False}


@pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R008.2")
def test_only_fixed_read_only_commands_run():
    """The probe takes no caller input and runs only its closed command set."""
    params = list(
        inspect.signature(SystemIntelligence.get_hardware_inventory).parameters
    )
    assert params == ["self"]

    tunnel = _ReplayTunnel()
    SystemIntelligence(tunnel).get_hardware_inventory()
    assert tunnel.commands

    renderings = {
        template.format(name=name)
        for template in HARDWARE_PROBE_COMMAND_TEMPLATES
        for name in ("eth0", "eth1", "lo", "bond0")
    }
    allowed = set(HARDWARE_PROBE_COMMANDS) | renderings
    for command in tunnel.commands:
        assert command in allowed, command
        # Read-only: no shell chaining, substitution or redirection.
        assert not any(char in command for char in ";|&$`><\n\r")


@pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R008.2")
def test_no_credential_appears_in_the_payload():
    """The probe never echoes a credential into its payload."""
    tunnel = _ReplayTunnel()
    payload = SystemIntelligence(tunnel).get_hardware_inventory()
    rendered = json.dumps(payload)
    assert CREDENTIAL_REF not in rendered
    assert "password" not in rendered.lower()
    assert "credential" not in rendered.lower()
    assert "secret" not in rendered.lower()


def _served_tools():
    mcp = build_server("tunnel_manager", command_args=[])[1]
    return {tool.name: tool for tool in asyncio.run(mcp.list_tools())}


@pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R008.3")
def test_served_tool_set_lists_the_hardware_tool():
    """The served surface lists the hardware tool and carries its hints."""
    tools = _served_tools()
    assert "tm_system_get_hardware" in tools
    # The served system family grew by exactly this one tool.
    system_tools = sorted(name for name in tools if name.startswith("tm_system_"))
    assert system_tools == [
        "tm_system_analyze_logs",
        "tm_system_discover_services",
        "tm_system_get_hardware",
        "tm_system_get_info",
        "tm_system_network_topology",
    ]
    annotations = tools["tm_system_get_hardware"].annotations
    assert getattr(annotations, "read_only_hint", None) is True


@pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R008")
@pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R008.4")
def test_served_hardware_tool_returns_the_probe_schema():
    """Root proof: the served tool returns the arbora probe object."""
    mcp = build_server("tunnel_manager", command_args=[])[1]
    tunnel = _ReplayTunnel()

    async def call():
        with (
            patch("tunnel_manager.mcp_server.resolve_secret_ref", return_value=None),
            patch("tunnel_manager.mcp_server.open_tunnel", return_value=tunnel),
        ):
            async with Client(mcp) as client:
                return await client.call_tool(
                    "tm_system_get_hardware",
                    {
                        "remote_host": "host.invalid",
                        "credential_ref": CREDENTIAL_REF,
                        "username": "ops",
                    },
                    raise_on_error=False,
                )

    result = asyncio.run(call())
    assert not result.is_error
    text = result.content[0].text
    payload = json.loads(text)
    assert payload["schema"] == HARDWARE_PROBE_SCHEMA
    assert payload["reachable"] is True
    assert payload["system"]["model"] == "PowerEdge R750"
    # The credential reference never appears in the result.
    assert CREDENTIAL_REF not in text
    structured = getattr(result, "structured_content", None)
    if structured is not None:
        assert CREDENTIAL_REF not in json.dumps(structured)
